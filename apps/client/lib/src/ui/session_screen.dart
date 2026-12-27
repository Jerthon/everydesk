import 'dart:async';
import 'dart:math' as math;
import 'dart:ui' as ui;

import 'package:flutter/gestures.dart';
import 'package:flutter/scheduler.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';
import '../app/services.dart';
import '../core/events.dart';
import '../core/models.dart';
import 'session_panel.dart';
import 'widgets/common.dart';

/// Sessão remota em janela ou tela cheia, com barra lateral e teclas
/// especiais. O quadro vem da textura nativa (T-112) ou, sem ela, de cópias da superfície.
class SessionScreen extends StatefulWidget {
  const SessionScreen({super.key, required this.controller});

  final ConnectionController controller;

  @override
  State<SessionScreen> createState() => _SessionScreenState();
}

class _SessionScreenState extends State<SessionScreen> with WidgetsBindingObserver {
  late final AppServices _services = AppScope.read(context);
  int? _textureId;
  bool _textureChecked = false;
  ui.Image? _fallbackImage;
  bool _decoding = false;
  bool _decodeAgain = false;
  int _remoteWidth = 0;
  int _remoteHeight = 0;
  StreamSubscription<FrameReady>? _frames;
  final _focus = FocusNode(debugLabel: 'sessao-remota');
  bool _captureActive = true;
  bool _grabbed = false;
  bool _fullscreen = false;
  bool _panelOpen = true;
  bool _textMode = false;
  bool _releaseCandidate = false;
  int _buttons = 0;
  Timer? _resizeDebounce;
  Size? _lastRequestedSize;
  bool _closing = false;
  final List<int> _rasterUs = [];
  Timer? _privacyTimer;
  bool _privacyPending = false;
  final _cursor = ValueNotifier<MouseCursor>(SystemMouseCursors.basic);
  int _cursorSeq = 0;

  int get _id => widget.controller.id;
  TransferResult? _shownTransfer;
  bool _shownClipboardTooLarge = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    widget.controller.addListener(_onController);
    widget.controller.hostCursor.addListener(_onHostCursor);
    _onHostCursor();
    // Ao reabrir a sessão, o que já foi avisado não aparece de novo.
    _shownTransfer = widget.controller.lastHostTransfer;
    _shownClipboardTooLarge = widget.controller.clipboardTooLarge;
    SchedulerBinding.instance.addTimingsCallback(_onTimings);
    unawaited(_setupTexture());
    _frames = _services.frames.where((f) => f.connectionId == _id).listen(_onFrame);
    if (widget.controller.cpSessionId != null) {
      // O host informa o estado de privacidade ao Control Plane; consulta periódica.
      _privacyTimer = Timer.periodic(const Duration(seconds: 5), (_) => _pollPrivacy());
      unawaited(_pollPrivacy());
    }
    // O host pode ter encerrado entre a conexão e a abertura desta tela.
    WidgetsBinding.instance.addPostFrameCallback((_) => _onController());
  }

  /// Criar o cursor no sistema é assíncrono: só a última forma pedida pelo host vale.
  void _onHostCursor() {
    final seq = ++_cursorSeq;
    unawaited(
      _services.hostCursors.resolve(widget.controller.hostCursor.value).then((cursor) {
        if (mounted && seq == _cursorSeq) {
          _cursor.value = cursor;
        }
      }),
    );
  }

  Future<void> _pollPrivacy() async {
    final sessionId = widget.controller.cpSessionId;
    // As chamadas ao CP passam uma por vez no mesmo isolate, com até 20 s cada: com o CP sem resposta,
    // consultas novas a cada 5 s fariam fila, e o envio de arquivo e o compartilhamento esperariam atrás.
    if (sessionId == null || _privacyPending) {
      return;
    }
    _privacyPending = true;
    try {
      final view = await _services.core.cpSession(sessionId);
      widget.controller.updatePrivacy(view.privacyState);
    } catch (_) {
      // Falha momentânea do CP não muda o estado exibido; a próxima consulta tenta de novo.
    } finally {
      _privacyPending = false;
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    widget.controller.removeListener(_onController);
    widget.controller.hostCursor.removeListener(_onHostCursor);
    _cursor.dispose();
    SchedulerBinding.instance.removeTimingsCallback(_onTimings);
    unawaited(_frames?.cancel());
    _resizeDebounce?.cancel();
    _privacyTimer?.cancel();
    _services.core.releaseAllInput(_id);
    if (_grabbed) {
      unawaited(_services.bridge.grabKeyboard(false));
    }
    if (_fullscreen) {
      unawaited(_services.bridge.setFullscreen(false));
    }
    if (_textureId != null) {
      unawaited(_services.bridge.unregisterTexture(_textureId!));
    }
    _fallbackImage?.dispose();
    _focus.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state != AppLifecycleState.resumed) {
      // Sem foco, solta teclas no host para nada ficar preso.
      _services.core.releaseAllInput(_id);
      unawaited(_setGrab(false));
    } else {
      unawaited(_setGrab(_wantsGrab));
    }
  }

  void _onTimings(List<ui.FrameTiming> timings) {
    for (final t in timings) {
      _rasterUs.add(t.rasterDuration.inMicroseconds);
    }
    if (_rasterUs.length > 600) {
      _rasterUs.removeRange(0, _rasterUs.length - 600);
    }
  }

  /// p95 do tempo de rasterização dos últimos quadros (inclui o upload da textura), ADR-006.
  int? get rasterP95Us {
    if (_rasterUs.isEmpty) {
      return null;
    }
    final sorted = [..._rasterUs]..sort();
    return sorted[(sorted.length * 0.95).floor().clamp(0, sorted.length - 1)];
  }

  Future<void> _setupTexture() async {
    final id = await _services.bridge.registerTexture(_id);
    if (!mounted) {
      if (id != null) {
        unawaited(_services.bridge.unregisterTexture(id));
      }
      return;
    }
    setState(() {
      _textureId = id;
      _textureChecked = true;
    });
    _refreshSize();
    if (id != null) {
      unawaited(_services.bridge.frameAvailable(id));
    } else {
      unawaited(_decodeFallback());
    }
    unawaited(_setGrab(_wantsGrab));
  }

  void _onController() {
    if (!mounted) {
      return;
    }
    final c = widget.controller;
    final phase = c.phase;
    if (phase == ConnectionPhase.closed) {
      if (!_closing) {
        _closing = true;
        leaveEndedSession(context, c);
      }
      return;
    }
    final l = AppLocalizations.of(context);
    if (c.lastHostTransfer case final transfer? when !identical(transfer, _shownTransfer)) {
      _shownTransfer = transfer;
      final text = switch (transfer.violation) {
        null => l.fileReceived(transfer.size),
        final violation => l.fileRemoved(l.transferViolation(violation)),
      };
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(text)));
    }
    if (c.clipboardTooLarge && !_shownClipboardTooLarge) {
      _shownClipboardTooLarge = true;
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(l.clipboardTooLarge)));
    }
    setState(() {});
  }

  void _onFrame(FrameReady frame) {
    _refreshSize();
    final texture = _textureId;
    if (texture != null) {
      unawaited(_services.bridge.frameAvailable(texture));
    } else if (_textureChecked) {
      unawaited(_decodeFallback());
    }
  }

  void _refreshSize() {
    final info = _services.core.frameInfo(_id);
    if (info != null && (info.width != _remoteWidth || info.height != _remoteHeight)) {
      setState(() {
        _remoteWidth = info.width;
        _remoteHeight = info.height;
      });
    }
  }

  Future<void> _decodeFallback() async {
    if (_decoding) {
      // O quadro avisado durante a decodificação seria perdido: com a tela remota parada depois dele, a última
      // mudança só apareceria na próxima.
      _decodeAgain = true;
      return;
    }
    final copy = _services.core.copyFrame(_id);
    if (copy == null) {
      return;
    }
    _decoding = true;
    final completer = Completer<ui.Image>();
    ui.decodeImageFromPixels(
      copy.bgra,
      copy.width,
      copy.height,
      ui.PixelFormat.bgra8888,
      completer.complete,
      rowBytes: copy.stride,
    );
    final image = await completer.future;
    _decoding = false;
    if (!mounted) {
      image.dispose();
      return;
    }
    setState(() {
      _fallbackImage?.dispose();
      _fallbackImage = image;
      _remoteWidth = copy.width;
      _remoteHeight = copy.height;
    });
    if (_decodeAgain) {
      _decodeAgain = false;
      unawaited(_decodeFallback());
    }
  }

  bool get _wantsGrab => _services.prefs.captureShortcuts && _captureActive && !_textMode && _focus.hasFocus;

  Future<void> _setGrab(bool on) async {
    if (on == _grabbed) {
      return;
    }
    final ok = await _services.bridge.grabKeyboard(on);
    _grabbed = on && ok;
  }

  void _toggleCapture() {
    _services.core.releaseAllInput(_id);
    setState(() => _captureActive = !_captureActive);
    unawaited(_setGrab(_wantsGrab));
    final l = AppLocalizations.of(context);
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text(_captureActive ? l.captureOn : l.captureOff), duration: const Duration(seconds: 2)),
    );
  }

  Future<void> _toggleFullscreen() async {
    final next = !_fullscreen;
    await _services.bridge.setFullscreen(next);
    setState(() => _fullscreen = next);
  }

  bool _isReleaseChord(KeyEvent event) {
    final keyboard = HardwareKeyboard.instance;
    return switch (_services.prefs.releaseKey) {
      ReleaseKey.ctrlAltHome =>
        event is KeyDownEvent &&
            event.logicalKey == LogicalKeyboardKey.home &&
            keyboard.isControlPressed &&
            keyboard.isAltPressed,
      ReleaseKey.rightCtrl => false,
    };
  }

  KeyEventResult _onKey(FocusNode node, KeyEvent event) {
    if (_textMode) {
      return KeyEventResult.ignored;
    }
    if (_isReleaseChord(event)) {
      _toggleCapture();
      return KeyEventResult.handled;
    }
    // Ctrl direito sozinho (apertar e soltar sem outra tecla) alterna a captura, como a "host key"
    // de outros clientes; a tecla segue para o host, que a ignora sozinha.
    if (_services.prefs.releaseKey == ReleaseKey.rightCtrl) {
      if (event.physicalKey == PhysicalKeyboardKey.controlRight) {
        if (event is KeyDownEvent) {
          _releaseCandidate = true;
        } else if (event is KeyUpEvent && _releaseCandidate) {
          _releaseCandidate = false;
          _services.core.sendKeyUsb(_id, event.physicalKey.usbHidUsage, false);
          _toggleCapture();
          return KeyEventResult.handled;
        }
      } else if (event is KeyDownEvent) {
        _releaseCandidate = false;
      }
    }
    if (!_captureActive) {
      return KeyEventResult.ignored;
    }
    final pressed = event is KeyDownEvent || event is KeyRepeatEvent;
    final sent = _services.core.sendKeyUsb(_id, event.physicalKey.usbHidUsage, pressed);
    if (!sent && pressed && event.character != null && event.character!.isNotEmpty) {
      for (final rune in event.character!.runes) {
        _services.core.sendUnicode(_id, rune, true);
        _services.core.sendUnicode(_id, rune, false);
      }
    }
    return KeyEventResult.handled;
  }

  Offset _clamp(Offset p) => Offset(
    p.dx.clamp(0, math.max(0, _remoteWidth - 1)).toDouble(),
    p.dy.clamp(0, math.max(0, _remoteHeight - 1)).toDouble(),
  );

  void _move(Offset local) {
    final p = _clamp(local);
    _services.core.sendMouseMove(_id, p.dx.round(), p.dy.round());
  }

  void _syncButtons(int buttons) {
    const map = {
      kPrimaryMouseButton: MouseButtonKind.left,
      kSecondaryMouseButton: MouseButtonKind.right,
      kMiddleMouseButton: MouseButtonKind.middle,
      kBackMouseButton: MouseButtonKind.x1,
      kForwardMouseButton: MouseButtonKind.x2,
    };
    map.forEach((mask, button) {
      final was = _buttons & mask != 0;
      final now = buttons & mask != 0;
      if (was != now) {
        _services.core.sendMouseButton(_id, button, now);
      }
    });
    _buttons = buttons;
  }

  void _onScroll(PointerSignalEvent event) {
    if (event is PointerScrollEvent) {
      final dy = event.scrollDelta.dy;
      final dx = event.scrollDelta.dx;
      if (dy != 0) {
        _services.core.sendWheel(_id, vertical: true, delta: (-dy * 1.2).round().clamp(-480, 480));
      }
      if (dx != 0) {
        _services.core.sendWheel(_id, vertical: false, delta: (dx * 1.2).round().clamp(-480, 480));
      }
    }
  }

  void _scheduleResize(Size logical, double dpr) {
    if (widget.controller.phase != ConnectionPhase.connected) {
      return;
    }
    final target = Size((logical.width * dpr).roundToDouble(), (logical.height * dpr).roundToDouble());
    if (target == _lastRequestedSize || target.width < 200 || target.height < 200) {
      return;
    }
    _resizeDebounce?.cancel();
    _resizeDebounce = Timer(const Duration(milliseconds: 400), () {
      _lastRequestedSize = target;
      final scale = (dpr * 100).round().clamp(100, 300);
      unawaited(
        _services.core.resize(_id, target.width.toInt(), target.height.toInt(), scale).catchError((Object _) {}),
      );
    });
  }

  Future<void> _disconnect() async {
    final l = AppLocalizations.of(context);
    final ok = await confirm(context, title: l.disconnectTitle, body: l.disconnectBody, action: l.disconnect);
    if (!ok) {
      return;
    }
    _closing = true;
    try {
      await _services.core.disconnect(_id);
    } catch (_) {
      // Conexão já encerrada.
    }
    if (mounted) {
      Navigator.of(context).pop();
    }
  }

  void sendSpecial(List<(int, bool)> sequence) {
    for (final (scancode, pressed) in sequence) {
      _services.core.sendScancode(_id, scancode, pressed);
    }
    _focus.requestFocus();
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final c = widget.controller;
    final surface = _surface(l);
    return Scaffold(
      appBar: _fullscreen
          ? null
          : AppBar(
              title: Row(
                children: [
                  Flexible(child: Text(c.profile.name, overflow: TextOverflow.ellipsis)),
                  const SizedBox(width: 8),
                  ModeBadge(mode: c.sessionMode),
                ],
              ),
              actions: _actions(l),
            ),
      body: Stack(
        children: [
          Row(
            children: [
              Expanded(child: surface),
              if (_panelOpen && !_fullscreen)
                SizedBox(
                  width: 320,
                  child: SessionPanel(
                    controller: c,
                    captureActive: _captureActive,
                    textMode: _textMode,
                    onToggleCapture: _toggleCapture,
                    onToggleTextMode: (v) => setState(() {
                      _textMode = v;
                      unawaited(_setGrab(_wantsGrab));
                    }),
                    onSpecialKeys: sendSpecial,
                    onCtrlAltDel: () => _services.core.sendCtrlAltDel(_id),
                    textureStats: _textureId == null ? null : () => _services.bridge.textureStats(_textureId!),
                    rasterP95Us: () => rasterP95Us,
                    usingTexture: _textureId != null,
                  ),
                ),
            ],
          ),
          if (_fullscreen)
            Positioned(
              top: 4,
              right: 4,
              child: Material(
                color: Colors.black54,
                borderRadius: BorderRadius.circular(20),
                child: Row(mainAxisSize: MainAxisSize.min, children: _actions(l, compact: true)),
              ),
            ),
          if (_services.prefs.showMetrics && c.phase == ConnectionPhase.connected)
            Positioned(
              key: const Key('session-metrics-overlay'),
              top: 8,
              left: 8,
              // Só leitura: o ponteiro passa para a tela remota.
              child: IgnorePointer(
                child: DecoratedBox(
                  decoration: BoxDecoration(color: Colors.black54, borderRadius: BorderRadius.circular(6)),
                  child: Padding(
                    padding: const EdgeInsets.all(8),
                    child: DefaultTextStyle.merge(
                      style: const TextStyle(color: Colors.white, fontSize: 12),
                      child: SessionMetrics(controller: c),
                    ),
                  ),
                ),
              ),
            ),
          // Avisos dos controles de sessão (expiração, inatividade, somente visualização, bloqueio).
          if (c.lastWarning case final warning?)
            Positioned(
              left: 16,
              right: 16,
              bottom: 16,
              child: ReasonCard(
                code: warning.code,
                fallbackMessage: warning.message,
                actions: [TextButton(onPressed: () => setState(() => c.lastWarning = null), child: Text(l.close))],
              ),
            ),
          if (c.phase == ConnectionPhase.reconnecting) ReconnectingOverlay(controller: c),
          if (c.phase == ConnectionPhase.failed)
            Center(
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 520),
                child: ReasonCard(
                  code: c.failure?.code ?? 'ED-NET-001',
                  fallbackMessage: c.failure?.message,
                  actions: [
                    FilledButton(onPressed: () => _services.core.reconnect(_id), child: Text(l.reconnect)),
                    OutlinedButton(onPressed: () => Navigator.of(context).pop(), child: Text(l.close)),
                  ],
                ),
              ),
            ),
        ],
      ),
      bottomNavigationBar: _textMode
          ? _TextModeBar(onSend: _sendText, onKey: (s) => sendSpecial([(s, true), (s, false)]))
          : null,
    );
  }

  void _sendText(String text) {
    for (final rune in text.runes) {
      _services.core.sendUnicode(_id, rune, true);
      _services.core.sendUnicode(_id, rune, false);
    }
  }

  List<Widget> _actions(AppLocalizations l, {bool compact = false}) => [
    if (c.hasMicrophone)
      MicrophoneButton(
        controller: c,
        style: compact ? IconButton.styleFrom(foregroundColor: Colors.white) : null,
        onPressed: () => _services.core.setMicMuted(_id, !c.micMuted),
      ),
    IconButton(
      tooltip: _fullscreen ? l.exitFullscreen : l.fullscreen,
      icon: Icon(_fullscreen ? Icons.fullscreen_exit : Icons.fullscreen, color: compact ? Colors.white : null),
      onPressed: _toggleFullscreen,
    ),
    if (!compact)
      IconButton(
        tooltip: _panelOpen ? l.hidePanel : l.showPanel,
        icon: Icon(_panelOpen ? Icons.view_sidebar : Icons.view_sidebar_outlined),
        onPressed: () => setState(() => _panelOpen = !_panelOpen),
      ),
    IconButton(
      tooltip: l.disconnect,
      icon: Icon(Icons.power_settings_new, color: compact ? Colors.white : null),
      onPressed: _disconnect,
    ),
  ];

  ConnectionController get c => widget.controller;

  Widget _surface(AppLocalizations l) {
    return LayoutBuilder(
      builder: (context, constraints) {
        _scheduleResize(constraints.biggest, MediaQuery.devicePixelRatioOf(context));
        final Widget content;
        if (_remoteWidth == 0 || _remoteHeight == 0) {
          content = Center(child: CircularProgressIndicator(semanticsLabel: l.waitingFirstFrame));
        } else {
          final image = _textureId != null
              ? Texture(textureId: _textureId!, filterQuality: FilterQuality.medium)
              : _fallbackImage == null
              ? const SizedBox.shrink()
              : RawImage(image: _fallbackImage, fit: BoxFit.fill);
          content = FittedBox(
            fit: BoxFit.contain,
            child: SizedBox(
              width: _remoteWidth.toDouble(),
              height: _remoteHeight.toDouble(),
              child: ValueListenableBuilder<MouseCursor>(
                valueListenable: _cursor,
                builder: (context, cursor, child) => MouseRegion(
                  // Só visualização: o mouse daqui não move o do host, e a forma dele enganaria.
                  cursor: c.viewOnly ? SystemMouseCursors.basic : cursor,
                  child: child,
                ),
                child: Listener(
                  // Opaco: a área inteira da tela remota recebe o ponteiro mesmo antes do 1º quadro.
                  behavior: HitTestBehavior.opaque,
                  onPointerHover: (e) => _move(e.localPosition),
                  onPointerMove: (e) {
                    _move(e.localPosition);
                    _syncButtons(e.buttons);
                  },
                  onPointerDown: (e) {
                    _focus.requestFocus();
                    _move(e.localPosition);
                    _syncButtons(e.kind == PointerDeviceKind.touch ? kPrimaryMouseButton : e.buttons);
                  },
                  onPointerUp: (e) => _syncButtons(0),
                  onPointerCancel: (e) => _syncButtons(0),
                  onPointerSignal: _onScroll,
                  child: image,
                ),
              ),
            ),
          );
        }
        return Semantics(
          label: l.remoteScreenLabel(c.profile.name),
          child: Focus(
            focusNode: _focus,
            autofocus: true,
            onKeyEvent: _onKey,
            onFocusChange: (focused) {
              if (!focused) {
                _services.core.releaseAllInput(_id);
              }
              unawaited(_setGrab(_wantsGrab));
            },
            child: ColoredBox(color: Colors.black, child: content),
          ),
        );
      },
    );
  }
}

/// Mudo e indicador do microfone na barra da sessão: cheio e vermelho enquanto o host grava.
class MicrophoneButton extends StatelessWidget {
  const MicrophoneButton({super.key, required this.controller, required this.onPressed, this.style});

  final ConnectionController controller;
  final VoidCallback onPressed;
  final ButtonStyle? style;

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final live = controller.microphoneLive;
    return IconButton(
      key: const Key('session-microphone'),
      style: style,
      tooltip: controller.micMuted
          ? l.unmuteMic
          : live
          ? '${l.microphoneInUse}. ${l.muteMic}'
          : l.muteMic,
      icon: live
          ? const Icon(Icons.mic, color: Colors.redAccent)
          : Icon(controller.micMuted ? Icons.mic_off : Icons.mic_none),
      onPressed: onPressed,
    );
  }
}

class ReconnectingOverlay extends StatelessWidget {
  const ReconnectingOverlay({super.key, required this.controller});

  final ConnectionController controller;

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final attempt = controller.reconnecting?.attempt ?? 1;
    final resizing = controller.resizing;
    return Positioned.fill(
      child: ColoredBox(
        color: Colors.black54,
        child: Center(
          child: Card(
            child: Padding(
              padding: const EdgeInsets.all(24),
              child: Semantics(
                liveRegion: true,
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    const CircularProgressIndicator(),
                    const SizedBox(height: 16),
                    Text(
                      resizing == null
                          ? l.reconnectingAttempt(attempt)
                          : l.adjustingResolution(resizing.width, resizing.height),
                    ),
                    const SizedBox(height: 8),
                    Text(l.privacyKeptWhileReconnecting, textAlign: TextAlign.center),
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

/// Modo texto: o IME do sistema compõe e o resultado vai como Unicode.
class _TextModeBar extends StatefulWidget {
  const _TextModeBar({required this.onSend, required this.onKey});

  final void Function(String text) onSend;
  final void Function(int scancode) onKey;

  @override
  State<_TextModeBar> createState() => _TextModeBarState();
}

class _TextModeBarState extends State<_TextModeBar> {
  final _controller = TextEditingController();

  @override
  void initState() {
    super.initState();
    _controller.addListener(_flush);
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  void _flush() {
    final value = _controller.value;
    // Só envia texto confirmado; durante a composição do IME o trecho ainda pode mudar.
    if (value.text.isNotEmpty && !value.composing.isValid) {
      widget.onSend(value.text);
      _controller.value = TextEditingValue.empty;
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    return SafeArea(
      child: Padding(
        padding: const EdgeInsets.all(8),
        child: Row(
          children: [
            Expanded(
              child: CallbackShortcuts(
                bindings: {
                  const SingleActivator(LogicalKeyboardKey.enter): () => widget.onKey(0x1C),
                  const SingleActivator(LogicalKeyboardKey.backspace): () => widget.onKey(0x0E),
                },
                child: TextField(
                  controller: _controller,
                  autofocus: true,
                  decoration: InputDecoration(labelText: l.textModeLabel, prefixIcon: const Icon(Icons.keyboard)),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
