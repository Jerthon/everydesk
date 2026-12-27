import 'dart:async';
import 'dart:math' as math;
import 'dart:ui' as ui;

import 'package:flutter/gestures.dart';
import 'package:flutter/scheduler.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';
import '../app/services.dart';
import '../core/core_api.dart';
import '../core/events.dart';
import '../core/models.dart';
import 'mobile_keys.dart';
import 'session_panel.dart';
import 'session_screen.dart';
import 'widgets/common.dart';

/// No celular a sessão é a de toque; no desktop, a de janela.
Widget sessionScreenFor(ConnectionController controller) =>
    isMobilePlatform ? MobileSessionScreen(controller: controller) : SessionScreen(controller: controller);

/// Teclas de controle pelo significado, para as que o teclado do celular manda sem posição física.
final _softKeyScancodes = <LogicalKeyboardKey, int>{
  LogicalKeyboardKey.enter: Scancodes.enter,
  LogicalKeyboardKey.numpadEnter: Scancodes.enter,
  LogicalKeyboardKey.tab: Scancodes.tab,
  LogicalKeyboardKey.escape: Scancodes.esc,
  LogicalKeyboardKey.arrowUp: Scancodes.up,
  LogicalKeyboardKey.arrowDown: Scancodes.down,
  LogicalKeyboardKey.arrowLeft: Scancodes.left,
  LogicalKeyboardKey.arrowRight: Scancodes.right,
  LogicalKeyboardKey.home: Scancodes.home,
  LogicalKeyboardKey.end: Scancodes.end,
  LogicalKeyboardKey.pageUp: Scancodes.pageUp,
  LogicalKeyboardKey.pageDown: Scancodes.pageDown,
  LogicalKeyboardKey.insert: Scancodes.insert,
  LogicalKeyboardKey.delete: Scancodes.delete,
};

/// Toque direto: o dedo é o mouse. Trackpad: o dedo move o ponteiro, como no notebook.
enum TouchInput { direct, trackpad }

enum _Gesture { none, pending, moving, held, dragging, two, ignored }

enum _TwoFingers { undecided, pinch, scroll }

/// Sessão no celular: a tela remota tem o tamanho da do aparelho, acompanha a rotação, cabe inteira e amplia
/// com pinça; com o host de vários monitores, mostra um de cada vez. O teclado do aparelho manda texto, e a
/// barra de teclas extras, o resto.
class MobileSessionScreen extends StatefulWidget {
  const MobileSessionScreen({super.key, required this.controller});

  final ConnectionController controller;

  @override
  State<MobileSessionScreen> createState() => _MobileSessionScreenState();
}

class _MobileSessionScreenState extends State<MobileSessionScreen> with WidgetsBindingObserver {
  static const _slop = 12.0;
  static const _longPress = Duration(milliseconds: 450);
  static const _twoFingerTap = Duration(milliseconds: 250);
  static const _maxZoom = 8.0;
  static const _pointerSpeed = 1.5;

  /// Por pixel do host: um degrau da roda (120) rola três linhas, perto de 60 pixels.
  static const _wheelPerPixel = 2.0;

  late final AppServices _services = AppScope.read(context);
  late final ModifierKeys _modifiers = ModifierKeys((scancode, pressed) => _core.sendScancode(_id, scancode, pressed));
  final _sessionFocus = FocusNode(debugLabel: 'sessao-movel');
  final _keyboardFocus = FocusNode(debugLabel: 'teclado-do-celular');
  StreamSubscription<FrameReady>? _frames;
  ui.Image? _image;
  bool _decoding = false;
  bool _decodeAgain = false;
  Size _frameSize = Size.zero;
  bool _closing = false;
  Timer? _privacyTimer;
  bool _privacyPending = false;

  TouchInput _input = TouchInput.direct;
  bool _toolbar = true;
  late Alignment _anchor = _services.prefs.toolbarAnchor;
  final _toolbarKey = GlobalKey();
  Timer? _resizeTimer;
  bool _extraKeys = false;
  bool _keyboardDocked = false;

  /// O teclado fechou. O Voltar do Android e a saída do app fazem isso sem tirar o foco do campo.
  bool _keyboardHidden = false;
  int? _screen;
  double _zoom = 1;
  Offset? _center;
  Offset _pointer = Offset.zero;

  /// Parte da tela do celular que o teclado e a barra de teclas deixam livre para a imagem.
  Size _view = Size.zero;
  Size _device = Size.zero;

  /// Vista de quando o menu da barra abriu: ele fecha o teclado, e "Ajustar à tela" vale para a de antes.
  Size _menuView = Size.zero;
  bool _away = false;

  ui.Image? _cursorImage;
  HostCursorImage? _cursorShape;
  bool _cursorHidden = false;
  int _cursorSeq = 0;

  final Map<int, Offset> _touches = {};
  _Gesture _gesture = _Gesture.none;
  Offset _start = Offset.zero;
  Offset _last = Offset.zero;
  Timer? _holdTimer;
  bool _leftDown = false;
  DateTime? _lastTapAt;
  Offset? _lastTapLocal;
  Offset? _lastTapRemote;
  _TwoFingers _two = _TwoFingers.undecided;
  double _twoDistance = 1;
  double _twoZoom = 1;
  Offset _twoFocal = Offset.zero;
  Offset _twoLastFocal = Offset.zero;
  Offset _twoAnchor = Offset.zero;
  DateTime _twoStarted = DateTime.now();
  double _wheelX = 0;
  double _wheelY = 0;
  int _mouseButtons = 0;

  ConnectionController get c => widget.controller;
  int get _id => c.id;
  CoreApi get _core => _services.core;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    c.addListener(_onController);
    c.hostCursor.addListener(_onHostCursor);
    _onHostCursor();
    _keyboardFocus.addListener(_onKeyboardFocus);
    _frames = _services.frames.where((f) => f.connectionId == _id).listen((_) => unawaited(_decode()));
    unawaited(_decode());
    unawaited(_services.bridge.keepScreenOn(true));
    unawaited(SystemChrome.setEnabledSystemUIMode(SystemUiMode.immersiveSticky));
    if (c.cpSessionId != null) {
      _privacyTimer = Timer.periodic(const Duration(seconds: 5), (_) => _pollPrivacy());
      unawaited(_pollPrivacy());
    }
    // O host pode ter encerrado entre a conexão e a abertura desta tela.
    WidgetsBinding.instance.addPostFrameCallback((_) => _onController());
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _followScreen(screenDesktop(MediaQuery.sizeOf(context), MediaQuery.devicePixelRatioOf(context)));
  }

  /// Girar o celular ou abrir um dobrável pede ao host a tela nova, depois de a rotação assentar, para não
  /// pedir os tamanhos do meio do caminho. O teclado e a barra de teclas não contam: enquanto abertos, só
  /// cobrem parte da imagem.
  void _followScreen(DesktopSize target) {
    _resizeTimer?.cancel();
    if (target == c.requestedDesktop) {
      return;
    }
    _resizeTimer = Timer(const Duration(milliseconds: 400), () async {
      try {
        await _core.resize(_id, target.width, target.height, target.scalePercent);
        c.requestedDesktop = target;
      } catch (_) {
        // Sessão já encerrada: não há o que redimensionar.
      }
    });
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _resizeTimer?.cancel();
    c.removeListener(_onController);
    c.hostCursor.removeListener(_onHostCursor);
    unawaited(_frames?.cancel());
    _holdTimer?.cancel();
    _privacyTimer?.cancel();
    _core.releaseAllInput(_id);
    _modifiers.dispose();
    unawaited(_services.bridge.keepScreenOn(false));
    unawaited(SystemChrome.setEnabledSystemUIMode(SystemUiMode.edgeToEdge));
    _image?.dispose();
    _cursorImage?.dispose();
    _sessionFocus.dispose();
    _keyboardFocus.dispose();
    super.dispose();
  }

  /// O flutuante conta como aberto pelo foco: ele nunca ocupa a tela.
  bool get _keyboardOpen => _keyboardFocus.hasFocus && !_keyboardHidden;

  @override
  void didChangeMetrics() {
    final docked = View.of(context).viewInsets.bottom > 0;
    if (docked != _keyboardDocked) {
      setState(() {
        _keyboardDocked = docked;
        _keyboardHidden = !docked;
      });
    }
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state != AppLifecycleState.resumed) {
      // Fora da tela nada pode ficar apertado no host: nem tecla da barra, nem o botão de um arraste.
      _core.releaseAllInput(_id);
      _modifiers.reset();
      _leftDown = false;
      _mouseButtons = 0;
      _cancelGesture();
      _away = _away || state != AppLifecycleState.inactive;
    } else if (_away) {
      _away = false;
      // O quadro que chegou com o app fora da tela não foi decodificado, e o núcleo só avisa o próximo depois
      // deste.
      unawaited(_decode());
      if (c.phase == ConnectionPhase.failed && c.worthRetrying) {
        unawaited(_core.reconnect(_id).catchError((Object _) {}));
      }
    }
  }

  Future<void> _pollPrivacy() async {
    final sessionId = c.cpSessionId;
    if (sessionId == null || _privacyPending) {
      return;
    }
    _privacyPending = true;
    try {
      c.updatePrivacy((await _core.cpSession(sessionId)).privacyState);
    } catch (_) {
      // Falha momentânea do CP não muda o estado exibido; a próxima consulta tenta de novo.
    } finally {
      _privacyPending = false;
    }
  }

  void _onKeyboardFocus() {
    if (mounted) {
      setState(() {});
    }
  }

  void _onController() {
    if (!mounted) {
      return;
    }
    if (c.phase == ConnectionPhase.closed) {
      if (!_closing) {
        _closing = true;
        leaveEndedSession(context, c);
      }
      return;
    }
    // Reativação com outro arranjo: a tela escolhida pode não existir mais, e com uma só o seletor some.
    if (_screen case final index? when index >= c.remoteMonitors.length || c.remoteMonitors.length < 2) {
      _screen = null;
      _showWhole();
    }
    setState(() {});
  }

  void _onHostCursor() {
    final event = c.hostCursor.value;
    final shape = event?.image;
    _cursorHidden = event?.hidden ?? false;
    if (shape == null || shape.bgra.length != shape.width * shape.height * 4) {
      _cursorSeq++;
      setState(() {
        _cursorImage?.dispose();
        _cursorImage = null;
        _cursorShape = null;
      });
      return;
    }
    if (shape.key == _cursorShape?.key) {
      setState(() {});
      return;
    }
    final seq = ++_cursorSeq;
    ui.decodeImageFromPixels(shape.bgra, shape.width, shape.height, ui.PixelFormat.bgra8888, (image) {
      if (!mounted || seq != _cursorSeq) {
        image.dispose();
        return;
      }
      setState(() {
        _cursorImage?.dispose();
        _cursorImage = image;
        _cursorShape = shape;
      });
    });
  }

  /// Sem textura nativa no celular: cada quadro novo é copiado e decodificado; o que chegar durante a
  /// decodificação pede outra rodada, para a última mudança da tela não ficar de fora.
  Future<void> _decode() async {
    if (!SchedulerBinding.instance.framesEnabled) {
      return;
    }
    if (_decoding) {
      _decodeAgain = true;
      return;
    }
    final copy = _core.copyFrame(_id);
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
    final size = Size(copy.width.toDouble(), copy.height.toDouble());
    setState(() {
      _image?.dispose();
      _image = image;
      if (size != _frameSize) {
        // O host mudou de tamanho (o celular girou): a vista volta a mostrar a tela inteira.
        _frameSize = size;
        _pointer = _clampRemote(_pointer);
        _showWhole();
      }
    });
    if (_decodeAgain) {
      _decodeAgain = false;
      unawaited(_decode());
    }
  }

  // Geometria: a região é a tela escolhida (ou o quadro inteiro); o zoom 1 a mostra inteira na tela do celular
  // sem teclado. Com ele aberto, a imagem continua do mesmo tamanho e a vista mostra a parte do ponteiro; a
  // pinça a reduz até caber no que sobrou (T-268).

  Rect get _region {
    final frame = Offset.zero & _frameSize;
    final monitors = c.remoteMonitors;
    if (_screen case final index? when index < monitors.length) {
      final m = monitors[index];
      final rect = Rect.fromLTWH(m.left.toDouble(), m.top.toDouble(), m.width.toDouble(), m.height.toDouble());
      final inside = rect.intersect(frame);
      if (!inside.isEmpty) {
        return inside;
      }
    }
    return frame;
  }

  _View get _transform => _View(_device, _view, _region, _zoom, _center);

  void _setCenter(Offset center) => _center = _View(_device, _view, _region, _zoom, center).center;

  void _showWhole({double zoom = 1}) {
    _zoom = zoom;
    _center = null;
    if (_region.contains(_pointer)) {
      _reveal();
    }
  }

  /// O teclado e a barra de teclas tiram a parte de baixo da vista: o alto da imagem fica onde estava e, se o
  /// ponteiro estava à vista, continua. Quem olhava outra parte da imagem não é tirado dela.
  void _onView(Size device, Size view) {
    if (device == _device && view == _view) {
      return;
    }
    final before = _transform;
    final seen = (Offset.zero & _view).contains(before.toLocal(_pointer));
    final rotated = device != _device;
    _device = device;
    _view = view;
    if (!rotated) {
      _setCenter(before.toRemote(Offset.zero) + view.center(Offset.zero) / _transform.scale);
    }
    if (seen) {
      _reveal();
    }
  }

  /// Sobe a imagem até o ponteiro sair de baixo do que abriu, com um terço da vista de folga para o que for
  /// digitado depois dele. A folga cresce com o que abriu, para a imagem subir junto com o teclado, sem salto.
  void _reveal() => _follow(bottom: math.min(_view.height / 3, _device.height - _view.height));

  Offset _toRemote(Offset local) => _clampRemote(_transform.toRemote(local));

  Offset _clampRemote(Offset p) {
    final region = _region;
    return Offset(
      p.dx.clamp(region.left, math.max(region.left, region.right - 1)),
      p.dy.clamp(region.top, math.max(region.top, region.bottom - 1)),
    );
  }

  void _moveTo(Offset remote) {
    _pointer = _clampRemote(remote);
    _core.sendMouseMove(_id, _pointer.dx.round(), _pointer.dy.round());
  }

  void _click(MouseButtonKind button, Offset remote) {
    _moveTo(remote);
    _core.sendMouseButton(_id, button, true);
    _core.sendMouseButton(_id, button, false);
    _modifiers.consumed();
    setState(() {});
  }

  /// Com a imagem maior que a vista, ela anda para o ponteiro não sair dela.
  void _follow({double bottom = 32}) {
    final t = _transform;
    final local = t.toLocal(_pointer);
    const margin = 32.0;
    var dx = 0.0;
    var dy = 0.0;
    if (local.dx < margin) {
      dx = local.dx - margin;
    } else if (local.dx > _view.width - margin) {
      dx = local.dx - (_view.width - margin);
    }
    if (local.dy < margin) {
      dy = local.dy - margin;
    } else if (local.dy > _view.height - bottom) {
      dy = local.dy - (_view.height - bottom);
    }
    if (dx != 0 || dy != 0) {
      _setCenter(t.center + Offset(dx, dy) / t.scale);
    }
  }

  // Gestos.

  void _onPointerDown(PointerDownEvent e) {
    if (e.kind == PointerDeviceKind.mouse) {
      _moveTo(_toRemote(e.localPosition));
      _syncButtons(e.buttons);
      return;
    }
    _touches[e.pointer] = e.localPosition;
    switch (_touches.length) {
      case 1:
        _gesture = _Gesture.pending;
        _start = e.localPosition;
        _last = e.localPosition;
        _holdTimer?.cancel();
        _holdTimer = Timer(_longPress, _onHold);
      case 2:
        _cancelGesture();
        _beginTwo();
      default:
        _cancelGesture();
        _gesture = _Gesture.ignored;
    }
  }

  void _onPointerMove(PointerMoveEvent e) {
    if (e.kind == PointerDeviceKind.mouse) {
      _moveTo(_toRemote(e.localPosition));
      _syncButtons(e.buttons);
      setState(() {});
      return;
    }
    if (!_touches.containsKey(e.pointer)) {
      return;
    }
    _touches[e.pointer] = e.localPosition;
    final position = e.localPosition;
    switch (_gesture) {
      case _Gesture.pending when (position - _start).distance > _slop:
        _holdTimer?.cancel();
        _gesture = _Gesture.moving;
        _moveBy(position - _start);
        _last = position;
      case _Gesture.moving:
        _moveBy(position - _last);
        _last = position;
      case _Gesture.held when (position - _start).distance > _slop:
        // Toque longo e arraste: o botão esquerdo desce onde o toque começou.
        _moveTo(_input == TouchInput.direct ? _toRemote(_start) : _pointer);
        _core.sendMouseButton(_id, MouseButtonKind.left, true);
        _leftDown = true;
        _gesture = _Gesture.dragging;
        _drag(position);
      case _Gesture.dragging:
        _drag(position);
      case _Gesture.two:
        _updateTwo();
      default:
    }
  }

  void _onPointerUp(PointerUpEvent e) {
    if (e.kind == PointerDeviceKind.mouse) {
      _syncButtons(0);
      return;
    }
    if (_touches.remove(e.pointer) == null) {
      return;
    }
    switch (_gesture) {
      case _Gesture.pending:
        _holdTimer?.cancel();
        _tap();
      case _Gesture.held:
        _click(MouseButtonKind.right, _input == TouchInput.direct ? _toRemote(_start) : _pointer);
      case _Gesture.dragging:
        _releaseLeft();
      // Com um dedo ainda na tela o gesto segue de dois, que não anda com um só: ele não vira toque nem
      // arraste, e o toque com dois dedos se decide quando o último sai.
      case _Gesture.two when _touches.isEmpty:
        final quick = DateTime.now().difference(_twoStarted) < _twoFingerTap;
        if (_two == _TwoFingers.undecided && quick) {
          _click(MouseButtonKind.right, _input == TouchInput.direct ? _toRemote(_twoFocal) : _pointer);
        }
      default:
    }
    if (_touches.isEmpty) {
      _gesture = _Gesture.none;
    }
  }

  void _onPointerCancel(PointerCancelEvent e) {
    if (e.kind == PointerDeviceKind.mouse) {
      _syncButtons(0);
      return;
    }
    _touches.remove(e.pointer);
    _cancelGesture();
    if (_touches.isEmpty) {
      _gesture = _Gesture.none;
    }
  }

  void _onPointerHover(PointerHoverEvent e) {
    if (e.kind == PointerDeviceKind.mouse) {
      _moveTo(_toRemote(e.localPosition));
      setState(() {});
    }
  }

  void _onPointerSignal(PointerSignalEvent e) {
    if (e is PointerScrollEvent) {
      _moveTo(_toRemote(e.localPosition));
      if (e.scrollDelta.dy != 0) {
        _core.sendWheel(_id, vertical: true, delta: (-e.scrollDelta.dy * 1.2).round().clamp(-480, 480));
      }
      if (e.scrollDelta.dx != 0) {
        _core.sendWheel(_id, vertical: false, delta: (e.scrollDelta.dx * 1.2).round().clamp(-480, 480));
      }
    }
  }

  void _syncButtons(int buttons) {
    const map = {
      kPrimaryMouseButton: MouseButtonKind.left,
      kSecondaryMouseButton: MouseButtonKind.right,
      kMiddleMouseButton: MouseButtonKind.middle,
    };
    map.forEach((mask, button) {
      final was = _mouseButtons & mask != 0;
      final now = buttons & mask != 0;
      if (was != now) {
        _core.sendMouseButton(_id, button, now);
        if (!now) {
          _modifiers.consumed();
        }
      }
    });
    _mouseButtons = buttons;
  }

  void _onHold() {
    if (_gesture != _Gesture.pending) {
      return;
    }
    _gesture = _Gesture.held;
    unawaited(HapticFeedback.mediumImpact());
    if (_input == TouchInput.direct) {
      _moveTo(_toRemote(_start));
      setState(() {});
    }
  }

  void _tap() {
    if (_input == TouchInput.trackpad) {
      _click(MouseButtonKind.left, _pointer);
      return;
    }
    // Dois toques quase no mesmo lugar caem no mesmo ponto do host, para o clique duplo valer mesmo com o
    // dedo tremendo alguns pixels na tela reduzida.
    final now = DateTime.now();
    var target = _toRemote(_start);
    if (_lastTapAt != null &&
        now.difference(_lastTapAt!) < ModifierKeys.doubleTap &&
        (_start - _lastTapLocal!).distance < 24) {
      target = _lastTapRemote!;
    }
    _lastTapAt = now;
    _lastTapLocal = _start;
    _lastTapRemote = target;
    _click(MouseButtonKind.left, target);
  }

  void _moveBy(Offset delta) {
    final t = _transform;
    if (_input == TouchInput.trackpad) {
      _moveTo(_pointer + delta * _pointerSpeed / t.scale);
      _follow();
    } else {
      _setCenter(t.center - delta / t.scale);
    }
    setState(() {});
  }

  void _drag(Offset position) {
    if (_input == TouchInput.direct) {
      _moveTo(_toRemote(position));
    } else {
      _moveTo(_pointer + (position - _last) * _pointerSpeed / _transform.scale);
      _follow();
    }
    _last = position;
    setState(() {});
  }

  void _releaseLeft() {
    if (_leftDown) {
      _leftDown = false;
      _core.sendMouseButton(_id, MouseButtonKind.left, false);
      _modifiers.consumed();
    }
  }

  void _cancelGesture() {
    _holdTimer?.cancel();
    _releaseLeft();
  }

  void _beginTwo() {
    final points = _touches.values.toList();
    _gesture = _Gesture.two;
    _two = _TwoFingers.undecided;
    _twoDistance = math.max(1, (points[0] - points[1]).distance);
    _twoZoom = _transform.zoom;
    _twoFocal = (points[0] + points[1]) / 2;
    _twoLastFocal = _twoFocal;
    _twoAnchor = _transform.toRemote(_twoFocal);
    _twoStarted = DateTime.now();
    _wheelX = 0;
    _wheelY = 0;
  }

  void _updateTwo() {
    final points = _touches.values.toList();
    if (points.length < 2) {
      return;
    }
    final distance = (points[0] - points[1]).distance;
    final focal = (points[0] + points[1]) / 2;
    final ratio = distance / _twoDistance;
    if (_two == _TwoFingers.undecided) {
      if ((ratio - 1).abs() > 0.08) {
        _two = _TwoFingers.pinch;
      } else if ((focal - _twoFocal).distance > _slop) {
        _two = _TwoFingers.scroll;
        // A roda vai para a janela sob os dedos.
        if (_input == TouchInput.direct) {
          _moveTo(_toRemote(_twoFocal));
        }
      }
    }
    switch (_two) {
      case _TwoFingers.pinch:
        // O ponto do host sob os dedos fica sob os dedos: a pinça amplia e arrasta ao mesmo tempo.
        _zoom = (_twoZoom * ratio).clamp(_transform.minZoom, _maxZoom);
        _setCenter(_twoAnchor - (focal - _view.center(Offset.zero)) / _transform.scale);
        setState(() {});
      case _TwoFingers.scroll:
        // Medida em pixels do host, como o resto do toque: com a tela inteira do host no celular, cada pixel do
        // dedo vale vários do host, e a rolagem por pixel do celular mal andava (T-259).
        final units = (focal - _twoLastFocal) * _wheelPerPixel * _services.prefs.scrollSpeed / _transform.scale;
        _wheelY += units.dy;
        _wheelX -= units.dx;
        _flushWheel();
      case _TwoFingers.undecided:
    }
    _twoLastFocal = focal;
  }

  /// O gesto rápido passa de quatro degraus num movimento só: vai em pedaços, sem perder o resto.
  void _flushWheel() {
    while (_wheelY.abs() >= 30) {
      final delta = _wheelY.round().clamp(-480, 480);
      _core.sendWheel(_id, vertical: true, delta: delta);
      _wheelY -= delta;
    }
    while (_wheelX.abs() >= 30) {
      final delta = _wheelX.round().clamp(-480, 480);
      _core.sendWheel(_id, vertical: false, delta: delta);
      _wheelX -= delta;
    }
  }

  // Teclado.

  void _tapScancode(int scancode) {
    _core.sendScancode(_id, scancode, true);
    _core.sendScancode(_id, scancode, false);
  }

  void _onExtraKey(int scancode, bool pressed) {
    _core.sendScancode(_id, scancode, pressed);
    if (!pressed) {
      _modifiers.consumed();
    }
  }

  void _typeText(String text) {
    for (final rune in text.runes) {
      final char = String.fromCharCode(rune);
      if (char == '\n') {
        _tapScancode(Scancodes.enter);
        continue;
      }
      if (char == '\t') {
        _tapScancode(Scancodes.tab);
        continue;
      }
      if (_modifiers.shortcut) {
        if (usKey(char) case final key?) {
          final shift = key.shift && !_modifiers.isActive(Modifier.shift);
          if (shift) {
            _core.sendScancode(_id, Scancodes.shift, true);
          }
          _tapScancode(key.scancode);
          if (shift) {
            _core.sendScancode(_id, Scancodes.shift, false);
          }
          continue;
        }
      }
      var codepoint = rune;
      if (_modifiers.isActive(Modifier.shift)) {
        codepoint = char.toUpperCase().runes.first;
      }
      _core.sendUnicode(_id, codepoint, true);
      _core.sendUnicode(_id, codepoint, false);
    }
    _modifiers.consumed();
  }

  void _backspace() {
    _tapScancode(Scancodes.backspace);
    _modifiers.consumed();
  }

  /// Teclado físico ligado ao celular: como no desktop, pela posição da tecla, e com Ctrl+C valendo. A tecla
  /// tratada aqui não chega ao campo do teclado do celular, mesmo aberto, e assim não vai duas vezes.
  KeyEventResult _onHardwareKey(FocusNode node, KeyEvent event) {
    final pressed = event is KeyDownEvent || event is KeyRepeatEvent;
    var sent = _core.sendKeyUsb(_id, event.physicalKey.usbHidUsage, pressed);
    // O teclado do celular manda o Enter (alguns, também Tab, Esc e setas) como tecla sem posição física, que o
    // Flutter põe fora do USB HID; pelo caractere, o Enter iria como o Unicode "\n", que o host ignora.
    if (_softKeyScancodes[event.logicalKey] case final scancode? when !sent) {
      _core.sendScancode(_id, scancode, pressed);
      sent = true;
    }
    if (sent) {
      if (!pressed) {
        _modifiers.consumed();
      }
      return KeyEventResult.handled;
    }
    final character = event.character;
    if (pressed && character != null && character.isNotEmpty) {
      for (final rune in character.runes) {
        _core.sendUnicode(_id, rune, true);
        _core.sendUnicode(_id, rune, false);
      }
      _modifiers.consumed();
      return KeyEventResult.handled;
    }
    return KeyEventResult.ignored;
  }

  void _toggleKeyboard() {
    if (_keyboardOpen) {
      // O foco volta para a sessão, e não para a rota: senão o teclado físico deixa de chegar ao host.
      _sessionFocus.requestFocus();
    } else {
      _keyboardHidden = false;
      _keyboardFocus.requestFocus();
      unawaited(SystemChannels.textInput.invokeMethod<void>('TextInput.show'));
    }
    setState(() {});
  }

  void _onMenuOpened() {
    _menuView = _view;
    // Ao fechar, o menu devolve o foco a quem o tinha, e isso reabriria o teclado que a pessoa fechou.
    if (_keyboardHidden) {
      _sessionFocus.requestFocus();
    }
  }

  // Ações da barra.

  void _selectScreen(int? index) {
    setState(() {
      _screen = index;
      if (index != null && _input == TouchInput.trackpad) {
        _moveTo(_region.center);
      }
      _showWhole();
    });
  }

  void _nextScreen() {
    final count = c.remoteMonitors.length;
    _selectScreen(_screen == null ? 0 : (_screen! + 1) % count);
  }

  void _toggleInput() {
    final l = AppLocalizations.of(context);
    setState(() => _input = _input == TouchInput.direct ? TouchInput.trackpad : TouchInput.direct);
    if (_input == TouchInput.trackpad) {
      // O ponteiro aparece no meio do que está na tela, onde o dedo o encontra.
      _moveTo(_transform.center);
    }
    ScaffoldMessenger.of(context)
      ..hideCurrentSnackBar()
      ..showSnackBar(SnackBar(content: Text(_input == TouchInput.direct ? l.touchModeHelp : l.trackpadModeHelp)));
  }

  /// A tela inteira do host no espaço livre, inclusive acima do teclado aberto.
  void _fit() => setState(() => _showWhole(zoom: _View(_device, _menuView, _region, 1, null).minZoom));

  Future<void> _disconnect() async {
    final l = AppLocalizations.of(context);
    final ok = await confirm(context, title: l.disconnectTitle, body: l.disconnectBody, action: l.disconnect);
    if (!ok) {
      return;
    }
    _closing = true;
    try {
      await _core.disconnect(_id);
    } catch (_) {
      // Conexão já encerrada.
    }
    if (mounted) {
      Navigator.of(context).pop();
    }
  }

  void _openPanel() {
    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      showDragHandle: true,
      builder: (context) => SizedBox(
        height: MediaQuery.sizeOf(context).height * 0.7,
        child: ListenableBuilder(
          listenable: c,
          builder: (context, _) => SessionPanel(
            controller: c,
            captureActive: true,
            textMode: false,
            onToggleCapture: () {},
            onToggleTextMode: (_) {},
            onSpecialKeys: (sequence) {
              for (final (scancode, pressed) in sequence) {
                _core.sendScancode(_id, scancode, pressed);
              }
            },
            onCtrlAltDel: () => _core.sendCtrlAltDel(_id),
            textureStats: null,
            rasterP95Us: () => null,
            usingTexture: false,
            showKeyboardOptions: false,
          ),
        ),
      ),
    );
  }

  void _showHelp() {
    final l = AppLocalizations.of(context);
    showModalBottomSheet<void>(
      context: context,
      showDragHandle: true,
      builder: (context) => SafeArea(
        child: ListView(
          shrinkWrap: true,
          padding: const EdgeInsets.fromLTRB(16, 0, 16, 16),
          children: [
            ListTile(
              leading: const Icon(Icons.touch_app_outlined),
              title: Text(l.touchMode),
              subtitle: Text(l.touchModeHelp),
            ),
            ListTile(
              leading: const Icon(Icons.mouse_outlined),
              title: Text(l.trackpadMode),
              subtitle: Text(l.trackpadModeHelp),
            ),
            ListTile(
              leading: const Icon(Icons.keyboard_command_key),
              title: Text(l.extraKeys),
              subtitle: Text(l.extraKeysHelp),
            ),
          ],
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final waiting = _image == null;
    return Scaffold(
      backgroundColor: Colors.black,
      body: Focus(
        focusNode: _sessionFocus,
        autofocus: true,
        onKeyEvent: _onHardwareKey,
        child: Column(
          children: [
            Expanded(
              child: Stack(
                children: [
                  Positioned.fill(
                    child: Semantics(
                      label: l.remoteScreenLabel(c.profile.name),
                      child: LayoutBuilder(
                        builder: (context, constraints) {
                          _onView(MediaQuery.sizeOf(context), constraints.biggest);
                          return Listener(
                            key: const Key('remote-screen'),
                            behavior: HitTestBehavior.opaque,
                            onPointerDown: _onPointerDown,
                            onPointerMove: _onPointerMove,
                            onPointerUp: _onPointerUp,
                            onPointerCancel: _onPointerCancel,
                            onPointerHover: _onPointerHover,
                            onPointerSignal: _onPointerSignal,
                            child: CustomPaint(
                              size: Size.infinite,
                              painter: _FramePainter(
                                image: _image,
                                view: _transform,
                                region: _region,
                                pointer: waiting || _cursorHidden ? null : _transform.toLocal(_pointer),
                                cursor: _cursorImage,
                                cursorShape: _cursorShape,
                              ),
                            ),
                          );
                        },
                      ),
                    ),
                  ),
                  if (waiting) Center(child: CircularProgressIndicator(semanticsLabel: l.waitingFirstFrame)),
                  Positioned(
                    left: 0,
                    bottom: 0,
                    child: SoftKeyboardSink(focusNode: _keyboardFocus, onText: _typeText, onBackspace: _backspace),
                  ),
                  if (_toolbar) _toolbarWidget(l) else _showToolbarButton(l),
                  if (_services.prefs.showMetrics && c.phase == ConnectionPhase.connected)
                    Positioned(
                      left: 8,
                      bottom: 8,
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
                  if (c.lastWarning case final warning?)
                    Positioned(
                      left: 16,
                      right: 16,
                      bottom: 16,
                      child: SafeArea(
                        child: ReasonCard(
                          code: warning.code,
                          fallbackMessage: warning.message,
                          actions: [
                            TextButton(onPressed: () => setState(() => c.lastWarning = null), child: Text(l.close)),
                          ],
                        ),
                      ),
                    ),
                  if (c.phase == ConnectionPhase.reconnecting) ReconnectingOverlay(controller: c),
                  if (c.phase == ConnectionPhase.failed)
                    Center(
                      child: SingleChildScrollView(
                        padding: const EdgeInsets.all(16),
                        child: ReasonCard(
                          code: c.failure?.code ?? 'ED-NET-001',
                          fallbackMessage: c.failure?.message,
                          actions: [
                            FilledButton(onPressed: () => _core.reconnect(_id), child: Text(l.reconnect)),
                            OutlinedButton(onPressed: () => Navigator.of(context).pop(), child: Text(l.close)),
                          ],
                        ),
                      ),
                    ),
                ],
              ),
            ),
            if (_extraKeys)
              SafeArea(
                top: false,
                child: ExtraKeysBar(
                  modifiers: _modifiers,
                  onKey: _onExtraKey,
                  onCtrlAltDel: () => _core.sendCtrlAltDel(_id),
                ),
              ),
          ],
        ),
      ),
    );
  }

  /// Alinhamento: -1 e 1 são as bordas do espaço que sobra em volta da barra, que assim segue o dedo.
  void _moveToolbar(DragUpdateDetails details) {
    final size = _toolbarKey.currentContext?.size;
    if (size == null) {
      return;
    }
    final freeWidth = math.max(1.0, _view.width - size.width);
    final freeHeight = math.max(1.0, _view.height - size.height);
    setState(() {
      _anchor = Alignment(
        (_anchor.x + details.delta.dx * 2 / freeWidth).clamp(-1, 1),
        (_anchor.y + details.delta.dy * 2 / freeHeight).clamp(-1, 1),
      );
    });
  }

  void _keepToolbarPlace(DragEndDetails _) =>
      unawaited(_services.updatePrefs(_services.prefs.copyWith(toolbarAnchor: _anchor)));

  /// A barra e a bolha ficam no mesmo ponto, e qualquer uma se arrasta de onde for tocada.
  Widget _floating(Widget child) => Align(
    alignment: _anchor,
    child: SafeArea(
      key: _toolbarKey,
      child: Padding(
        padding: const EdgeInsets.all(8),
        child: GestureDetector(onPanUpdate: _moveToolbar, onPanEnd: _keepToolbarPlace, child: child),
      ),
    ),
  );

  Widget _showToolbarButton(AppLocalizations l) => _floating(
    IconButton.filled(
      key: const Key('show-toolbar'),
      tooltip: c.microphoneLive ? '${l.microphoneInUse}. ${l.showToolbar}' : l.showToolbar,
      style: IconButton.styleFrom(backgroundColor: Colors.black54, foregroundColor: Colors.white),
      icon: c.microphoneLive ? const Icon(Icons.mic, color: Colors.redAccent) : const Icon(Icons.more_horiz),
      onPressed: () => setState(() => _toolbar = true),
    ),
  );

  /// Só a largura dos botões; numa tela estreita, quebra em duas linhas em vez de sair da tela.
  Widget _toolbarWidget(AppLocalizations l) {
    final monitors = c.remoteMonitors;
    final compact = IconButton.styleFrom(tapTargetSize: MaterialTapTargetSize.shrinkWrap);
    return _floating(
      Material(
        key: const Key('session-toolbar'),
        color: Colors.black54,
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(24)),
        clipBehavior: Clip.antiAlias,
        child: ConstrainedBox(
          constraints: BoxConstraints(maxWidth: math.max(56, _view.width - 16)),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 4, vertical: 2),
            child: IconTheme.merge(
              data: const IconThemeData(color: Colors.white),
              child: Wrap(
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Tooltip(
                    message: l.moveToolbar,
                    child: const Padding(
                      padding: EdgeInsets.symmetric(horizontal: 2),
                      child: Icon(Icons.drag_indicator, color: Colors.white70),
                    ),
                  ),
                  IconButton(
                    style: compact,
                    tooltip: l.back,
                    icon: const Icon(Icons.arrow_back),
                    onPressed: () => Navigator.of(context).maybePop(),
                  ),
                  if (monitors.length > 1) ...[
                    PopupMenuButton<int>(
                      key: const Key('screen-menu'),
                      style: compact,
                      tooltip: l.remoteScreens,
                      icon: const Icon(Icons.desktop_windows_outlined),
                      initialValue: _screen ?? -1,
                      onOpened: _onMenuOpened,
                      onSelected: (value) => _selectScreen(value < 0 ? null : value),
                      itemBuilder: (_) => [
                        PopupMenuItem(value: -1, child: Text(l.allScreens)),
                        for (var i = 0; i < monitors.length; i++)
                          PopupMenuItem(
                            value: i,
                            child: Text(monitors[i].primary ? l.primaryScreen(i + 1) : l.screenNumber(i + 1)),
                          ),
                      ],
                    ),
                    IconButton(
                      key: const Key('next-screen'),
                      style: compact,
                      tooltip: l.nextScreen,
                      icon: const Icon(Icons.navigate_next),
                      onPressed: _nextScreen,
                    ),
                  ],
                  IconButton(
                    key: const Key('input-mode'),
                    style: compact,
                    tooltip: _input == TouchInput.direct ? l.touchMode : l.trackpadMode,
                    icon: Icon(_input == TouchInput.direct ? Icons.touch_app_outlined : Icons.mouse_outlined),
                    onPressed: _toggleInput,
                  ),
                  IconButton(
                    key: const Key('toggle-keyboard'),
                    style: compact,
                    tooltip: l.showKeyboard,
                    isSelected: _keyboardOpen,
                    icon: const Icon(Icons.keyboard_outlined),
                    selectedIcon: const Icon(Icons.keyboard_hide_outlined),
                    onPressed: _toggleKeyboard,
                  ),
                  IconButton(
                    key: const Key('toggle-extra-keys'),
                    style: compact,
                    tooltip: l.extraKeys,
                    isSelected: _extraKeys,
                    icon: const Icon(Icons.keyboard_command_key),
                    onPressed: () => setState(() => _extraKeys = !_extraKeys),
                  ),
                  if (c.hasMicrophone)
                    MicrophoneButton(
                      controller: c,
                      style: compact,
                      onPressed: () => _core.setMicMuted(_id, !c.micMuted),
                    ),
                  PopupMenuButton<String>(
                    key: const Key('session-more'),
                    style: compact,
                    tooltip: l.moreActions,
                    icon: const Icon(Icons.more_vert),
                    onOpened: _onMenuOpened,
                    onSelected: (value) => switch (value) {
                      'fit' => _fit(),
                      'cad' => _core.sendCtrlAltDel(_id),
                      'panel' => _openPanel(),
                      'help' => _showHelp(),
                      'disconnect' => unawaited(_disconnect()),
                      _ => null,
                    },
                    itemBuilder: (context) => [
                      // O nome do computador saiu da barra para ela caber nos botões; fica no alto do menu.
                      PopupMenuItem(
                        enabled: false,
                        child: Text(
                          c.profile.name,
                          overflow: TextOverflow.ellipsis,
                          style: Theme.of(context).textTheme.titleSmall,
                        ),
                      ),
                      const PopupMenuDivider(),
                      PopupMenuItem(value: 'fit', child: Text(l.fitToScreen)),
                      const PopupMenuItem(value: 'cad', child: Text('Ctrl+Alt+Del')),
                      PopupMenuItem(value: 'panel', child: Text(l.sessionPanel)),
                      PopupMenuItem(value: 'help', child: Text(l.gestureHelp)),
                      PopupMenuItem(value: 'disconnect', child: Text(l.disconnect)),
                    ],
                  ),
                  IconButton(
                    key: const Key('hide-toolbar'),
                    style: compact,
                    tooltip: l.hideToolbar,
                    icon: const Icon(Icons.close_fullscreen),
                    onPressed: () => setState(() => _toolbar = false),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

/// Transformação entre a tela do celular e o quadro: a escala em que a região cabe na tela inteira do aparelho
/// (`device`), vezes o zoom, e o centro preso para a imagem não sair da região. A vista é a parte livre da
/// tela, e a imagem nunca fica menor do que caber inteira nela.
class _View {
  _View(Size device, this.viewport, this.region, double zoom, Offset? center) {
    final whole = _fit(device);
    minZoom = math.min(1, _fit(viewport) / whole);
    this.zoom = math.max(zoom, minZoom);
    scale = whole * this.zoom;
    this.center = _clamp(center ?? region.topCenter);
  }

  final Size viewport;
  final Rect region;
  late final double minZoom;
  late final double zoom;
  late final double scale;
  late final Offset center;

  double _fit(Size size) =>
      size.isEmpty || region.isEmpty ? 1 : math.min(size.width / region.width, size.height / region.height);

  Offset get _middle => viewport.center(Offset.zero);

  Offset toRemote(Offset local) => center + (local - _middle) / scale;

  Offset toLocal(Offset remote) => _middle + (remote - center) * scale;

  Offset _clamp(Offset c) {
    double axis(double value, double low, double high, double half) =>
        high - low <= 2 * half ? (low + high) / 2 : value.clamp(low + half, high - half);
    final halfWidth = viewport.width / scale / 2;
    final halfHeight = viewport.height / scale / 2;
    return Offset(axis(c.dx, region.left, region.right, halfWidth), axis(c.dy, region.top, region.bottom, halfHeight));
  }
}

class _FramePainter extends CustomPainter {
  _FramePainter({
    required this.image,
    required this.view,
    required this.region,
    required this.pointer,
    required this.cursor,
    required this.cursorShape,
  });

  final ui.Image? image;
  final _View view;
  final Rect region;
  final Offset? pointer;
  final ui.Image? cursor;
  final HostCursorImage? cursorShape;

  /// O cursor do host no tamanho de um dedo, seja qual for o zoom.
  static const _cursorScale = 0.75;

  @override
  void paint(Canvas canvas, Size size) {
    canvas.drawRect(Offset.zero & size, Paint()..color = Colors.black);
    final image = this.image;
    if (image == null) {
      return;
    }
    final topLeft = view.toLocal(region.topLeft);
    final bottomRight = view.toLocal(region.bottomRight);
    canvas
      ..save()
      ..clipRect(Rect.fromPoints(topLeft, bottomRight))
      ..translate(size.width / 2, size.height / 2)
      ..scale(view.scale)
      ..translate(-view.center.dx, -view.center.dy)
      ..drawImage(image, Offset.zero, Paint()..filterQuality = FilterQuality.medium)
      ..restore();
    final at = pointer;
    if (at == null) {
      return;
    }
    final shape = cursorShape;
    if (cursor != null && shape != null) {
      canvas
        ..save()
        ..translate(at.dx, at.dy)
        ..scale(_cursorScale)
        ..drawImage(cursor!, Offset(-shape.hotX.toDouble(), -shape.hotY.toDouble()), Paint())
        ..restore();
      return;
    }
    final arrow = Path()
      ..moveTo(at.dx, at.dy)
      ..lineTo(at.dx, at.dy + 18)
      ..lineTo(at.dx + 5, at.dy + 14)
      ..lineTo(at.dx + 9, at.dy + 22)
      ..lineTo(at.dx + 12, at.dy + 20)
      ..lineTo(at.dx + 8, at.dy + 13)
      ..lineTo(at.dx + 14, at.dy + 13)
      ..close();
    canvas
      ..drawPath(arrow, Paint()..color = Colors.white)
      ..drawPath(
        arrow,
        Paint()
          ..color = Colors.black
          ..style = PaintingStyle.stroke
          ..strokeWidth = 1.2,
      );
  }

  @override
  bool shouldRepaint(_FramePainter old) =>
      old.image != image ||
      old.view.scale != view.scale ||
      old.view.center != view.center ||
      old.region != region ||
      old.pointer != pointer ||
      old.cursor != cursor;
}
