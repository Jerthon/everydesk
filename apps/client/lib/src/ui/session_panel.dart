import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';
import '../app/services.dart';
import '../core/models.dart';
import 'control_plane.dart';
import 'widgets/common.dart';

/// Barra lateral da sessão: estado Privado/Compartilhado, liberação da
/// tela física, áudio, clipboard e teclas especiais.
class SessionPanel extends StatelessWidget {
  const SessionPanel({
    super.key,
    required this.controller,
    required this.captureActive,
    required this.textMode,
    required this.onToggleCapture,
    required this.onToggleTextMode,
    required this.onSpecialKeys,
    required this.onCtrlAltDel,
    required this.textureStats,
    required this.rasterP95Us,
    required this.usingTexture,
    this.showKeyboardOptions = true,
  });

  final ConnectionController controller;
  final bool captureActive;
  final bool textMode;
  final VoidCallback onToggleCapture;
  final ValueChanged<bool> onToggleTextMode;
  final void Function(List<(int, bool)> sequence) onSpecialKeys;
  final VoidCallback onCtrlAltDel;
  final Future<Map<Object?, Object?>?> Function()? textureStats;
  final int? Function() rasterP95Us;
  final bool usingTexture;

  /// Captura de atalhos e modo texto só existem com teclado físico (desktop).
  final bool showKeyboardOptions;

  // Scancodes PS/2 set 1: Win esquerdo, Tab, Alt esquerdo, Esc, Print Screen.
  static const _win = 0xE05B;
  static const _alt = 0x38;
  static const _tab = 0x0F;
  static const _esc = 0x01;
  static const _prtsc = 0xE037;

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final services = AppScope.of(context);
    final mode = controller.sessionMode;
    return Material(
      elevation: 2,
      child: FocusTraversalGroup(
        child: ListView(
          padding: const EdgeInsets.all(12),
          children: [
            _Header(l.panelPrivacy),
            if (controller.cpSessionId == null) ...[
              _PrivacyStatus(mode: mode),
              const SizedBox(height: 8),
              OutlinedButton.icon(
                onPressed: null,
                icon: const Icon(Icons.screen_share_outlined),
                label: Text(l.sharePhysicalScreen),
              ),
              Text(l.shareNeedsControlPlane, style: Theme.of(context).textTheme.bodySmall),
            ] else
              _CorporatePrivacy(controller: controller),
            const Divider(height: 24),
            _Header(l.panelKeyboard),
            SwitchListTile(
              contentPadding: EdgeInsets.zero,
              value: controller.viewOnly,
              onChanged: (on) async {
                try {
                  await services.core.setViewOnly(controller.id, on);
                  controller.setViewOnly(on);
                } on EdError catch (e) {
                  if (context.mounted) {
                    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(errorText(context, e))));
                  }
                }
              },
              title: Text(l.viewOnly),
              subtitle: Text(l.viewOnlyHelp),
            ),
            if (showKeyboardOptions) ...[
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                value: captureActive,
                onChanged: (_) => onToggleCapture(),
                title: Text(l.captureShortcuts),
                subtitle: Text(l.releaseKeyHint(services.prefs.releaseKey.name)),
              ),
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                value: textMode,
                onChanged: onToggleTextMode,
                title: Text(l.textMode),
                subtitle: Text(l.textModeHelp),
              ),
            ],
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                ActionChip(label: const Text('Ctrl+Alt+Del'), onPressed: onCtrlAltDel),
                ActionChip(label: Text(l.keyWin), onPressed: () => onSpecialKeys([(_win, true), (_win, false)])),
                ActionChip(
                  label: const Text('Alt+Tab'),
                  onPressed: () => onSpecialKeys([(_alt, true), (_tab, true), (_tab, false), (_alt, false)]),
                ),
                ActionChip(label: const Text('Esc'), onPressed: () => onSpecialKeys([(_esc, true), (_esc, false)])),
                ActionChip(
                  label: const Text('PrtSc'),
                  onPressed: () => onSpecialKeys([(_prtsc, true), (_prtsc, false)]),
                ),
              ],
            ),
            const Divider(height: 24),
            _Header(l.panelAudio),
            SwitchListTile(
              contentPadding: EdgeInsets.zero,
              value: controller.hasMicrophone && !controller.micMuted,
              onChanged: _microphoneFixed
                  ? null
                  : (on) async {
                      try {
                        if (on && !controller.hasMicrophone) {
                          await services.enableMicrophone(controller);
                        } else {
                          await services.core.setMicMuted(controller.id, !on);
                        }
                      } on EdError catch (e) {
                        if (context.mounted) {
                          ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(errorText(context, e))));
                        }
                      }
                    },
              title: Text(l.microphone),
              subtitle: Text(l.microphoneState(_microphoneState)),
            ),
            if (controller.hasMicrophone) Text(l.microphoneSourceHint, style: Theme.of(context).textTheme.bodySmall),
            ListTile(
              contentPadding: EdgeInsets.zero,
              leading: const Icon(Icons.volume_up_outlined),
              title: Text(l.remoteAudio),
              subtitle: Text(_channelText(l, 'rdpsnd')),
            ),
            ListTile(
              contentPadding: EdgeInsets.zero,
              leading: const Icon(Icons.videocam_outlined),
              title: Text(l.camera),
              subtitle: Text(_channelText(l, 'rdpecam')),
            ),
            Text(l.audioDevicesNote, style: Theme.of(context).textTheme.bodySmall),
            const Divider(height: 24),
            _Header(l.panelClipboard),
            ListTile(
              contentPadding: EdgeInsets.zero,
              leading: const Icon(Icons.content_paste_outlined),
              title: Text(l.clipboard),
              subtitle: Text(_channelText(l, 'cliprdr')),
            ),
            if (controller.phase == ConnectionPhase.connected && controller.knownFeatures != null)
              Text(l.clipboardDirections(_clipboardDirection()), style: Theme.of(context).textTheme.bodySmall),
            const SizedBox(height: 12),
            if (controller.knownFeatures != null) _FilesBlock(controller: controller),
            const Divider(height: 24),
            _Header(l.panelConnection),
            SessionMetrics(controller: controller),
            ExpansionTile(
              tilePadding: EdgeInsets.zero,
              title: Text(l.videoDiagnostics),
              children: [_VideoStats(textureStats: textureStats, rasterP95Us: rasterP95Us, usingTexture: usingTexture)],
            ),
          ],
        ),
      ),
    );
  }

  String get _microphoneState {
    final state = controller.channels['audin'] ?? 'not_requested';
    return controller.hasMicrophone && controller.micMuted ? 'muted' : state;
  }

  /// Ligar daqui não mudaria nada.
  bool get _microphoneFixed =>
      const {'blocked_by_policy', 'unsupported_by_engine', 'refused_by_server'}.contains(_microphoneState);

  String _channelText(AppLocalizations l, String channel) =>
      l.channelState(controller.channels[channel] ?? 'not_requested');

  String _clipboardDirection() =>
      switch ((controller.features.clipboardToHost, controller.features.clipboardFromHost)) {
        (true, true) => 'both',
        (true, false) => 'to_host',
        (false, true) => 'from_host',
        _ => 'none',
      };
}

/// Pasta de troca da sessão (T-501): abrir no gerenciador de arquivos e mandar um arquivo ao host.
class _FilesBlock extends StatefulWidget {
  const _FilesBlock({required this.controller});

  final ConnectionController controller;

  @override
  State<_FilesBlock> createState() => _FilesBlockState();
}

class _FilesBlockState extends State<_FilesBlock> {
  final _path = TextEditingController();
  bool _busy = false;
  String? _result;

  @override
  void dispose() {
    _path.dispose();
    super.dispose();
  }

  Future<void> _send() async {
    final l = AppLocalizations.of(context);
    final core = AppScope.read(context).core;
    final path = _path.text.trim();
    if (path.isEmpty) {
      return;
    }
    setState(() {
      _busy = true;
      _result = null;
    });
    String result;
    try {
      final sent = await core.sendFile(widget.controller.id, path);
      result = switch (sent.violation) {
        null => l.fileSent(sent.size, sent.sha256),
        final violation => l.fileRefused(l.transferViolation(violation)),
      };
    } on EdError catch (e) {
      result = e.kind == 'file_io' || !mounted ? l.fileReadFailed(e.message) : errorText(context, e);
    }
    if (mounted) {
      setState(() {
        _busy = false;
        _result = result;
      });
    }
  }

  Future<void> _open(String folder) async {
    final l = AppLocalizations.of(context);
    final messenger = ScaffoldMessenger.of(context);
    final ok = await AppScope.read(context).bridge.openFolder(folder);
    if (!ok) {
      messenger.showSnackBar(SnackBar(content: Text(l.openFolderFailed(folder))));
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final small = Theme.of(context).textTheme.bodySmall;
    final features = widget.controller.features;
    final folder = features.transferFolder;
    if (folder == null) {
      return Text(l.filesOff, style: small);
    }
    return Column(
      key: const Key('session-files'),
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        ListTile(
          contentPadding: EdgeInsets.zero,
          leading: const Icon(Icons.folder_shared_outlined),
          title: Text(l.transferFolder),
          subtitle: SelectableText(folder),
          trailing: IconButton(
            tooltip: l.openFolder,
            icon: const Icon(Icons.open_in_new),
            onPressed: () => _open(folder),
          ),
        ),
        Text(l.transferFolderHelp, style: small),
        const SizedBox(height: 8),
        if (features.sendFiles) ...[
          TextField(
            key: const Key('send-file-path'),
            controller: _path,
            decoration: InputDecoration(labelText: l.sendFileLabel, helperText: l.sendFileHelp),
            onSubmitted: (_) => _send(),
          ),
          const SizedBox(height: 8),
          Align(
            alignment: Alignment.centerLeft,
            child: FilledButton.tonalIcon(
              onPressed: _busy ? null : _send,
              icon: const Icon(Icons.upload_file),
              label: Text(l.sendFile),
            ),
          ),
        ] else
          Text(l.filesReceiveOnly, style: small),
        if (_result case final result?) Padding(padding: const EdgeInsets.only(top: 8), child: Text(result)),
      ],
    );
  }
}

class _Header extends StatelessWidget {
  const _Header(this.text);

  final String text;

  @override
  Widget build(BuildContext context) => Padding(
    padding: const EdgeInsets.only(bottom: 8),
    child: Semantics(header: true, child: Text(text, style: Theme.of(context).textTheme.titleSmall)),
  );
}

/// Sem Control Plane o cliente não recebe o `privacy_state` do host; mostra o modo pedido e diz
/// que a confirmação vem do host.
class _PrivacyStatus extends StatelessWidget {
  const _PrivacyStatus({required this.mode});

  final SessionMode mode;

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;
    final private = mode == SessionMode.privateExisting;
    return Card(
      color: private ? scheme.primaryContainer : scheme.tertiaryContainer,
      child: ListTile(
        leading: Icon(private ? Icons.lock : Icons.visibility),
        title: Text(private ? l.statusPrivate : l.statusNotPrivate(l.modeName(mode.wire))),
        subtitle: Text(l.statusFromHostNote),
      ),
    );
  }
}

/// Medições da conexão: no bloco Conexão do painel e, com a preferência, sobre a tela remota.
class SessionMetrics extends StatelessWidget {
  const SessionMetrics({super.key, required this.controller});

  final ConnectionController controller;

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final m = controller.metrics;
    if (m == null) {
      return Text(l.metricsPending);
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text('${l.metricFps}: ${m.fps.toStringAsFixed(0)}'),
        Text('${l.metricRtt}: ${m.rttMs == null ? '—' : '${m.rttMs!.toStringAsFixed(0)} ms'}'),
        Text('${l.metricBitrate}: ${(m.bitrateKbps / 1000).toStringAsFixed(1)} Mb/s'),
        Text('${l.metricDecode}: ${m.decodeMs.toStringAsFixed(1)} ms'),
        if (m.codec != null) Text('${l.metricCodec}: ${m.codec}'),
        Text('${l.metricLimiting}: ${l.limitingFactor(m.limitingFactor)}'),
      ],
    );
  }
}

class _VideoStats extends StatefulWidget {
  const _VideoStats({required this.textureStats, required this.rasterP95Us, required this.usingTexture});

  final Future<Map<Object?, Object?>?> Function()? textureStats;
  final int? Function() rasterP95Us;
  final bool usingTexture;

  @override
  State<_VideoStats> createState() => _VideoStatsState();
}

class _VideoStatsState extends State<_VideoStats> {
  Map<Object?, Object?>? _stats;
  Timer? _timer;

  @override
  void initState() {
    super.initState();
    _timer = Timer.periodic(const Duration(seconds: 1), (_) => _refresh());
    unawaited(_refresh());
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  Future<void> _refresh() async {
    final stats = await widget.textureStats?.call();
    if (mounted) {
      setState(() => _stats = stats);
    }
  }

  String _ms(Object? us) => us is int ? '${(us / 1000).toStringAsFixed(2)} ms' : '—';

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    return Align(
      alignment: Alignment.centerLeft,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(widget.usingTexture ? l.videoPathTexture : l.videoPathFallback),
          Text('${l.videoCopyP50}: ${_ms(_stats?['p50_us'])}'),
          Text('${l.videoCopyP95}: ${_ms(_stats?['p95_us'])}'),
          Text('${l.videoRasterP95}: ${_ms(widget.rasterP95Us())}'),
        ],
      ),
    );
  }
}

/// Estado informado pelo host via Control Plane e pedido de compartilhamento (tela 5).
class _CorporatePrivacy extends StatefulWidget {
  const _CorporatePrivacy({required this.controller});

  final ConnectionController controller;

  @override
  State<_CorporatePrivacy> createState() => _CorporatePrivacyState();
}

class _CorporatePrivacyState extends State<_CorporatePrivacy> {
  String _scope = 'view_only';
  int _minutes = 30;
  bool _busy = false;
  String? _error;

  Future<void> _request() async {
    final services = AppScope.read(context);
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final result = await services.core.cpShare(widget.controller.cpSessionId!, _scope, _minutes);
      widget.controller.updateShare(result);
    } catch (e) {
      if (mounted) {
        setState(() => _error = cpErrorText(context, e));
      }
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  Future<void> _stop() async {
    final services = AppScope.read(context);
    try {
      await services.core.cpStopShare(widget.controller.cpSessionId!);
      widget.controller.updateShare(null);
    } catch (e) {
      if (mounted) {
        setState(() => _error = cpErrorText(context, e));
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;
    final state = widget.controller.privacyState;
    final (icon, color) = switch (state) {
      'PRIVATE_ACTIVE' || 'LOCKED_DISCONNECTED' => (Icons.lock, scheme.primaryContainer),
      'SHARED_EXPLICIT' => (Icons.visibility, scheme.tertiaryContainer),
      'ERROR_FAIL_CLOSED' => (Icons.gpp_bad, scheme.errorContainer),
      _ => (Icons.help_outline, scheme.surfaceContainerHighest),
    };
    final share = widget.controller.shareRequest;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Card(
          color: color,
          child: Semantics(
            liveRegion: true,
            child: ListTile(
              leading: Icon(icon),
              title: Text(state == null ? l.privacyStateUnknown : l.privacyStateName(state)),
              subtitle: Text(l.privacyFromHost),
            ),
          ),
        ),
        const SizedBox(height: 8),
        SegmentedButton<String>(
          segments: [
            ButtonSegment(value: 'view_only', label: Text(l.shareViewOnly)),
            ButtonSegment(value: 'control', label: Text(l.shareControl)),
          ],
          selected: {_scope},
          onSelectionChanged: (s) => setState(() => _scope = s.first),
        ),
        const SizedBox(height: 8),
        DropdownButtonFormField<int>(
          isExpanded: true,
          initialValue: _minutes,
          decoration: InputDecoration(labelText: l.shareDuration),
          items: [
            for (final m in [15, 30, 60, 120]) DropdownMenuItem(value: m, child: Text(l.minutes(m))),
          ],
          onChanged: (m) => setState(() => _minutes = m ?? 30),
        ),
        const SizedBox(height: 8),
        FilledButton.icon(
          onPressed: _busy ? null : _request,
          icon: const Icon(Icons.screen_share_outlined),
          label: Text(l.shareRequest),
        ),
        if (share != null) ...[
          const SizedBox(height: 8),
          Text(l.shareRequested(share.status)),
          TextButton.icon(
            onPressed: _stop,
            icon: const Icon(Icons.stop_screen_share_outlined),
            label: Text(l.shareStop),
          ),
        ],
        Text(l.shareConfirmNote, style: Theme.of(context).textTheme.bodySmall),
        if (_error != null) Text(_error!, style: TextStyle(color: scheme.error)),
      ],
    );
  }
}
