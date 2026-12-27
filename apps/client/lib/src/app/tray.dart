import 'dart:async';
import 'dart:convert';
import 'dart:ui' show AppExitResponse;

import 'package:everydesk_host/everydesk_host.dart';
import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';
import '../core/events.dart';
import '../core/models.dart';
import 'services.dart';

/// Estados de handoff com alguém conectado: o agente bloqueia a sessão quando a conexão cai.
const _remoteHandoffs = {'PRIVATE_REMOTE_ACTIVE', 'SHARED_ASSISTANCE', 'PREPARE_HANDOFF'};

/// O app na bandeja (T-236), no lugar do antigo painel de privacidade (`everydesk-panel`). Fica no ar com
/// a janela fechada, mostra o estado de privacidade desta sessão também para quem está nela pelo RDP,
/// compartilha a tela física e encerra o app junto com o serviço.
class AppTray extends StatefulWidget {
  const AppTray({
    super.key,
    required this.host,
    required this.navigatorKey,
    required this.child,
    this.background = false,
    this.notifier,
    this.trayRetry = const Duration(seconds: 2),
  });

  final HostState host;
  final GlobalKey<NavigatorState> navigatorKey;
  final Widget child;

  /// Aberto pelo login (`--background`), só na bandeja: sem bandeja, não há o que mostrar.
  final bool background;
  final DesktopNotifier? notifier;
  final Duration trayRetry;

  @override
  State<AppTray> createState() => _AppTrayState();
}

class _AppTrayState extends State<AppTray> {
  late final DesktopNotifier _notifier = widget.notifier ?? DbusDesktopNotifier();
  StreamSubscription<CoreEvent>? _events;
  StreamSubscription<ShareRequest>? _shares;
  late final AppLifecycleListener _lifecycle;

  /// Ícone visível numa bandeja agora.
  bool _available = false;
  bool _everShown = false;
  bool _quitting = false;
  String? _published;
  String? _lastPrivacy;
  int _notification = 0;
  int _attempts = 0;
  Timer? _retry;

  @override
  void initState() {
    super.initState();
    _events = AppScope.read(context).core.events.listen(_onEvent);
    _shares = widget.host.api.shareRequests.listen(_onShareRequest);
    widget.host.addListener(_onHostChanged);
    _lifecycle = AppLifecycleListener(onExitRequested: _onExitRequested);
    // A bandeja vale desde o login, antes de alguém abrir a aba "Este computador", que é quem lê o agente.
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted && widget.host.diagnosis == null && !widget.host.loading) {
        unawaited(widget.host.refresh());
      }
    });
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    // Idioma trocado: o menu da bandeja acompanha.
    unawaited(_publish());
  }

  @override
  void dispose() {
    _retry?.cancel();
    _lifecycle.dispose();
    widget.host.removeListener(_onHostChanged);
    unawaited(_events?.cancel());
    unawaited(_shares?.cancel());
    super.dispose();
  }

  Map<String, dynamic>? get _ownSession {
    final id = widget.host.ownSessionId;
    return widget.host.sessions.cast<Map<String, dynamic>>().where((s) => '${s['session_id']}' == id).firstOrNull;
  }

  bool get _agentStopped {
    final agent = widget.host.units[ServiceUnit.agent];
    return agent != null && agent.exists && !agent.running;
  }

  static String _overlay(String? privacy, {required bool stopped}) => stopped
      ? 'process-stop'
      : switch (privacy) {
          'PRIVATE_ACTIVE' || 'LOCKED_DISCONNECTED' => 'security-high',
          'SHARED_EXPLICIT' => 'dialog-warning',
          'ERROR_FAIL_CLOSED' => 'security-low',
          'PREPARING' || 'LOCAL_RECLAIM' => 'view-refresh',
          _ => '',
        };

  Map<String, dynamic> _model(AppLocalizations l, HostLocalizations h) {
    final privacy = _ownSession?['privacy'] as String?;
    final stopped = _agentStopped;
    final state = stopped
        ? l.trayAgentStopped
        : widget.host.error != null
        ? l.trayAgentUnavailable
        : h.privacyStateName(privacy ?? 'LOCAL_ONLY');
    Map<String, dynamic> item(String id, String label, {bool enabled = true}) => {
      'kind': 'item',
      'id': id,
      'label': label,
      'enabled': enabled,
    };
    const separator = {'kind': 'separator'};
    return {
      'title': 'EveryDesk',
      'tooltip': state,
      'icon': 'org.everydesk.EveryDesk',
      'overlay': _overlay(privacy, stopped: stopped),
      'attention': privacy == 'SHARED_EXPLICIT' || privacy == 'ERROR_FAIL_CLOSED',
      'menu': [
        item('open', l.trayOpen),
        separator,
        item('state', state, enabled: false),
        if (stopped) item('start', l.trayStartService),
        {
          'kind': 'submenu',
          'label': l.trayShare,
          'enabled': privacy == 'PRIVATE_ACTIVE',
          'items': [
            for (final minutes in [15, 60]) item('share:view_only:$minutes', l.trayShareViewOnly(minutes)),
            for (final minutes in [15, 60]) item('share:control:$minutes', l.trayShareControl(minutes)),
          ],
        },
        item('revoke', l.trayRevoke, enabled: privacy == 'SHARED_EXPLICIT'),
        separator,
        item('quit', l.trayQuit),
      ],
    };
  }

  Future<void> _publish() async {
    if (!mounted || _quitting) {
      return;
    }
    final model = _model(AppLocalizations.of(context), HostLocalizations.of(context));
    final encoded = jsonEncode(model);
    if (_available && encoded == _published) {
      return;
    }
    _published = encoded;
    _available = await AppScope.read(context).core.traySet(model);
    if (_available) {
      _everShown = true;
      _retry?.cancel();
      return;
    }
    _published = null;
    // No login a bandeja pode subir depois do app; sem ela depois de meio minuto, o app aberto só para
    // a bandeja não tem como aparecer e sai. Só o relógio conta: mudanças de estado no meio não apressam.
    // A bandeja que caiu depois de aparecer volta sozinha (TrayAvailability), sem o app sair.
    if (widget.background && !_everShown && mounted && !(_retry?.isActive ?? false)) {
      if (++_attempts > 15) {
        await _exit();
        return;
      }
      _retry = Timer(widget.trayRetry, () => unawaited(_publish()));
    }
  }

  void _onHostChanged() {
    unawaited(_publish());
    final privacy = _ownSession?['privacy'] as String?;
    if (privacy == _lastPrivacy) {
      return;
    }
    final previous = _lastPrivacy;
    _lastPrivacy = privacy;
    if (previous != null && privacy != null && mounted) {
      unawaited(_notifyPrivacy(privacy));
    }
  }

  Future<void> _notifyPrivacy(String privacy) async {
    final l = AppLocalizations.of(context);
    final body = switch (privacy) {
      'PRIVATE_ACTIVE' => l.notifyPrivateBody,
      'SHARED_EXPLICIT' => l.notifySharedBody,
      'ERROR_FAIL_CLOSED' => l.notifyFailClosedBody,
      _ => null,
    };
    if (body == null) {
      return;
    }
    final critical = privacy != 'PRIVATE_ACTIVE';
    _notification = await _notifier.notify(
      summary: HostLocalizations.of(context).privacyStateName(privacy),
      body: body,
      icon: _overlay(privacy, stopped: false),
      replaces: _notification,
      critical: critical,
    );
  }

  /// O cliente EveryDesk só pede; autorizar continua com o titular, pelo menu, com a senha (polkit).
  void _onShareRequest(ShareRequest request) {
    if (!mounted || request.sessionId != widget.host.ownSessionId) {
      return;
    }
    final l = AppLocalizations.of(context);
    unawaited(
      _notifier.notify(
        summary: l.shareRequestTitle,
        body: l.shareRequestBody(request.scope, request.minutes),
        icon: 'dialog-question',
        timeoutMs: 15000,
      ),
    );
  }

  void _onEvent(CoreEvent event) {
    switch (event) {
      case TrayActivated():
        unawaited(_showWindow());
      case TrayMenuSelected(:final id):
        unawaited(_onMenu(id));
      case TrayAvailability(:final available):
        _available = available;
        _published = null;
        if (available) {
          unawaited(_publish());
        }
      default:
    }
  }

  Future<void> _showWindow() => AppScope.read(context).bridge.showWindow();

  Future<void> _onMenu(String id) async {
    final api = widget.host.api;
    final session = widget.host.ownSessionId;
    try {
      switch (id.split(':')) {
        case ['open']:
          await _showWindow();
        case ['start']:
          await widget.host.controlService(ServiceUnit.agent, ServiceAction.start);
        case ['share', final scope, final minutes] when session != null:
          // A senha pedida pelo polkit aparece na sessão; a tela física continua com a cortina até a liberação.
          await api.requestPhysicalShare(session, scope, int.parse(minutes) * 60);
        case ['revoke'] when session != null:
          await api.revokePhysicalShare(session);
        case ['quit']:
          await _quit();
      }
    } on Exception catch (e) {
      if (!mounted) {
        return;
      }
      final h = HostLocalizations.of(context);
      final denied = (e is AgentError && e.accessDenied) || (e is ServiceError && e.denied);
      await _notifier.notify(summary: 'EveryDesk', body: denied ? h.errorAccessDenied : '$e', icon: 'dialog-error');
    }
  }

  Future<bool> _confirm({required String title, required String body, required String action}) async {
    final navigator = widget.navigatorKey.currentContext;
    if (navigator == null || !navigator.mounted) {
      return false;
    }
    final cancel = HostLocalizations.of(context).cancel;
    return await showDialog<bool>(
          context: navigator,
          builder: (context) => AlertDialog(
            title: Text(title),
            content: SizedBox(width: 480, child: Text(body)),
            actions: [
              TextButton(onPressed: () => Navigator.pop(context, false), child: Text(cancel)),
              FilledButton(onPressed: () => Navigator.pop(context, true), child: Text(action)),
            ],
          ),
        ) ??
        false;
  }

  Future<void> _disconnectAll() async {
    final services = AppScope.read(context);
    for (final connection in services.connections.values.where((c) => c.isActive).toList()) {
      try {
        await services.core.disconnect(connection.id);
      } on EdError {
        // A conexão pode ter acabado no núcleo antes de o evento chegar aqui; as outras caem mesmo assim.
      }
    }
  }

  /// Fechar a janela com a bandeja disponível só a esconde; as conexões abertas caem, como no mstsc.
  Future<AppExitResponse> _onExitRequested() async {
    if (_quitting || !_available || !mounted) {
      return AppExitResponse.exit;
    }
    final l = AppLocalizations.of(context);
    final active = AppScope.read(context).connections.values.where((c) => c.isActive).length;
    if (active > 0) {
      final ok = await _confirm(
        title: l.closeWithSessionsTitle,
        body: l.closeWithSessionsBody(active),
        action: l.closeWithSessionsAction,
      );
      if (!ok || !mounted) {
        return AppExitResponse.cancel;
      }
      await _disconnectAll();
    }
    if (mounted) {
      await AppScope.read(context).bridge.hideWindow();
    }
    return AppExitResponse.cancel;
  }

  /// Encerrar pela bandeja: fecha o app e para o serviço (o servidor desta sessão e o agente).
  Future<void> _quit() async {
    await _showWindow();
    if (!mounted) {
      return;
    }
    final l = AppLocalizations.of(context);
    final ok = await _confirm(title: l.quitTitle, body: l.quitBody, action: l.quitAction);
    if (!ok || !mounted) {
      return;
    }
    await _disconnectAll();
    final host = widget.host;
    if (host.units[ServiceUnit.server]?.running ?? false) {
      try {
        await host.services.run(ServiceUnit.server, ServiceAction.stop);
      } on Exception {
        // Segue para o agente: sem ele, o servidor da sessão recusa as conexões.
      }
      await _waitRemoteEnded();
    }
    var agentKept = false;
    if (host.units[ServiceUnit.agent]?.running ?? false) {
      try {
        await host.services.run(ServiceUnit.agent, ServiceAction.stop);
      } on ServiceError {
        agentKept = true;
      }
    }
    if (agentKept) {
      await _notifier.notify(summary: 'EveryDesk', body: l.quitAgentKept, icon: 'dialog-warning');
    }
    if (mounted) {
      await _exit();
    }
  }

  /// Parar o agente antes de ele ver a conexão cair deixaria a sessão como estava, sem o bloqueio do fim.
  Future<void> _waitRemoteEnded() async {
    for (var i = 0; i < 20; i++) {
      await widget.host.refresh();
      final remote = widget.host.sessions.cast<Map<String, dynamic>>().any(
        (s) => _remoteHandoffs.contains(handoffKey('${s['handoff']}')),
      );
      if (!remote) {
        return;
      }
      await Future<void>.delayed(const Duration(milliseconds: 250));
    }
  }

  Future<void> _exit() async {
    _quitting = true;
    _retry?.cancel();
    final services = AppScope.read(context);
    await services.core.trayRemove();
    await services.bridge.exitApp();
  }

  @override
  Widget build(BuildContext context) => widget.child;
}
