import 'dart:async';
import 'dart:convert';

import 'package:everydesk_host/everydesk_host.dart' show SecretClipboard;
import 'package:flutter/foundation.dart' show listEquals;
import 'package:flutter/widgets.dart';

import '../core/core_api.dart';
import '../core/events.dart';
import '../core/models.dart';
import '../core/platform_bridge.dart';
import '../core/reason_catalog.dart';
import '../core/ssh_service.dart';

enum ThemeChoice { system, light, dark, highContrast }

enum LanguageChoice { system, pt, en, es }

/// Tecla para liberar a captura de atalhos durante a sessão.
enum ReleaseKey { rightCtrl, ctrlAltHome }

/// Preferências só da UI, guardadas pelo núcleo em `ui-prefs.json` no diretório do cliente.
class UiPrefs {
  const UiPrefs({
    this.theme = ThemeChoice.system,
    this.language = LanguageChoice.system,
    this.captureShortcuts = true,
    this.releaseKey = ReleaseKey.rightCtrl,
    this.showMetrics = false,
    this.toolbarAnchor = Alignment.topCenter,
    this.scrollSpeed = 1,
  });

  static const minScrollSpeed = 0.5;
  static const maxScrollSpeed = 4.0;

  factory UiPrefs.fromJson(Map<String, dynamic> json) => UiPrefs(
    theme: ThemeChoice.values.asNameMap()[json['theme']] ?? ThemeChoice.system,
    language: LanguageChoice.values.asNameMap()[json['language']] ?? LanguageChoice.system,
    captureShortcuts: json['capture_shortcuts'] as bool? ?? true,
    releaseKey: ReleaseKey.values.asNameMap()[json['release_key']] ?? ReleaseKey.rightCtrl,
    showMetrics: json['show_metrics'] as bool? ?? false,
    toolbarAnchor: Alignment(
      ((json['toolbar_x'] as num?)?.toDouble() ?? 0).clamp(-1, 1),
      ((json['toolbar_y'] as num?)?.toDouble() ?? -1).clamp(-1, 1),
    ),
    scrollSpeed: ((json['scroll_speed'] as num?)?.toDouble() ?? 1).clamp(minScrollSpeed, maxScrollSpeed),
  );

  final ThemeChoice theme;
  final LanguageChoice language;
  final bool captureShortcuts;
  final ReleaseKey releaseKey;
  final bool showMetrics;

  /// Onde fica a barra da sessão no celular, aberta ou recolhida: o mesmo ponto para as duas.
  final Alignment toolbarAnchor;

  /// Multiplica a rolagem com dois dedos no celular; em 1, o conteúdo anda perto do que os dedos andam (T-259).
  final double scrollSpeed;

  Map<String, dynamic> toJson() => {
    'theme': theme.name,
    'language': language.name,
    'capture_shortcuts': captureShortcuts,
    'release_key': releaseKey.name,
    'show_metrics': showMetrics,
    'toolbar_x': toolbarAnchor.x,
    'toolbar_y': toolbarAnchor.y,
    'scroll_speed': scrollSpeed,
  };

  UiPrefs copyWith({
    ThemeChoice? theme,
    LanguageChoice? language,
    bool? captureShortcuts,
    ReleaseKey? releaseKey,
    bool? showMetrics,
    Alignment? toolbarAnchor,
    double? scrollSpeed,
  }) => UiPrefs(
    theme: theme ?? this.theme,
    language: language ?? this.language,
    captureShortcuts: captureShortcuts ?? this.captureShortcuts,
    releaseKey: releaseKey ?? this.releaseKey,
    showMetrics: showMetrics ?? this.showMetrics,
    toolbarAnchor: toolbarAnchor ?? this.toolbarAnchor,
    scrollSpeed: scrollSpeed ?? this.scrollSpeed,
  );
}

enum ConnectionPhase { connecting, connected, reconnecting, failed, closed }

class StageStatus {
  const StageStatus(this.stage, this.status, {this.code});
  final String stage;
  final String status;
  final String? code;
}

/// Estado de uma conexão visto pela UI, montado a partir dos eventos do núcleo.
class ConnectionController extends ChangeNotifier {
  ConnectionController(this.id, this.profile, {this.cpSessionId, this.cpTarget, this.requestedDesktop, this.mode});

  final int id;
  final ProfileSummary profile;

  /// Escolhido ao conectar, quando o perfil ou o endpoint oferece mais de um (T-255); a nova tentativa repete.
  final SessionMode? mode;

  SessionMode get sessionMode => mode ?? SessionMode.fromWire(profile.mode);

  /// Sessão autorizada pelo Control Plane; só com ela o host informa o `privacy_state`.
  final String? cpSessionId;

  /// Host e endpoint do Control Plane (`host/endpoint`) da conexão corporativa.
  final String? cpTarget;

  /// Última tela pedida ao host pelo celular; no desktop fica `null`, e quem pede é a janela.
  DesktopSize? requestedDesktop;
  String? privacyState;
  CpShareResult? shareRequest;

  /// Somente visualização efetiva; avisos de controle chegam como `lastWarning` (ED-CLI-004..008).
  bool viewOnly = false;
  ConnectionPhase phase = ConnectionPhase.connecting;
  final List<StageStatus> stages = [];
  String? route;
  ConnectFailed? failure;
  CertificateRejected? rejected;
  MetricsEvent? metrics;
  final Map<String, String> channels = {};
  bool micMuted = false;

  /// O microfone faz parte da sessão. Fica valendo na queda e na reconexão: tirá-lo do serviço do Android com o app
  /// fora da tela seria definitivo, porque de lá o sistema não deixa pôr de novo.
  bool hasMicrophone = false;

  /// Um programa do host está gravando o microfone daqui agora.
  bool get microphoneLive =>
      phase == ConnectionPhase.connected && channels['audin'] == 'negotiated' && hasMicrophone && !micMuted;

  /// O som do host está saindo neste aparelho.
  bool soundPlaying = false;
  Reconnecting? reconnecting;

  /// A reconexão desistiu por causa da rede: na volta do app, ele tenta de novo sem a pessoa pedir.
  bool worthRetrying = false;
  ResolutionChanging? resizing;
  Disconnected? disconnected;
  WarningEvent? lastWarning;
  int frameSeq = 0;

  /// Monitores do host dentro do quadro (Monitor Layout PDU); com mais de um, o celular mostra um de cada
  /// vez. Relido a cada ativação.
  List<RemoteMonitor> remoteMonitors = const [];

  /// Forma do cursor pedida pelo host; fora do `notifyListeners` para a troca não reconstruir a
  /// tela inteira. Volta à seta padrão quando a tentativa de conexão acaba.
  final hostCursor = ValueNotifier<HostCursorEvent?>(null);

  /// Área de transferência e pasta de troca liberadas; relido a cada conexão. `null` até a primeira.
  SessionFeatures? knownFeatures;

  SessionFeatures get features => knownFeatures ?? SessionFeatures.none;

  /// Último arquivo que o host deixou (ou que a varredura removeu) na pasta de troca.
  TransferResult? lastHostTransfer;

  /// Texto copiado acima do teto: avisado uma vez por sessão.
  bool clipboardTooLarge = false;

  void updateFeatures(SessionFeatures value) {
    knownFeatures = value;
    notifyListeners();
  }

  void noteClipboardTooLarge() {
    clipboardTooLarge = true;
    notifyListeners();
  }

  /// Sessão aberta ou a caminho: conectar o perfil de novo volta para ela.
  bool get isActive =>
      phase == ConnectionPhase.connecting ||
      phase == ConnectionPhase.connected ||
      phase == ConnectionPhase.reconnecting;

  void updatePrivacy(String? state) {
    if (state != privacyState) {
      privacyState = state;
      notifyListeners();
    }
  }

  void setViewOnly(bool on) {
    viewOnly = on;
    notifyListeners();
  }

  void updateShare(CpShareResult? share) {
    shareRequest = share;
    notifyListeners();
  }

  void apply(CoreEvent event) {
    if (event is Disconnected ||
        event is Reconnecting ||
        event is ResolutionChanging ||
        event is ConnectFailed ||
        event is Closed) {
      hostCursor.value = null;
      // A sessão que termina não avisa que o som parou.
      soundPlaying = false;
    }
    switch (event) {
      case HostCursorEvent():
        hostCursor.value = event;
        return;
      case StageEvent(:final stage, :final status, :final code):
        final index = stages.indexWhere((s) => s.stage == stage);
        final entry = StageStatus(stage, status, code: code);
        if (index >= 0) {
          stages[index] = entry;
        } else {
          stages.add(entry);
        }
      case RouteDecided(route: final r):
        route = r;
      case Connected():
        phase = ConnectionPhase.connected;
        reconnecting = null;
        resizing = null;
      case ConnectFailed():
        failure = event;
        phase = ConnectionPhase.failed;
      case CertificateRejected():
        rejected = event;
      case ChannelStateEvent(:final channel, :final state):
        channels[channel] = state;
        if (channel == 'audin') {
          hasMicrophone = switch (state) {
            'negotiating' || 'negotiated' => true,
            'closed' || 'failed' => hasMicrophone,
            _ => false,
          };
        }
      case FrameReady(:final seq):
        frameSeq = seq;
        // Quadros não notificam ouvintes: a textura é avisada direto pela tela de sessão.
        return;
      case MetricsEvent():
        metrics = event;
      case MicrophoneMuted(:final muted):
        micMuted = muted;
      case SoundPlaying(:final playing):
        soundPlaying = playing;
      case Disconnected():
        disconnected = event;
        phase = event.willReconnect ? ConnectionPhase.reconnecting : ConnectionPhase.closed;
      case Reconnecting():
        reconnecting = event;
        resizing = null;
        phase = ConnectionPhase.reconnecting;
      case ResolutionChanging():
        resizing = event;
        phase = ConnectionPhase.reconnecting;
      case ReconnectGaveUp(:final retryable, failure: final cause):
        failure = cause;
        worthRetrying = retryable;
        phase = ConnectionPhase.failed;
      case WarningEvent():
        lastWarning = event;
      case RemoteMonitorsEvent(:final monitors):
        if (listEquals(monitors, remoteMonitors)) {
          return;
        }
        remoteMonitors = monitors;
      case AuditEvent(:final json):
        final transfer = _hostTransfer(json);
        if (transfer == null) {
          return;
        }
        lastHostTransfer = transfer;
      case Closed():
        phase = phase == ConnectionPhase.failed ? ConnectionPhase.failed : ConnectionPhase.closed;
      default:
        return;
    }
    notifyListeners();
  }
}

/// Arquivo vindo do host num registro de auditoria; o envio feito aqui já mostra o próprio resultado.
TransferResult? _hostTransfer(String json) {
  final record = jsonDecode(json) as Map<String, dynamic>;
  final transfer = record['transfer'];
  if (transfer is! Map<String, dynamic>) {
    return null;
  }
  final result = TransferResult.fromJson(transfer);
  return result.fromHost ? result : null;
}

/// Área de transferência do sistema ↔ sessão (T-108). O núcleo só entrega o texto do host na
/// direção liberada; daqui sai texto só quando a sessão libera o envio e o canal está negociado.
/// O texto não vai para log e só o último visto fica guardado, para não devolver ao host o que
/// veio dele.
class ClipboardSync {
  ClipboardSync({
    required this.core,
    required this.bridge,
    required this.connectionId,
    required this.channelReady,
    this.onTooLarge,
  });

  static const interval = Duration(seconds: 1);

  final CoreApi core;
  final PlatformBridge bridge;
  final int connectionId;
  final bool Function() channelReady;
  final VoidCallback? onTooLarge;
  Timer? _timer;
  String? _last;
  bool _busy = false;
  bool _warned = false;

  /// Começa a oferecer ao host o texto copiado aqui, inclusive o que já estava copiado.
  void startSending() {
    _timer?.cancel();
    _timer = Timer.periodic(interval, (_) => unawaited(poll()));
  }

  /// Depois de uma queda, a sessão nova recebe de novo o texto que estiver copiado.
  void stop() {
    _timer?.cancel();
    _timer = null;
    _last = null;
  }

  Future<void> fromHost(String text) async {
    _last = text;
    await bridge.writeClipboardText(text);
  }

  Future<void> poll() async {
    final state = WidgetsBinding.instance.lifecycleState;
    // Sem foco o app não lê a área de transferência (no Wayland nem conseguiria).
    if (_busy || !channelReady() || (state != null && state != AppLifecycleState.resumed)) {
      return;
    }
    _busy = true;
    try {
      final text = await bridge.readClipboardText();
      // A senha de uso único deste computador, copiada na aba do host, não vai ao computador remoto.
      if (text == null || text.isEmpty || text == _last || SecretClipboard.isSecret(text)) {
        return;
      }
      _last = text;
      await core.sendClipboardText(connectionId, text);
    } on EdError catch (e) {
      switch (e.kind) {
        case 'clipboard_too_large':
          if (!_warned) {
            _warned = true;
            onTooLarge?.call();
          }
        case 'clipboard_unavailable':
          // Canal ainda negociando ou sessão reconectando: tenta de novo no próximo ciclo.
          _last = null;
        default:
          stop();
      }
    } finally {
      _busy = false;
    }
  }
}

/// Serviços compartilhados pela UI: núcleo, catálogo, preferências e conexões ativas.
class AppServices extends ChangeNotifier {
  AppServices({
    required this.core,
    required this.catalog,
    required this._prefs,
    this.bridge = const PlatformBridge(),
    this.ssh,
  }) {
    _subscription = core.events.listen(_route);
  }

  final CoreApi core;
  final ReasonCatalog catalog;

  /// Terminal SSH sobre a FFI; `null` nos testes que não precisam dele.
  final SshService? ssh;
  final PlatformBridge bridge;
  final hostCursors = HostCursors();
  UiPrefs _prefs;
  final Map<int, ConnectionController> connections = {};
  final Map<int, ClipboardSync> _clipboards = {};
  final _prompts = StreamController<CoreEvent>.broadcast();
  final _cpLogin = StreamController<CpLoginFinished>.broadcast();
  CpStatus cpStatus = const CpStatus(enrolled: false);
  final _frames = StreamController<FrameReady>.broadcast();
  late final StreamSubscription<CoreEvent> _subscription;
  final _terminals = <int>{};
  bool _visible = true;

  /// Conexão no ar ou a caminho, ou terminal SSH aberto: o que o celular mantém com o app fora da tela.
  final sessionOpen = ValueNotifier<bool>(false);

  /// O microfone faz parte de alguma sessão aberta.
  final microphoneInSession = ValueNotifier<bool>(false);

  /// O som de algum computador remoto está saindo neste aparelho.
  final soundPlaying = ValueNotifier<bool>(false);
  int _soundVolume = 100;

  void _refreshSessionOpen() {
    final active = connections.values.where((c) => c.isActive);
    sessionOpen.value = _terminals.isNotEmpty || active.isNotEmpty;
    microphoneInSession.value = active.any((c) => c.hasMicrophone);
    soundPlaying.value = active.any((c) => c.soundPlaying);
  }

  /// Volume pedido pelo sistema para o som de todos os computadores remotos.
  void setSoundVolume(int percent) {
    _soundVolume = percent;
    for (final id in connections.keys) {
      unawaited(core.setSoundVolume(id, percent).catchError((Object _) {}));
    }
  }

  /// Liga o microfone numa sessão aberta, pedindo a permissão do sistema se faltar.
  Future<void> enableMicrophone(ConnectionController controller) async =>
      core.enableMicrophone(controller.id, permission: await bridge.requestMicrophone());

  /// App fora da tela: o host para de mandar a imagem, que ninguém vê e gastaria dados e bateria. Vale para
  /// todas, inclusive a que caiu, que pode voltar com o app de volta.
  void setVisible(bool visible) {
    _visible = visible;
    for (final id in connections.keys) {
      unawaited(core.setVisible(id, visible).catchError((Object _) {}));
    }
  }

  /// Pedido da notificação do celular.
  void disconnectAll() {
    for (final c in connections.values.where((c) => c.isActive)) {
      unawaited(core.disconnect(c.id).catchError((Object _) {}));
    }
    for (final id in _terminals) {
      unawaited(ssh?.close(id).catchError((Object _) {}));
    }
  }

  UiPrefs get prefs => _prefs;

  /// Pedidos de credencial e de fixação, tratados pelo shell do app com diálogo.
  Stream<CoreEvent> get prompts => _prompts.stream;

  /// Fim do login por device code no Control Plane.
  Stream<CpLoginFinished> get cpLogin => _cpLogin.stream;

  /// Quadros novos por conexão; a tela de sessão só repassa à textura.
  Stream<FrameReady> get frames => _frames.stream;

  static Future<AppServices> create(
    CoreApi core, {
    SshService? ssh,
    PlatformBridge bridge = const PlatformBridge(),
  }) async {
    final catalog = ReasonCatalog(await core.reasonCatalog());
    UiPrefs prefs;
    try {
      prefs = UiPrefs.fromJson(await core.getUiPrefs());
    } on EdError {
      prefs = const UiPrefs();
    }
    final services = AppServices(core: core, catalog: catalog, prefs: prefs, bridge: bridge, ssh: ssh);
    await services.refreshCpStatus();
    return services;
  }

  Future<void> refreshCpStatus() async {
    try {
      cpStatus = await core.cpStatus();
    } on EdError {
      cpStatus = const CpStatus(enrolled: false);
    }
    notifyListeners();
  }

  /// Conexão no ar com o endpoint do Control Plane, a que `connectCorporate` devolve.
  ConnectionController? activeCorporate(CpHost host, CpEndpoint endpoint) {
    final target = '${host.id}/${endpoint.id}';
    return connections.values.where((c) => c.cpTarget == target && c.isActive).firstOrNull;
  }

  /// Autoriza no Control Plane, grava o perfil com o certificado pré-fixado e conecta. `mode`: o escolhido entre
  /// os `allowedModes` do endpoint, autorizado e pedido ao host (T-255).
  Future<ConnectionController> connectCorporate(
    CpHost host,
    CpEndpoint endpoint, {
    DesktopSize? desktop,
    SessionMode? mode,
  }) async {
    // Como no `connect`, com a sessão aberta volta para ela: outra autorização criaria uma sessão no CP sem
    // uso e uma segunda conexão com o mesmo host.
    if (activeCorporate(host, endpoint) case final current?) {
      return current;
    }
    final target = '${host.id}/${endpoint.id}';
    final name = '${host.hostname ?? host.id.substring(0, 8)} · ${endpoint.localId}';
    final auth = await core.cpConnect(host.id, endpoint.id, name, mode: mode);
    final profiles = await core.listProfiles();
    final profile = profiles.firstWhere((p) => p.id == auth.profileId);
    final id = await core.connect(
      profile.id,
      micPermission: await _microphoneAllowed(profile),
      controls: auth.controls,
      desktop: desktop,
      mode: mode,
    );
    final stale = connections.values.where((c) => c.profile.id == profile.id).toList();
    for (final c in stale) {
      connections.remove(c.id);
      unawaited(core.disconnect(c.id).catchError((Object _) {}));
    }
    final controller = ConnectionController(
      id,
      profile,
      cpSessionId: auth.sessionId,
      cpTarget: target,
      requestedDesktop: desktop,
      mode: mode,
    )..viewOnly = auth.controls?['view_only'] as bool? ?? false;
    connections[id] = controller;
    _refreshSessionOpen();
    notifyListeners();
    return controller;
  }

  Future<void> updatePrefs(UiPrefs prefs) async {
    _prefs = prefs;
    notifyListeners();
    await core.setUiPrefs(prefs.toJson());
  }

  Locale? get locale => switch (_prefs.language) {
    LanguageChoice.system => null,
    LanguageChoice.pt => const Locale('pt'),
    LanguageChoice.en => const Locale('en'),
    LanguageChoice.es => const Locale('es'),
  };

  /// Última conexão do perfil, em qualquer fase: o cartão do perfil mostra o estado dela.
  ConnectionController? latestFor(String profileId) {
    ConnectionController? latest;
    for (final c in connections.values) {
      if (c.profile.id == profileId && (latest == null || c.id > latest.id)) {
        latest = c;
      }
    }
    return latest;
  }

  /// Um perfil tem no máximo uma conexão: com sessão aberta, devolve a mesma; senão a tentativa
  /// nova substitui a anterior, que pode ter ficado esperando reconexão manual no núcleo.
  Future<ConnectionController> connect(ProfileSummary profile, {DesktopSize? desktop, SessionMode? mode}) async {
    final current = latestFor(profile.id);
    if (current != null && current.isActive) {
      return current;
    }
    final id = await core.connect(
      profile.id,
      micPermission: await _microphoneAllowed(profile),
      desktop: desktop,
      mode: mode,
    );
    final stale = connections.values.where((c) => c.profile.id == profile.id).toList();
    for (final c in stale) {
      connections.remove(c.id);
      unawaited(core.disconnect(c.id).catchError((Object _) {}));
    }
    final controller = ConnectionController(id, profile, requestedDesktop: desktop, mode: mode);
    connections[id] = controller;
    _refreshSessionOpen();
    notifyListeners();
    return controller;
  }

  /// Só pergunta à pessoa quando a conexão vai usar o microfone.
  Future<bool> _microphoneAllowed(ProfileSummary profile) async =>
      !profile.microphone || await bridge.requestMicrophone();

  void _route(CoreEvent event) {
    if (event is CredentialRequested || event is CertificatePinRequested) {
      _prompts.add(event);
      return;
    }
    if (event is CpLoginFinished) {
      _cpLogin.add(event);
      if (event.ok) {
        unawaited(refreshCpStatus());
      }
      return;
    }
    if (event is SshEvent) {
      switch (event) {
        case SshConnected(:final terminalId):
          _terminals.add(terminalId);
        case SshClosed(:final terminalId):
          _terminals.remove(terminalId);
        default:
      }
      _refreshSessionOpen();
      return;
    }
    if (event is FrameReady) {
      _frames.add(event);
    }
    final id = event.connectionId;
    final controller = id == null ? null : connections[id];
    controller?.apply(event);
    if (controller != null) {
      switch (event) {
        case Connected():
          unawaited(_sessionStarted(controller));
        case ClipboardTextEvent(:final text):
          unawaited(_clipboardFor(controller).fromHost(text));
        case Disconnected() || Closed():
          _clipboards[controller.id]?.stop();
        default:
      }
    }
    if (event is Closed) {
      _clipboards.remove(id);
    }
    if (event is Closed && controller != null && controller.phase == ConnectionPhase.closed) {
      connections.remove(id);
      notifyListeners();
    }
    _refreshSessionOpen();
  }

  ClipboardSync _clipboardFor(ConnectionController controller) => _clipboards.putIfAbsent(
    controller.id,
    () => ClipboardSync(
      core: core,
      bridge: bridge,
      connectionId: controller.id,
      channelReady: () => controller.channels['cliprdr'] == 'negotiated',
      onTooLarge: controller.noteClipboardTooLarge,
    ),
  );

  /// A cada conexão, inclusive reconexão, relê o que a sessão permite: a sessão nova recebe de
  /// novo o texto que está copiado aqui.
  Future<void> _sessionStarted(ConnectionController controller) async {
    if (!_visible) {
      unawaited(core.setVisible(controller.id, false).catchError((Object _) {}));
    }
    if (_soundVolume != 100) {
      unawaited(core.setSoundVolume(controller.id, _soundVolume).catchError((Object _) {}));
    }
    final SessionFeatures features;
    try {
      features = await core.sessionFeatures(controller.id);
    } on EdError {
      return;
    }
    controller.updateFeatures(features);
    if (features.clipboardToHost && controller.isActive) {
      _clipboardFor(controller).startSending();
    }
  }

  @override
  void dispose() {
    for (final sync in _clipboards.values) {
      sync.stop();
    }
    unawaited(_subscription.cancel());
    unawaited(_prompts.close());
    unawaited(_cpLogin.close());
    unawaited(_frames.close());
    sessionOpen.dispose();
    microphoneInSession.dispose();
    soundPlaying.dispose();
    super.dispose();
  }
}

/// Acesso aos serviços pela árvore de widgets.
class AppScope extends InheritedNotifier<AppServices> {
  const AppScope({super.key, required AppServices services, required super.child}) : super(notifier: services);

  static AppServices of(BuildContext context) {
    final scope = context.dependOnInheritedWidgetOfExactType<AppScope>();
    assert(scope != null, 'AppScope ausente na árvore');
    return scope!.notifier!;
  }

  /// Sem registrar dependência: para ações em callbacks.
  static AppServices read(BuildContext context) {
    final element = context.getElementForInheritedWidgetOfExactType<AppScope>();
    return (element!.widget as AppScope).notifier!;
  }
}
