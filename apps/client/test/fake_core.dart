import 'dart:async';
import 'dart:typed_data';

import 'package:everydesk_client/src/core/core_api.dart';
import 'package:everydesk_client/src/core/events.dart';
import 'package:everydesk_client/src/core/models.dart';
import 'package:everydesk_client/src/core/platform_bridge.dart';

/// Área de transferência e gerenciador de arquivos em memória.
class FakeBridge extends PlatformBridge {
  String? clipboard;
  final opened = <String>[];
  bool openOk = true;

  @override
  Future<String?> readClipboardText() async => clipboard;

  @override
  Future<void> writeClipboardText(String text) async => clipboard = text;

  @override
  Future<bool> openFolder(String path) async {
    opened.add(path);
    return openOk;
  }

  final window = <String>[];

  @override
  Future<void> showWindow() async => window.add('show');

  @override
  Future<void> hideWindow() async => window.add('hide');

  @override
  Future<void> exitApp() async => window.add('exit');

  final screenOn = <bool>[];

  @override
  Future<void> keepScreenOn(bool on) async => screenOn.add(on);

  /// Avisos do serviço que mantém o celular conectado; `null` é o encerramento.
  final notices = <SessionNotice?>[];
  void Function()? disconnectRequest;

  @override
  Future<void> keepConnected(SessionNotice? notice) async => notices.add(notice);

  @override
  void listen({required void Function() onDisconnect, required void Function(int) onSoundVolume}) {
    disconnectRequest = onDisconnect;
    soundVolume = onSoundVolume;
  }

  void Function(int)? soundVolume;
  final audioFocus = <bool>[];

  @override
  Future<void> holdAudioFocus(bool on) async => audioFocus.add(on);

  /// Resposta da pessoa ao pedido do microfone.
  bool microphoneAnswer = true;
  int microphoneRequests = 0;

  @override
  Future<bool> requestMicrophone() async {
    microphoneRequests++;
    return microphoneAnswer;
  }
}

/// Núcleo em memória para os testes de widget: guarda perfis, registra chamadas de input e deixa
/// o teste emitir eventos como se viessem da biblioteca nativa.
class FakeCoreApi implements CoreApi {
  final events$ = StreamController<CoreEvent>.broadcast();
  final profiles = <String, Map<String, dynamic>>{};
  Map<String, dynamic> settings = {
    'schema_version': 1,
    'policy': 'personal',
    'internal_networks': <String>[],
    'vpn_interface_prefixes': ['wg', 'tun'],
    'auto_reconnect': true,
    'client_name': 'EVERYDESK',
  };
  Map<String, dynamic> uiPrefs = {};
  final calls = <String>[];
  int _nextId = 1;
  int _nextConnection = 1;
  FrameInfo? frame;

  /// Quadros copiados para decodificar.
  int framesCopied = 0;
  SessionFeatures features = SessionFeatures.none;
  final clipboardSent = <String>[];
  EdError? clipboardError;
  TransferResult sendFileResult = TransferResult(direction: 'client_to_host', size: 2048, sha256: 'ab' * 32);
  EdError? sendFileError;

  /// Bandeja: o último modelo publicado e se a sessão "tem" bandeja.
  Map<String, dynamic>? trayModel;
  bool trayAvailable = true;

  void emit(CoreEvent event) => events$.add(event);

  @override
  Future<bool> traySet(Map<String, dynamic> model) async {
    trayModel = model;
    return trayAvailable;
  }

  @override
  Future<void> trayRemove() async => trayModel = null;

  @override
  Stream<CoreEvent> get events => events$.stream;

  @override
  String get engineName => 'fake';

  @override
  Future<List<CatalogEntry>> reasonCatalog() async => const [
    CatalogEntry(
      code: 'ED-NET-001',
      message: 'O host não respondeu na rede.',
      remediation: 'Verifique a conexão, a VPN e se o host está ligado.',
    ),
    CatalogEntry(code: 'ED-VLT-001', message: 'Cofre de credenciais do sistema indisponível.'),
    CatalogEntry(code: 'ED-CERT-001', message: 'O certificado fixado mudou.'),
  ];

  ProfileSummary _summary(Map<String, dynamic> doc) => ProfileSummary(
    id: doc['id'] as String,
    name: doc['name'] as String,
    host: (doc['target'] as Map<String, dynamic>)['host'] as String,
    port: (doc['target'] as Map<String, dynamic>)['port'] as int,
    mode: (doc['target'] as Map<String, dynamic>)['mode'] as String,
    modes: [
      (doc['target'] as Map<String, dynamic>)['mode'] as String,
      for (final m in (doc['target'] as Map<String, dynamic>)['extra_modes'] as List? ?? const []) m as String,
    ],
    hasGateway: doc['gateway'] != null,
    systemLogin: doc['system_login'] as bool? ?? false,
    microphone: (doc['audio'] as Map<String, dynamic>?)?['microphone'] as bool? ?? false,
  );

  @override
  Future<List<ProfileSummary>> listProfiles() async => profiles.values.map(_summary).toList();

  @override
  Future<Map<String, dynamic>> getProfile(String id) async => Map<String, dynamic>.from(profiles[id]!);

  @override
  Future<Map<String, dynamic>> newProfile(String name, String host) async => {
    'schema_version': 1,
    'id': 'p${_nextId++}',
    'name': name,
    'target': {'host': host, 'port': 3389, 'mode': 'AUTO'},
    'host_account': null,
    'gateway': null,
    'gateway_reuse_host_credentials': false,
    'cert_policy': {'kind': 'system_ca'},
    'audio': {'output': 'local', 'microphone': false, 'output_device': null, 'input_device': null},
    'camera': {'enabled': false, 'device': null},
    'clipboard': {'client_to_host': true, 'host_to_client': true},
    'display': {'width': null, 'height': null, 'scale_percent': 100, 'multimonitor': false, 'dynamic_resolution': true},
    'network_profile': 'auto',
    'route': 'never',
  };

  @override
  Future<void> validateProfile(Map<String, dynamic> doc) async {}

  @override
  Future<String> saveProfile(Map<String, dynamic> doc) async {
    final host = (doc['target'] as Map<String, dynamic>)['host'] as String;
    if (host.contains('://')) {
      throw EdError('host inválido: $host');
    }
    profiles[doc['id'] as String] = doc;
    calls.add('save ${doc['id']}');
    return doc['id'] as String;
  }

  @override
  Future<void> deleteProfile(String id) async {
    profiles.remove(id);
    calls.add('delete $id');
  }

  @override
  Future<String> exportProfile(String id) async => '{"id":"$id"}';

  @override
  Future<String> importProfile(String json) async => 'importado';

  CameraList cameras = const CameraList(
    supported: true,
    cameras: [CameraInfo(id: '/dev/v4l/by-id/usb-Webcam-video-index0', name: 'Webcam HD')],
  );

  @override
  Future<CameraList> listCameras() async => cameras;

  @override
  Future<IdentityInfo> parseIdentity(String text) async {
    if (text.contains('\\') && text.contains('@')) {
      throw const EdError('formato ambíguo');
    }
    final parts = text.split('\\');
    return parts.length == 2
        ? IdentityInfo(entered: text, kind: 'down_level', rdpUsername: parts[1], rdpDomain: parts[0])
        : IdentityInfo(entered: text, kind: 'local', rdpUsername: text);
  }

  @override
  Future<void> pinCertificate(String profileId, String sha256, {bool gateway = false}) async =>
      calls.add('pin $profileId $sha256');

  @override
  Future<void> forgetCredentials(String profileId, String namespace) async => calls.add('forget $namespace');

  @override
  Future<Map<String, dynamic>> getSettings() async => Map<String, dynamic>.from(settings);

  @override
  Future<void> saveSettings(Map<String, dynamic> doc) async {
    if ((doc['client_name'] as String).length > 15) {
      throw const EdError('nome do cliente deve ter de 1 a 15 caracteres ASCII');
    }
    settings = doc;
  }

  @override
  Future<Map<String, dynamic>> getUiPrefs() async => uiPrefs;

  @override
  Future<void> setUiPrefs(Map<String, dynamic> prefs) async => uiPrefs = prefs;

  List<HistoryRecord> historyRecords = [
    HistoryRecord(ts: DateTime(2026, 11, 23, 10), event: 'session_ended', profileId: 'p1', engine: 'fake'),
  ];

  @override
  Future<List<HistoryRecord>> history({int limit = 200}) async => [...historyRecords];

  @override
  Future<void> clearHistory() async => calls.add('clear history');

  /// Tela pedida em cada `connect`, na ordem.
  final connectDesktops = <DesktopSize?>[];

  final connectMicPermissions = <bool>[];

  /// Modo pedido em cada `connect`, na ordem.
  final connectModes = <SessionMode?>[];

  @override
  Future<int> connect(
    String profileId, {
    required bool micPermission,
    Map<String, dynamic>? controls,
    DesktopSize? desktop,
    SessionMode? mode,
  }) async {
    calls.add('connect $profileId');
    connectDesktops.add(desktop);
    connectModes.add(mode);
    connectMicPermissions.add(micPermission);
    return _nextConnection++;
  }

  @override
  Future<void> setViewOnly(int connectionId, bool on) async => calls.add('view only $on');

  @override
  Future<void> disconnect(int connectionId) async => calls.add('disconnect $connectionId');

  @override
  Future<void> reconnect(int connectionId) async => calls.add('reconnect $connectionId');

  @override
  Future<void> answerCredential(int promptId, String username, String password, bool remember) async =>
      calls.add('credential $promptId $username ${password.length} $remember');

  @override
  Future<void> cancelCredential(int promptId) async => calls.add('cancel credential $promptId');

  @override
  Future<void> answerPin(int promptId, bool pin) async => calls.add('pin answer $promptId $pin');

  @override
  bool sendKeyUsb(int connectionId, int usbHidUsage, bool pressed) {
    // Como o FFI: só a página de teclado do USB HID tem scancode.
    if (usbHidUsage >> 16 != 0x07) {
      return false;
    }
    calls.add('key 0x${usbHidUsage.toRadixString(16)} $pressed');
    return true;
  }

  @override
  void sendScancode(int connectionId, int scancode, bool pressed) =>
      calls.add('scancode 0x${scancode.toRadixString(16)} $pressed');

  @override
  void sendUnicode(int connectionId, int codepoint, bool pressed) => calls.add('unicode $codepoint $pressed');

  @override
  void sendMouseMove(int connectionId, int x, int y) => calls.add('move $x $y');

  @override
  void sendMouseButton(int connectionId, MouseButtonKind button, bool pressed) =>
      calls.add('button ${button.name} $pressed');

  @override
  void sendWheel(int connectionId, {required bool vertical, required int delta}) => calls.add('wheel $vertical $delta');

  @override
  void sendCtrlAltDel(int connectionId) => calls.add('ctrl-alt-del');

  @override
  void releaseAllInput(int connectionId) => calls.add('release all');

  @override
  Future<void> resize(int connectionId, int width, int height, int scalePercent) async =>
      calls.add('resize $width $height $scalePercent');

  @override
  Future<void> setMicMuted(int connectionId, bool muted) async => calls.add('mic $muted');

  @override
  Future<void> enableMicrophone(int connectionId, {required bool permission}) async =>
      calls.add('enableMicrophone $permission');

  @override
  Future<void> setSoundVolume(int connectionId, int percent) async => calls.add('volume $connectionId $percent');

  @override
  Future<void> setVisible(int connectionId, bool visible) async => calls.add('visible $connectionId $visible');

  @override
  FrameInfo? frameInfo(int connectionId) => frame;

  @override
  FrameCopy? copyFrame(int connectionId) {
    final f = frame;
    if (f == null) {
      return null;
    }
    framesCopied++;
    return FrameCopy(
      width: f.width,
      height: f.height,
      stride: f.width * 4,
      seq: f.seq,
      bgra: Uint8List(f.width * f.height * 4),
    );
  }

  @override
  Future<SessionFeatures> sessionFeatures(int connectionId) async => features;

  @override
  Future<void> sendClipboardText(int connectionId, String text) async {
    if (clipboardError case final error?) {
      throw error;
    }
    clipboardSent.add(text);
  }

  @override
  Future<TransferResult> sendFile(int connectionId, String path) async {
    calls.add('send file $path');
    if (sendFileError case final error?) {
      throw error;
    }
    return sendFileResult;
  }

  @override
  Future<Map<String, dynamic>> fileTransferDefaults() async => {
    'client_to_host': false,
    'host_to_client': false,
    'max_file_mb': 100,
    'allowed_extensions': <String>[],
    'blocked_extensions': ['exe', 'msi', 'sh'],
  };

  // --- Control Plane ---
  CpStatus cp = const CpStatus(enrolled: false);
  bool cpLoggedIn = false;
  String privacy = 'PRIVATE_ACTIVE';
  List<CpHost> cpHostList = const [
    CpHost(
      id: 'h1',
      hostname: 'pc-financeiro',
      online: true,
      endpoints: [
        CpEndpoint(id: 'e1', localId: 'privado', address: '10.0.0.5', port: 3389, allowedModes: ['PRIVATE_EXISTING']),
      ],
    ),
  ];

  @override
  Future<CpStatus> cpStatus() async =>
      CpStatus(enrolled: cp.enrolled, loggedIn: cp.enrolled && cpLoggedIn, baseUrl: cp.baseUrl, deviceId: cp.deviceId);

  @override
  Future<CpStatus> cpEnroll(String url, String token, String? deviceName) async {
    if (!url.startsWith('https://')) {
      throw const EdError('URL precisa ser https', kind: 'insecure_url');
    }
    calls.add('cp enroll $url ${token.length}');
    cp = CpStatus(enrolled: true, baseUrl: url, deviceId: 'dev-1');
    return cp;
  }

  @override
  Future<CpLogin> cpStartLogin() async {
    calls.add('cp login');
    return const CpLogin(userCode: 'WDJB-MJHT', verificationUri: 'https://idp.example/device');
  }

  @override
  Future<void> cpCancelLogin() async => calls.add('cp cancel');

  @override
  Future<void> cpLogout() async {
    calls.add('cp logout');
    cpLoggedIn = false;
  }

  @override
  Future<List<CpHost>> cpHosts() async {
    if (!cpLoggedIn) {
      throw const EdError('login necessário', kind: 'login_required');
    }
    return cpHostList;
  }

  @override
  Future<CpConnectResult> cpConnect(String hostId, String endpointId, String name, {SessionMode? mode}) async {
    calls.add('cp connect $hostId $endpointId${mode == null ? '' : ' ${mode.wire}'}');
    final doc = await newProfile(name, '10.0.0.5');
    (doc['target'] as Map<String, dynamic>)['mode'] = (mode ?? SessionMode.privateExisting).wire;
    doc['cert_policy'] = {'kind': 'pinned', 'sha256': 'ab' * 32};
    profiles[doc['id'] as String] = doc;
    return CpConnectResult(
      profileId: doc['id'] as String,
      sessionId: 's-1',
      mode: 'PRIVATE_EXISTING',
      expiresAt: '',
      hostNotified: true,
    );
  }

  @override
  Future<CpSessionView> cpSession(String sessionId) async =>
      CpSessionView(id: sessionId, privacyState: privacy, result: 'allowed');

  @override
  Future<CpShareResult> cpShare(String sessionId, String scope, int minutes) async {
    calls.add('cp share $sessionId $scope $minutes');
    return const CpShareResult(requestId: 'r1', status: 'pending', hostNotified: true);
  }

  @override
  Future<void> cpStopShare(String sessionId) async => calls.add('cp stop $sessionId');

  @override
  Future<void> dispose() async => events$.close();
}
