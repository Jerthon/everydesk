// Tipos do contrato JSON com o everydesk-ffi (crates/everydesk-ffi/src/api.rs). Os nomes dos
// campos seguem o snake_case do Rust para o mapeamento ser direto e auditável.

/// Erro vindo do núcleo; `code` é um `ED-*` do catálogo quando existe e `kind` é a categoria
/// estável que a UI usa para reagir (ex.: `login_required`).
class EdError implements Exception {
  const EdError(this.message, {this.code, this.kind});

  factory EdError.fromJson(Map<String, dynamic> json) =>
      EdError(json['message'] as String? ?? '', code: json['code'] as String?, kind: json['kind'] as String?);

  final String? code;
  final String message;
  final String? kind;

  @override
  String toString() => code == null ? message : '$code: $message';
}

class CatalogEntry {
  const CatalogEntry({required this.code, required this.message, this.remediation});

  factory CatalogEntry.fromJson(Map<String, dynamic> json) => CatalogEntry(
    code: json['code'] as String,
    message: json['message'] as String,
    remediation: json['remediation'] as String?,
  );

  final String code;
  final String message;
  final String? remediation;
}

class ProfileSummary {
  const ProfileSummary({
    required this.id,
    required this.name,
    required this.host,
    required this.port,
    required this.mode,
    this.modes = const [],
    this.username,
    this.hasGateway = false,
    this.certificatePinned = false,
    this.systemLogin = false,
    this.microphone = false,
  });

  factory ProfileSummary.fromJson(Map<String, dynamic> json) => ProfileSummary(
    id: json['id'] as String,
    name: json['name'] as String,
    host: json['host'] as String,
    port: json['port'] as int,
    mode: json['mode'] as String,
    modes: [for (final m in (json['modes'] as List? ?? const [])) m as String],
    username: json['username'] as String?,
    hasGateway: json['has_gateway'] as bool? ?? false,
    certificatePinned: json['certificate_pinned'] as bool? ?? false,
    systemLogin: json['system_login'] as bool? ?? false,
    microphone: json['microphone'] as bool? ?? false,
  );

  final String id;
  final String name;
  final String host;
  final int port;
  final String mode;

  /// Todos os modos do perfil, o padrão primeiro; com mais de um, o app pergunta qual ao conectar (T-255).
  final List<String> modes;
  final String? username;
  final bool hasGateway;
  final bool certificatePinned;
  final bool systemLogin;

  /// A sessão pede o microfone, e o app precisa da permissão do sistema antes de conectar.
  final bool microphone;

  List<SessionMode> get sessionModes => [
    for (final m in modes.isEmpty ? [mode] : modes) SessionMode.fromWire(m),
  ];
}

class IdentityInfo {
  const IdentityInfo({required this.entered, required this.kind, required this.rdpUsername, this.rdpDomain});

  factory IdentityInfo.fromJson(Map<String, dynamic> json) => IdentityInfo(
    entered: json['entered'] as String,
    kind: json['kind'] as String,
    rdpUsername: json['rdp_username'] as String,
    rdpDomain: json['rdp_domain'] as String?,
  );

  final String entered;
  final String kind;
  final String rdpUsername;
  final String? rdpDomain;
}

/// Câmera deste computador que o perfil pode escolher (T-243).
class CameraInfo {
  const CameraInfo({required this.id, required this.name});

  final String id;
  final String name;
}

/// Câmeras que o motor leva ao host; `supported` falso no motor sem câmera.
class CameraList {
  const CameraList({required this.supported, this.cameras = const []});

  factory CameraList.fromJson(Map<String, dynamic> json) => CameraList(
    supported: json['supported'] as bool,
    cameras: [
      for (final c in (json['cameras'] as List<dynamic>).cast<Map<String, dynamic>>())
        CameraInfo(id: c['id'] as String, name: c['name'] as String),
    ],
  );

  final bool supported;
  final List<CameraInfo> cameras;
}

class FrameInfo {
  const FrameInfo({required this.width, required this.height, required this.seq});

  factory FrameInfo.fromJson(Map<String, dynamic> json) =>
      FrameInfo(width: json['width'] as int, height: json['height'] as int, seq: json['seq'] as int);

  final int width;
  final int height;
  final int seq;
}

/// Registro do histórico pessoal (pseudônimo: id do perfil, etapa e código, nunca conta ou tela).
class HistoryRecord {
  const HistoryRecord({
    required this.ts,
    required this.event,
    required this.profileId,
    required this.engine,
    this.stage,
    this.code,
    this.certSha256,
  });

  factory HistoryRecord.fromJson(Map<String, dynamic> json) => HistoryRecord(
    ts: DateTime.tryParse(json['ts'] as String? ?? '')?.toLocal(),
    event: json['event'] as String? ?? '',
    profileId: json['profile_id'] as String? ?? '',
    engine: json['engine'] as String? ?? '',
    stage: json['stage'] is String ? json['stage'] as String : null,
    code: json['code'] as String?,
    certSha256: json['cert_sha256'] as String?,
  );

  final DateTime? ts;
  final String event;
  final String profileId;
  final String engine;
  final String? stage;
  final String? code;
  final String? certSha256;
}

/// Modos de sessão, na forma serializada pelo core.
enum SessionMode {
  auto('AUTO'),
  privateExisting('PRIVATE_EXISTING'),
  sharedAssistance('SHARED_ASSISTANCE'),
  remoteLogin('REMOTE_LOGIN'),
  virtualHeadless('VIRTUAL_HEADLESS'),
  shadow('SHADOW');

  const SessionMode(this.wire);

  final String wire;

  static SessionMode fromWire(String? value) =>
      SessionMode.values.firstWhere((m) => m.wire == value, orElse: () => SessionMode.auto);

  /// Modos que abrem outra sessão: a UI precisa dizer que não é a sessão existente.
  bool get isSeparateSession => this == remoteLogin || this == virtualHeadless;
}

enum MouseButtonKind { left, middle, right, x1, x2 }

/// Registro deste dispositivo no Control Plane.
class CpStatus {
  const CpStatus({required this.enrolled, this.loggedIn = false, this.baseUrl, this.deviceId});

  factory CpStatus.fromJson(Map<String, dynamic> json) => CpStatus(
    enrolled: json['enrolled'] as bool? ?? false,
    loggedIn: json['logged_in'] as bool? ?? false,
    baseUrl: json['base_url'] as String?,
    deviceId: json['device_id'] as String?,
  );

  final bool enrolled;

  /// Há login guardado neste dispositivo; o IdP ainda pode tê-lo revogado.
  final bool loggedIn;
  final String? baseUrl;
  final String? deviceId;
}

/// O que mostrar durante o login por device code (RFC 8628).
class CpLogin {
  const CpLogin({required this.userCode, required this.verificationUri});

  factory CpLogin.fromJson(Map<String, dynamic> json) =>
      CpLogin(userCode: json['user_code'] as String, verificationUri: json['verification_uri'] as String);

  final String userCode;
  final String verificationUri;
}

class CpEndpoint {
  const CpEndpoint({
    required this.id,
    required this.localId,
    required this.address,
    required this.port,
    required this.allowedModes,
    this.pinnedCertSha256,
  });

  factory CpEndpoint.fromJson(Map<String, dynamic> json) => CpEndpoint(
    id: json['id'] as String,
    localId: json['local_id'] as String? ?? '',
    address: json['address'] as String? ?? '',
    port: json['port'] as int? ?? 3389,
    allowedModes: [for (final m in (json['allowed_modes'] as List? ?? const [])) m as String],
    pinnedCertSha256: json['pinned_cert_sha256'] as String?,
  );

  final String id;
  final String localId;
  final String address;
  final int port;
  final List<String> allowedModes;
  final String? pinnedCertSha256;
}

class CpHost {
  const CpHost({required this.id, required this.hostname, required this.online, required this.endpoints});

  factory CpHost.fromJson(Map<String, dynamic> json) => CpHost(
    id: json['host_device_id'] as String,
    hostname: json['hostname'] as String?,
    online: json['online'] as bool? ?? false,
    endpoints: [
      for (final e in (json['endpoints'] as List? ?? const [])) CpEndpoint.fromJson(e as Map<String, dynamic>),
    ],
  );

  final String id;
  final String? hostname;
  final bool online;
  final List<CpEndpoint> endpoints;
}

class CpConnectResult {
  const CpConnectResult({
    required this.profileId,
    required this.sessionId,
    required this.mode,
    required this.expiresAt,
    required this.hostNotified,
    this.controls,
  });

  factory CpConnectResult.fromJson(Map<String, dynamic> json) => CpConnectResult(
    profileId: json['profile_id'] as String,
    sessionId: json['session_id'] as String,
    mode: json['mode'] as String? ?? 'AUTO',
    expiresAt: json['expires_at'] as String? ?? '',
    hostNotified: json['host_notified'] as bool? ?? false,
    controls: json['controls'] as Map<String, dynamic>?,
  );

  /// `SessionControls` do acesso (somente visualização sem o escopo `control`).
  final Map<String, dynamic>? controls;
  final String profileId;
  final String sessionId;
  final String mode;
  final String expiresAt;
  final bool hostNotified;
}

/// Estado da sessão no Control Plane; `privacyState` vem do host.
class CpSessionView {
  const CpSessionView({required this.id, this.privacyState, required this.result, this.endedAt, this.denyReasonCode});

  factory CpSessionView.fromJson(Map<String, dynamic> json) => CpSessionView(
    id: json['id'] as String,
    privacyState: json['privacy_state'] as String?,
    result: json['result'] as String? ?? '',
    endedAt: json['ended_at'] as String?,
    denyReasonCode: json['deny_reason_code'] as String?,
  );

  final String id;
  final String? privacyState;
  final String result;
  final String? endedAt;
  final String? denyReasonCode;
}

class CpShareResult {
  const CpShareResult({required this.requestId, required this.status, required this.hostNotified});

  factory CpShareResult.fromJson(Map<String, dynamic> json) => CpShareResult(
    requestId: json['request_id'] as String,
    status: json['status'] as String? ?? '',
    hostNotified: json['host_notified'] as bool? ?? false,
  );

  final String requestId;
  final String status;
  final bool hostNotified;
}

/// O que a sessão permite com área de transferência e arquivos, já cruzado com a política e com o
/// motor RDP (T-108, T-501).
class SessionFeatures {
  const SessionFeatures({
    this.clipboardToHost = false,
    this.clipboardFromHost = false,
    this.transferFolder,
    this.sendFiles = false,
    this.receiveFiles = false,
  });

  factory SessionFeatures.fromJson(Map<String, dynamic> json) => SessionFeatures(
    clipboardToHost: json['clipboard_to_host'] as bool? ?? false,
    clipboardFromHost: json['clipboard_from_host'] as bool? ?? false,
    transferFolder: json['transfer_folder'] as String?,
    sendFiles: json['send_files'] as bool? ?? false,
    receiveFiles: json['receive_files'] as bool? ?? false,
  );

  static const none = SessionFeatures();

  final bool clipboardToHost;
  final bool clipboardFromHost;

  /// Pasta de troca da sessão; `null` com a transferência desligada.
  final String? transferFolder;
  final bool sendFiles;
  final bool receiveFiles;
}

/// Arquivo que passou (ou foi barrado) pela pasta de troca. `violation`: `direction_blocked`,
/// `extension_blocked`, `too_large`, `not_regular_file` ou `too_many_entries` (a varredura passou do
/// teto e removeu o que não conferiu).
class TransferResult {
  const TransferResult({required this.direction, required this.size, required this.sha256, this.violation});

  factory TransferResult.fromJson(Map<String, dynamic> json) => TransferResult(
    direction: json['direction'] as String? ?? '',
    size: json['size'] as int? ?? 0,
    sha256: json['sha256'] as String? ?? '',
    violation: json['violation'] as String?,
  );

  final String direction;
  final int size;
  final String sha256;
  final String? violation;

  bool get fromHost => direction == 'host_to_client';
}
