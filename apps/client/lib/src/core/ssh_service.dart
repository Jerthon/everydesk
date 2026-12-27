import 'events.dart';
import 'models.dart';

/// Perfil SSH (`SshProfile` do crate everydesk-ssh), editado como o JSON versionado do núcleo.
class SshProfileData {
  const SshProfileData(this.json);

  final Map<String, dynamic> json;

  String get id => json['id'] as String;
  String get name => json['name'] as String? ?? '';
  String get host => json['host'] as String? ?? '';
  int get port => json['port'] as int? ?? 22;
  String get username => json['username'] as String? ?? '';

  /// `password` ou `private_key`.
  String get auth => json['auth'] as String? ?? 'password';
  Map<String, dynamic>? get hostKey => json['host_key'] as Map<String, dynamic>?;
}

class SftpEntry {
  const SftpEntry({required this.name, required this.isDir, this.size});

  factory SftpEntry.fromJson(Map<String, dynamic> json) =>
      SftpEntry(name: json['name'] as String, isDir: json['is_dir'] as bool? ?? false, size: json['size'] as int?);

  final String name;
  final bool isDir;
  final int? size;
}

/// Resultado de uma transferência: direção, bytes e SHA-256 do conteúdo (a auditoria não guarda nomes).
class SftpReport {
  const SftpReport({required this.direction, required this.bytes, required this.sha256});

  factory SftpReport.fromJson(Map<String, dynamic> json) => SftpReport(
    direction: json['direction'] as String? ?? '',
    bytes: json['bytes'] as int? ?? 0,
    sha256: json['sha256'] as String? ?? '',
  );

  final String direction;
  final int bytes;
  final String sha256;
}

/// Terminal SSH e SFTP (tela 6): o núcleo é o crate everydesk-ssh exposto pela
/// everydesk-ffi; a chave do host e a política são decididas lá, nunca na UI.
abstract class SshService {
  /// Pedidos (chave do host, senha) e eventos dos terminais abertos.
  Stream<SshEvent> get events;

  Future<List<SshProfileData>> listProfiles();
  Future<Map<String, dynamic>> newProfile(String name, String host, String username, String auth);
  Future<String> saveProfile(Map<String, dynamic> json);
  Future<void> deleteProfile(String id);
  Future<void> storePassword(String profileId, String password);
  Future<String> generateKey(String profileId);
  Future<String> importKey(String profileId, String pem, String? passphrase);

  Future<int> connect(String profileId, {required int cols, required int rows});
  void write(int terminalId, List<int> data);
  void resize(int terminalId, int cols, int rows);
  Future<void> close(int terminalId);
  Future<void> answerHostKey(int promptId, bool accept);

  /// `password` nulo cancela o pedido.
  Future<void> answerPassword(int promptId, String? password, {bool remember = false});

  Future<List<SftpEntry>> sftpList(int terminalId, String path);
  Future<SftpReport> sftpDownload(int terminalId, String remote, String local);
  Future<SftpReport> sftpUpload(int terminalId, String local, String remote);
}

/// Erro quando não há núcleo (testes sem serviço falso); mantém a tela utilizável.
EdError sshUnavailable() => const EdError('Terminal SSH indisponível neste build.', code: 'ED-ENG-001');
