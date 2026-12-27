import 'dart:convert';

import 'events.dart';
import 'native_core.dart';
import 'ssh_service.dart';

/// `SshService` sobre a FFI (`ssh_*`/`sftp_*`). Escrita e redimensionamento vão direto, porque só
/// enfileiram na tarefa dona da sessão; o resto passa pelos isolates de comando.
class NativeSshService implements SshService {
  NativeSshService(this._core);

  final NativeCoreApi _core;

  @override
  Stream<SshEvent> get events => _core.events.where((e) => e is SshEvent).cast<SshEvent>();

  @override
  Future<List<SshProfileData>> listProfiles() async {
    final list = await _core.command('ssh_list_profiles_json') as List<dynamic>;
    return [for (final p in list) SshProfileData(p as Map<String, dynamic>)];
  }

  @override
  Future<Map<String, dynamic>> newProfile(String name, String host, String username, String auth) async =>
      await _core.command('ssh_new_profile_json', {'name': name, 'host': host, 'username': username, 'auth': auth})
          as Map<String, dynamic>;

  @override
  Future<String> saveProfile(Map<String, dynamic> json) async =>
      await _core.command('ssh_save_profile_json', {'json': json}) as String;

  @override
  Future<void> deleteProfile(String id) => _core.command('ssh_delete_profile', {'profile_id': id});

  @override
  Future<void> storePassword(String profileId, String password) =>
      _core.command('ssh_store_password', {'profile_id': profileId, 'password': password});

  @override
  Future<String> generateKey(String profileId) async =>
      await _core.command('ssh_generate_key', {'profile_id': profileId}) as String;

  @override
  Future<String> importKey(String profileId, String pem, String? passphrase) async =>
      await _core.command('ssh_import_key', {'profile_id': profileId, 'pem': pem, 'passphrase': passphrase}) as String;

  @override
  Future<int> connect(String profileId, {required int cols, required int rows}) async =>
      await _core.command('ssh_connect', {'profile_id': profileId, 'cols': cols, 'rows': rows}) as int;

  @override
  void write(int terminalId, List<int> data) =>
      _core.fireAndForget('ssh_write', {'terminal_id': terminalId, 'data': base64Encode(data)});

  @override
  void resize(int terminalId, int cols, int rows) =>
      _core.fireAndForget('ssh_resize', {'terminal_id': terminalId, 'cols': cols, 'rows': rows});

  @override
  Future<void> close(int terminalId) => _core.command('ssh_close', {'terminal_id': terminalId});

  @override
  Future<void> answerHostKey(int promptId, bool accept) =>
      _core.command('ssh_answer_host_key', {'prompt_id': promptId, 'accept': accept});

  @override
  Future<void> answerPassword(int promptId, String? password, {bool remember = false}) =>
      _core.command('ssh_answer_password', {'prompt_id': promptId, 'password': password, 'remember': remember});

  @override
  Future<List<SftpEntry>> sftpList(int terminalId, String path) async {
    final list = await _core.command('sftp_list_json', {'terminal_id': terminalId, 'path': path}) as List<dynamic>;
    return [for (final e in list) SftpEntry.fromJson(e as Map<String, dynamic>)];
  }

  @override
  Future<SftpReport> sftpDownload(int terminalId, String remote, String local) async => SftpReport.fromJson(
    await _core.command('sftp_download', {'terminal_id': terminalId, 'remote': remote, 'local': local})
        as Map<String, dynamic>,
  );

  @override
  Future<SftpReport> sftpUpload(int terminalId, String local, String remote) async => SftpReport.fromJson(
    await _core.command('sftp_upload', {'terminal_id': terminalId, 'local': local, 'remote': remote})
        as Map<String, dynamic>,
  );
}
