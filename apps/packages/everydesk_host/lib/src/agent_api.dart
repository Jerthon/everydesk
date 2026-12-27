import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:dbus/dbus.dart';

/// Erro da API do agente; `name` é o nome D-Bus (ex.: `org.freedesktop.DBus.Error.AccessDenied`).
class AgentError implements Exception {
  const AgentError(this.message, {this.name});

  final String message;
  final String? name;

  bool get accessDenied => name?.endsWith('AccessDenied') ?? false;
  bool get unknownMethod => name?.endsWith('UnknownMethod') ?? false;
  bool get agentMissing => name?.endsWith('ServiceUnknown') ?? name?.endsWith('NameHasNoOwner') ?? false;

  @override
  String toString() => message;
}

typedef ShareRequest = ({String sessionId, String scope, int minutes});

/// Contrato da UI do host com o everydesk-agentd. Payloads são o JSON do agente;
/// os testes usam uma implementação falsa.
abstract class AgentApi {
  /// Mudanças de estado/capacidade anunciadas pelo agente; a UI recarrega o que mostra.
  Stream<String> get changes;

  /// Pedidos de compartilhamento feitos pelo cliente EveryDesk; a bandeja avisa quem está na sessão.
  Stream<ShareRequest> get shareRequests;

  Future<Map<String, dynamic>> diagnose();
  Future<Map<String, dynamic>> capabilities();
  Future<List<dynamic>> sessions();
  Future<List<dynamic>> endpoints();
  Future<Map<String, dynamic>> controlPlaneStatus();
  Future<Map<String, dynamic>> matrixStatus();

  /// `null` quando o agente não expõe a leitura da configuração (versões antigas).
  Future<Map<String, dynamic>?> unattendedAccess();
  Future<void> setUnattendedAccess(Map<String, dynamic> config, {String? acknowledgementText, String? version});

  Future<Map<String, dynamic>> provisionEndpoint(Map<String, dynamic> spec);
  Future<void> setEndpointEnabled(String id, bool enabled);
  Future<void> removeEndpoint(String id);
  Future<String> requestPhysicalShare(String sessionId, String scope, int durationSecs);
  Future<void> revokePhysicalShare(String sessionId);
  Future<String> enroll(String url, String token);
  Future<Map<String, dynamic>> updateMatrix();
  Future<Map<String, dynamic>> rollbackMatrix();
  Future<List<dynamic>> readAudit({bool all = false, int limit = 200});

  /// Servidor próprio: `wanted` diz se a conta tem endpoint dele; `stored`, se o hash da senha já
  /// está guardado. `null` quando o agente não tem o método (versões antigas).
  Future<({bool wanted, bool stored})?> accountPasswordStatus();

  /// Som, microfone e câmera do servidor próprio da conta (T-242, T-243): `policy` é o teto do
  /// administrador ou do Control Plane, `account` a escolha da conta. `null` quando o agente não tem o
  /// método.
  Future<Map<String, dynamic>?> mediaSettings();

  /// Só restringe o que a política libera; vale a partir da próxima conexão.
  Future<void> setMediaSettings({required bool audioOut, required bool microphoneIn, required bool cameraIn});

  /// Sessão gráfica do próprio usuário, para pedidos de compartilhamento.
  String? get ownSessionId;

  Future<void> close();
}

/// Implementação real sobre o barramento de sistema; ações sensíveis pedem autorização
/// interativa e o polkit do agente decide (a UI nunca decide por ele).
class DbusAgentApi implements AgentApi {
  DbusAgentApi(this._client)
    : _object = DBusRemoteObject(_client, name: busName, path: DBusObjectPath('/org/everydesk/Agent1'));

  static const busName = 'org.everydesk.Agent1';
  static const _interface = 'org.everydesk.Agent1';

  final DBusClient _client;
  final DBusRemoteObject _object;
  final _changes = StreamController<String>.broadcast();
  final _shareRequests = StreamController<ShareRequest>.broadcast();
  final _subscriptions = <StreamSubscription<Object>>[];

  static DbusAgentApi system() {
    final api = DbusAgentApi(DBusClient.system());
    for (final signal in ['StateChanged', 'CapabilitiesChanged', 'ShareRequested']) {
      api._subscriptions.add(
        DBusRemoteObjectSignalStream(object: api._object, interface: _interface, name: signal).listen((event) {
          api._changes.add(signal);
          if (signal == 'ShareRequested' && event.values.length >= 3) {
            api._shareRequests.add((
              sessionId: event.values[0].asString(),
              scope: event.values[1].asString(),
              minutes: event.values[2].asUint32(),
            ));
          }
        }),
      );
    }
    // O agente parado ou reiniciado não emite sinal; a troca de dono do nome é o que avisa a bandeja.
    api._subscriptions.add(
      api._client.nameOwnerChanged.where((e) => e.name == busName).listen((_) => api._changes.add('NameOwnerChanged')),
    );
    return api;
  }

  @override
  Stream<String> get changes => _changes.stream;

  @override
  Stream<ShareRequest> get shareRequests => _shareRequests.stream;

  @override
  String? get ownSessionId => Platform.environment['XDG_SESSION_ID'];

  Future<List<DBusValue>> _call(String method, List<DBusValue> args, {bool interactive = false}) async {
    try {
      final response = await _object.callMethod(_interface, method, args, allowInteractiveAuthorization: interactive);
      return response.values;
    } on DBusMethodResponseException catch (e) {
      final values = e.response.values;
      final detail = values.isNotEmpty ? values.first.toNative().toString() : e.errorName;
      throw AgentError(detail, name: e.errorName);
    }
  }

  Future<Object?> _json(String method, [List<DBusValue> args = const [], bool interactive = false]) async {
    final values = await _call(method, args, interactive: interactive);
    return jsonDecode(values.first.asString());
  }

  @override
  Future<Map<String, dynamic>> diagnose() async => await _json('Diagnose') as Map<String, dynamic>;

  @override
  Future<Map<String, dynamic>> capabilities() async => await _json('GetCapabilities') as Map<String, dynamic>;

  @override
  Future<List<dynamic>> sessions() async => await _json('ListSessions') as List<dynamic>;

  @override
  Future<List<dynamic>> endpoints() async => await _json('ListEndpoints') as List<dynamic>;

  @override
  Future<Map<String, dynamic>> controlPlaneStatus() async => await _json('ControlPlaneStatus') as Map<String, dynamic>;

  @override
  Future<Map<String, dynamic>> matrixStatus() async => await _json('MatrixStatus') as Map<String, dynamic>;

  @override
  Future<Map<String, dynamic>?> unattendedAccess() async {
    try {
      return await _json('GetUnattendedAccess') as Map<String, dynamic>;
    } on AgentError catch (e) {
      // Sem a leitura do estado (sessão sem assento, que o polkit trata como remota) ou com agente
      // antigo, a tela fica num rascunho que não salva, em vez de dar o agente como indisponível.
      if (e.unknownMethod || e.accessDenied) {
        return null;
      }
      rethrow;
    }
  }

  @override
  Future<void> setUnattendedAccess(Map<String, dynamic> config, {String? acknowledgementText, String? version}) =>
      _call('SetUnattendedAccess', [
        DBusString(
          jsonEncode({
            'config': config,
            'acknowledgement_text': acknowledgementText,
            'acknowledgement_version': version,
          }),
        ),
      ], interactive: true);

  @override
  Future<Map<String, dynamic>> provisionEndpoint(Map<String, dynamic> spec) async =>
      await _json('ProvisionEndpoint', [DBusString(jsonEncode(spec))], true) as Map<String, dynamic>;

  @override
  Future<void> setEndpointEnabled(String id, bool enabled) =>
      _call('SetEndpointEnabled', [DBusString(id), DBusBoolean(enabled)], interactive: true);

  @override
  Future<void> removeEndpoint(String id) => _call('RemoveEndpoint', [DBusString(id)], interactive: true);

  @override
  Future<String> requestPhysicalShare(String sessionId, String scope, int durationSecs) async {
    final values = await _call('RequestPhysicalShare', [
      DBusString(sessionId),
      DBusString(scope),
      DBusUint32(durationSecs),
    ], interactive: true);
    return values.first.asString();
  }

  @override
  Future<void> revokePhysicalShare(String sessionId) =>
      _call('RevokePhysicalShare', [DBusString(sessionId)], interactive: true);

  @override
  Future<String> enroll(String url, String token) async {
    final values = await _call('Enroll', [DBusString(url), DBusString(token)], interactive: true);
    return values.first.asString();
  }

  @override
  Future<Map<String, dynamic>> updateMatrix() async =>
      await _json('UpdateMatrix', const [], true) as Map<String, dynamic>;

  @override
  Future<Map<String, dynamic>> rollbackMatrix() async =>
      await _json('RollbackMatrix', const [], true) as Map<String, dynamic>;

  @override
  Future<List<dynamic>> readAudit({bool all = false, int limit = 200}) async =>
      await _json('ReadAudit', [DBusBoolean(all), DBusUint32(limit)], all) as List<dynamic>;

  @override
  Future<({bool wanted, bool stored})?> accountPasswordStatus() async {
    try {
      final values = await _call('NtlmStatus', const []);
      return (wanted: values[0].asBoolean(), stored: values[1].asBoolean());
    } on AgentError catch (e) {
      if (e.unknownMethod) {
        return null;
      }
      rethrow;
    }
  }

  @override
  Future<Map<String, dynamic>?> mediaSettings() async {
    try {
      return await _json('MediaSettings') as Map<String, dynamic>;
    } on AgentError catch (e) {
      if (e.unknownMethod) {
        return null;
      }
      rethrow;
    }
  }

  @override
  Future<void> setMediaSettings({required bool audioOut, required bool microphoneIn, required bool cameraIn}) async {
    await _call('SetMediaSettings', [DBusBoolean(audioOut), DBusBoolean(microphoneIn), DBusBoolean(cameraIn)]);
  }

  @override
  Future<void> close() async {
    for (final s in _subscriptions) {
      await s.cancel();
    }
    await _changes.close();
    await _shareRequests.close();
    await _client.close();
  }
}
