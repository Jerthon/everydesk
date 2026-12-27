import 'dart:async';

import 'package:dbus/dbus.dart';

/// Units do EveryDesk que o app mostra e controla. O agente é do sistema: iniciar, parar e reiniciar
/// passam pelo polkit (`org.freedesktop.systemd1.manage-units`, senha de administrador). O servidor
/// próprio é do gerenciador da sessão, sem senha.
enum ServiceUnit {
  agent('everydesk-agentd.service', system: true),
  server('app-org.everydesk.Rdpd.service', system: false);

  const ServiceUnit(this.unitName, {required this.system});

  final String unitName;
  final bool system;
}

enum ServiceAction { start, stop, restart }

class UnitState {
  const UnitState({required this.load, required this.active, this.sub = '', this.since});

  /// `loaded`, `not-found` ou `masked`.
  final String load;

  /// `active`, `inactive`, `failed`, `activating`, `deactivating` ou `reloading`.
  final String active;
  final String sub;
  final DateTime? since;

  bool get exists => load == 'loaded';
  bool get running => active == 'active' || active == 'reloading';
  bool get changing => active == 'activating' || active == 'deactivating';
}

/// Erro do systemd ou do polkit; `name` é o nome D-Bus do erro.
class ServiceError implements Exception {
  const ServiceError(this.message, {this.name});

  final String message;
  final String? name;

  /// Autenticação cancelada ou recusada no diálogo do polkit.
  bool get denied => name?.endsWith('AccessDenied') ?? false;

  @override
  String toString() => message;
}

abstract class ServiceControl {
  Future<UnitState?> state(ServiceUnit unit);

  /// Volta quando o systemd terminou a ação (ou depois de 20 s, com o estado que houver).
  Future<void> run(ServiceUnit unit, ServiceAction action);
}

class SystemdServiceControl implements ServiceControl {
  DBusClient? _system;
  DBusClient? _session;

  DBusClient _client(ServiceUnit unit) =>
      unit.system ? (_system ??= DBusClient.system()) : (_session ??= DBusClient.session());

  static const _manager = 'org.freedesktop.systemd1.Manager';

  DBusRemoteObject _object(DBusClient client, DBusObjectPath path) =>
      DBusRemoteObject(client, name: 'org.freedesktop.systemd1', path: path);

  @override
  Future<UnitState?> state(ServiceUnit unit) async {
    final client = _client(unit);
    try {
      // `LoadUnit` responde também por unit que não existe (LoadState `not-found`), sem privilégio.
      final reply = await _object(
        client,
        DBusObjectPath('/org/freedesktop/systemd1'),
      ).callMethod(_manager, 'LoadUnit', [DBusString(unit.unitName)], replySignature: DBusSignature('o'));
      final properties = await _object(
        client,
        reply.values.first.asObjectPath(),
      ).getAllProperties('org.freedesktop.systemd1.Unit');
      final since = properties['ActiveEnterTimestamp']?.asUint64() ?? 0;
      return UnitState(
        load: properties['LoadState']?.asString() ?? '',
        active: properties['ActiveState']?.asString() ?? '',
        sub: properties['SubState']?.asString() ?? '',
        since: since == 0 ? null : DateTime.fromMicrosecondsSinceEpoch(since),
      );
    } on DBusMethodResponseException {
      return null;
    } on Exception {
      // Sem barramento (sessão sem D-Bus, testes fora do Linux): o cartão não mostra a unit.
      return null;
    }
  }

  @override
  Future<void> run(ServiceUnit unit, ServiceAction action) async {
    final method = switch (action) {
      ServiceAction.start => 'StartUnit',
      ServiceAction.stop => 'StopUnit',
      ServiceAction.restart => 'RestartUnit',
    };
    final client = _client(unit);
    final DBusObjectPath job;
    try {
      final reply = await _object(client, DBusObjectPath('/org/freedesktop/systemd1')).callMethod(
        _manager,
        method,
        [DBusString(unit.unitName), const DBusString('replace')],
        replySignature: DBusSignature('o'),
        allowInteractiveAuthorization: unit.system,
      );
      job = reply.values.first.asObjectPath();
    } on DBusMethodResponseException catch (e) {
      final values = e.response.values;
      throw ServiceError(values.isNotEmpty ? values.first.toNative().toString() : e.errorName, name: e.errorName);
    }
    // A chamada volta com o job na fila; ele some do barramento quando a unit terminou de subir ou descer.
    final deadline = DateTime.now().add(const Duration(seconds: 20));
    while (DateTime.now().isBefore(deadline)) {
      try {
        await _object(client, job).getProperty('org.freedesktop.systemd1.Job', 'State');
      } on Exception {
        return;
      }
      await Future<void>.delayed(const Duration(milliseconds: 200));
    }
  }
}
