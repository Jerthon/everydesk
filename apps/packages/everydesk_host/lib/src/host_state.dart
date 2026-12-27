import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/widgets.dart';

import 'agent_api.dart';
import 'systemd.dart';

/// Estado do handoff em SCREAMING_SNAKE, como o agente o serializa; aceita também o nome da variante.
String handoffKey(String raw) =>
    raw.contains('_') ? raw : raw.replaceAllMapped(RegExp(r'(?<=[a-z])(?=[A-Z])'), (_) => '_').toUpperCase();

/// Estado compartilhado pelas telas do host: o que o agente informou na última leitura e o
/// rascunho do acesso não assistido (configuração única, editada em duas telas).
class HostState extends ChangeNotifier {
  HostState(this.api, {this.ctl = const CtlRunner(), ServiceControl? services})
    : services = services ?? SystemdServiceControl() {
    _subscription = api.changes.listen((_) => unawaited(refresh()));
  }

  final AgentApi api;
  final CtlRunner ctl;
  final ServiceControl services;

  /// Estado das units no systemd; `null` quando o systemd não respondeu.
  final Map<ServiceUnit, UnitState?> units = {};
  late final StreamSubscription<String> _subscription;

  Map<String, dynamic>? diagnosis;
  List<dynamic> sessions = const [];
  List<dynamic> endpoints = const [];
  Map<String, dynamic>? controlPlane;
  Map<String, dynamic>? matrix;

  /// Versão do pacote instalado; `null` fora do pacote (desenvolvimento).
  String? packageVersion;
  ({bool wanted, bool stored})? accountPassword;

  /// Som e microfone do servidor próprio (T-242); `null` em agente sem o método.
  Map<String, dynamic>? media;
  AgentError? error;
  bool loading = false;

  /// Configuração do acesso não assistido. Sem leitura (`unattendedReadable` falso) é um rascunho que a
  /// tela não salva, porque substituiria sem mostrar a configuração gravada no agente (T-234).
  Map<String, dynamic> unattended = defaultUnattended();
  bool unattendedReadable = false;

  /// Edição ainda não salva, que as leituras seguintes não trocam pela configuração do agente.
  bool unattendedEdited = false;

  /// Nomes dos titulares pela chave `u:<uid>` ou `g:<gid>`; `null` quando o NSS não conhece o número
  /// (conta apagada, domínio fora do ar).
  final Map<String, String?> principalNames = {};

  /// Conta de quem usa o app, para marcar "você" na lista de titulares.
  ({String name, int uid, List<int> gids})? currentUser;

  static Map<String, dynamic> defaultUnattended() => {
    'enabled': false,
    'acknowledgement': null,
    'allowed_uids': <int>[],
    'allowed_gids': <int>[],
    'source_networks': <String>[],
    'time_windows': <Map<String, dynamic>>[],
  };

  Map<String, dynamic> get capabilities =>
      (diagnosis?['capabilities'] as Map<String, dynamic>?) ?? const {'backends': <dynamic>[]};

  List<dynamic> get backends => (capabilities['backends'] as List?) ?? const [];

  /// Sessão gráfica de quem usa o app. Sem o `XDG_SESSION_ID` entre as sessões do agente (app aberto como
  /// unit do systemd, caso do autostart no Plasma 6), vale a única sessão gráfica da conta, como no painel.
  String? get ownSessionId {
    final env = api.ownSessionId;
    final uid = currentUser?.uid;
    final mine = [
      for (final s in sessions.cast<Map<String, dynamic>>())
        if (uid == null || s['uid'] == uid) '${s['session_id']}',
    ];
    if (env != null && (sessions.isEmpty || mine.contains(env))) {
      return env;
    }
    return mine.length == 1 ? mine.single : env;
  }

  /// O servidor próprio desta sessão só interessa a quem tem endpoint dele, ou quando ele está no ar.
  bool get showsServerUnit {
    final uid = currentUser?.uid;
    return (units[ServiceUnit.server]?.running ?? false) ||
        endpoints.cast<Map<String, dynamic>>().any(
          (e) => e['backend'] == 'everydesk' && (uid == null || e['owner_uid'] == null || e['owner_uid'] == uid),
        );
  }

  /// Ação no systemd; o erro (inclusive a senha recusada no polkit) volta para a tela.
  Future<void> controlService(ServiceUnit unit, ServiceAction action) async {
    try {
      await services.run(unit, action);
    } finally {
      await refresh();
    }
  }

  Future<void>? _reading;
  Completer<void>? _queued;

  /// Uma leitura por vez. Os pedidos e sinais que chegam durante ela viram uma leitura só, logo depois,
  /// que atende a todos: cada leitura são duas consultas ao systemd, nove chamadas ao agente e um processo
  /// para a versão do pacote, e uma conexão emite vários sinais seguidos.
  Future<void> refresh() {
    if (_reading == null) {
      return _reading = _read().whenComplete(_readNext);
    }
    return (_queued ??= Completer<void>()).future;
  }

  void _readNext() {
    final queued = _queued;
    _queued = null;
    _reading = queued == null ? null : _read().whenComplete(_readNext);
    queued?.complete(_reading);
  }

  Future<void> _read() async {
    loading = true;
    notifyListeners();
    // Antes das chamadas ao agente, que falham todas com ele parado.
    for (final unit in ServiceUnit.values) {
      units[unit] = await services.state(unit);
    }
    try {
      diagnosis = await api.diagnose();
      sessions = await api.sessions();
      endpoints = await api.endpoints();
      controlPlane = await api.controlPlaneStatus();
      matrix = await api.matrixStatus();
      packageVersion = await ctl.packageVersion();
      accountPassword = await api.accountPasswordStatus();
      media = await api.mediaSettings();
      final current = await api.unattendedAccess();
      // A edição pendente sobre a configuração lida fica; a feita às cegas dá lugar à gravada.
      if (current != null && !(unattendedReadable && unattendedEdited)) {
        unattended = current;
        unattendedReadable = true;
        unattendedEdited = false;
      }
      unawaited(_resolvePrincipals());
      error = null;
    } on AgentError catch (e) {
      error = e;
    } on Exception catch (e) {
      // Barramento do sistema inacessível chega como exceção do cliente D-Bus, não como AgentError.
      error = AgentError('$e');
    } finally {
      loading = false;
      notifyListeners();
    }
  }

  Future<void> setMedia({bool? audioOut, bool? microphoneIn, bool? cameraIn}) async {
    final account = (media?['account'] as Map<String, dynamic>?) ?? const {};
    try {
      await api.setMediaSettings(
        audioOut: audioOut ?? account['audio_out'] as bool? ?? true,
        microphoneIn: microphoneIn ?? account['microphone_in'] as bool? ?? true,
        cameraIn: cameraIn ?? account['camera_in'] as bool? ?? true,
      );
    } finally {
      await refresh();
    }
  }

  void editUnattended(void Function(Map<String, dynamic> draft) change) {
    final draft = jsonDecode(jsonEncode(unattended)) as Map<String, dynamic>;
    change(draft);
    unattended = draft;
    unattendedEdited = true;
    notifyListeners();
  }

  void addPrincipal({required bool group, required int id, String? name}) {
    final key = group ? 'allowed_gids' : 'allowed_uids';
    if (name != null) {
      principalNames['${group ? 'g' : 'u'}:$id'] = name;
    }
    editUnattended((d) {
      final list = ((d[key] as List?) ?? []).cast<int>().toList();
      if (!list.contains(id)) {
        list.add(id);
      }
      d[key] = list;
    });
    unawaited(_resolvePrincipals());
  }

  void removePrincipal({required bool group, required int id}) {
    final key = group ? 'allowed_gids' : 'allowed_uids';
    editUnattended((d) => d[key] = ((d[key] as List?) ?? []).cast<int>().where((v) => v != id).toList());
  }

  Future<void> _resolvePrincipals() async {
    currentUser ??= await ctl.currentUser();
    var changed = false;
    final sessionUids = [for (final s in sessions.cast<Map<String, dynamic>>()) ?(s['uid'] as int?)];
    for (final (database, prefix, ids) in [
      ('passwd', 'u', [...((unattended['allowed_uids'] as List?) ?? const []).cast<int>(), ...sessionUids]),
      ('group', 'g', ((unattended['allowed_gids'] as List?) ?? const []).cast<int>()),
    ]) {
      for (final id in ids) {
        if (!principalNames.containsKey('$prefix:$id')) {
          principalNames['$prefix:$id'] = await ctl.lookupName(database, id);
          changed = true;
        }
      }
    }
    if (changed) {
      notifyListeners();
    }
  }

  /// Liga o acesso não assistido já com quem usa o app entre os titulares (se nem o UID nem um
  /// grupo dele estiverem lá): sem titular o agente recusa a configuração. Devolve o nome incluído.
  Future<String?> enableUnattended() async {
    editUnattended((d) => d['enabled'] = true);
    final me = await ctl.currentUser();
    if (me == null) {
      return null;
    }
    final uids = ((unattended['allowed_uids'] as List?) ?? const []).cast<int>();
    final gids = ((unattended['allowed_gids'] as List?) ?? const []).cast<int>();
    if (uids.contains(me.uid) || me.gids.any(gids.contains)) {
      return null;
    }
    principalNames['u:${me.uid}'] = me.name;
    editUnattended((d) => d['allowed_uids'] = [...uids, me.uid]);
    return me.name;
  }

  Future<void> saveUnattended({String? acknowledgementText, String? version}) async {
    final enabled = unattended['enabled'] as bool? ?? false;
    await api.setUnattendedAccess(
      unattended,
      acknowledgementText: enabled ? acknowledgementText : null,
      version: enabled ? version : null,
    );
    unattendedEdited = false;
    await refresh();
  }

  /// A senha vai ao `everydeskctl`, que a confere pelo PAM no processo do usuário e entrega ao
  /// agente só o hash NT. Devolve a saída de erro, ou `null` quando confirmou.
  Future<String?> confirmAccountPassword(String password) async {
    final (code, output) = await ctl.runWithInput(['account-password', 'confirm', '--stdin'], password);
    await refresh();
    return code == 0 ? null : output.trim();
  }

  bool _disposed = false;

  /// Leituras ao agente em andamento podem terminar depois do fim do estado.
  @override
  void notifyListeners() {
    if (!_disposed) {
      super.notifyListeners();
    }
  }

  @override
  void dispose() {
    _disposed = true;
    unawaited(_subscription.cancel());
    super.dispose();
  }
}

/// `everydeskctl` para o que não passa pelo agente de sistema (ex.: assistente de energia, que
/// mexe em configurações do próprio usuário).
class CtlRunner {
  const CtlRunner({this.executable = 'everydeskctl'});

  final String executable;

  Future<(int, String)> run(List<String> args) async {
    try {
      final result = await Process.run(executable, args);
      return (result.exitCode, '${result.stdout}${result.stderr}');
    } on ProcessException catch (e) {
      return (127, e.message);
    }
  }

  /// Segredo pela entrada padrão: como argumento, apareceria na lista de processos.
  Future<(int, String)> runWithInput(List<String> args, String input) async {
    try {
      final process = await Process.start(executable, args);
      final stdout = process.stdout.transform(utf8.decoder).join();
      final stderr = process.stderr.transform(utf8.decoder).join();
      try {
        process.stdin.writeln(input);
        await process.stdin.close();
      } on IOException {
        // O ctl sai sem ler a entrada (conta sem senha no servidor próprio, agente fora do ar): o
        // motivo vem pelo código e pela saída de erro, e não pode se perder no EPIPE da escrita.
      }
      final code = await process.exitCode;
      return (code, '${await stdout}${await stderr}');
    } on ProcessException catch (e) {
      return (127, e.message);
    }
  }

  /// Conta de quem roda o app, com os grupos: um grupo permitido já faz dela titular.
  Future<({String name, int uid, List<int> gids})?> currentUser() async {
    try {
      final name = await Process.run('id', ['-un']);
      final uid = int.tryParse('${(await Process.run('id', ['-u'])).stdout}'.trim());
      final groups = await Process.run('id', ['-G']);
      if (name.exitCode != 0 || uid == null) {
        return null;
      }
      return (
        name: '${name.stdout}'.trim(),
        uid: uid,
        gids: '${groups.stdout}'.trim().split(RegExp(r'\s+')).map(int.tryParse).whereType<int>().toList(),
      );
    } on ProcessException {
      return null;
    }
  }

  /// Versão do pacote `everydesk` (`0.1.0+29` no DEB, `0.1.0-29.fc44` no RPM).
  Future<String?> packageVersion() async {
    for (final (program, args) in [
      ('dpkg-query', ['-W', r'-f=${Version}', 'everydesk']),
      ('rpm', ['-q', '--qf', '%{VERSION}-%{RELEASE}', 'everydesk']),
    ]) {
      try {
        final result = await Process.run(program, args);
        final text = '${result.stdout}'.trim();
        if (result.exitCode == 0 && text.isNotEmpty) {
          return text;
        }
      } on ProcessException {
        continue;
      }
    }
    return null;
  }

  /// Nome de uma conta ou grupo pelo número (NSS, inclusive SSSD).
  Future<String?> lookupName(String database, int id) async {
    try {
      final result = await Process.run('getent', [database, '$id']);
      final name = '${result.stdout}'.split(':').first.trim();
      return result.exitCode == 0 && name.isNotEmpty ? name : null;
    } on ProcessException {
      return null;
    }
  }

  /// Contas de pessoas (UID 1000 a 59999) e grupos (os mesmos números, mais `wheel` e `sudo`) que o NSS
  /// enumera, para sugerir na inclusão. Domínio com a enumeração desligada, padrão do SSSD, não aparece;
  /// o nome digitado ainda passa por [resolveId].
  Future<List<String>> listPrincipals(String database) async {
    try {
      final result = await Process.run('getent', [database]);
      if (result.exitCode != 0) {
        return const [];
      }
      final names = <String>{};
      for (final line in '${result.stdout}'.split('\n')) {
        if (line.split(':') case [final name, _, final idText, ...]) {
          final id = int.tryParse(idText) ?? -1;
          if ((id >= 1000 && id < 60000) || (database == 'group' && (name == 'wheel' || name == 'sudo'))) {
            names.add(name);
          }
        }
      }
      return names.toList()..sort();
    } on ProcessException {
      return const [];
    }
  }

  /// UID numérico de uma conta (NSS, inclusive SSSD), para a lista de titulares.
  Future<int?> resolveId(String database, String name) async {
    if (int.tryParse(name) case final id?) {
      return id;
    }
    try {
      final result = await Process.run('getent', [database, name]);
      final fields = '${result.stdout}'.split(':');
      return result.exitCode == 0 && fields.length > 2 ? int.tryParse(fields[2]) : null;
    } on ProcessException {
      return null;
    }
  }
}

class HostScope extends InheritedNotifier<HostState> {
  const HostScope({super.key, required HostState state, required super.child}) : super(notifier: state);

  static HostState of(BuildContext context) => context.dependOnInheritedWidgetOfExactType<HostScope>()!.notifier!;

  static HostState read(BuildContext context) =>
      (context.getElementForInheritedWidgetOfExactType<HostScope>()!.widget as HostScope).notifier!;
}
