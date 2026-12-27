import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:everydesk_host/src/agent_api.dart';
import 'package:everydesk_host/src/app.dart';
import 'package:everydesk_host/src/host_state.dart';
import 'package:everydesk_host/src/screens/system_screens.dart';
import 'package:everydesk_host/src/secret_clipboard.dart';
import 'package:everydesk_host/src/systemd.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

class FakeAgent implements AgentApi {
  final changes$ = StreamController<String>.broadcast();
  final calls = <String>[];
  AgentError? failure;
  Map<String, dynamic>? setConfig;
  String? ackText;

  /// Configuração do acesso não assistido gravada no agente; sem `readable`, a leitura é negada.
  Map<String, dynamic> stored = HostState.defaultUnattended();
  bool readable = true;
  ({bool wanted, bool stored})? accountPassword;

  @override
  Stream<String> get changes => changes$.stream;

  final shareRequests$ = StreamController<ShareRequest>.broadcast();

  @override
  Stream<ShareRequest> get shareRequests => shareRequests$.stream;

  @override
  String? get ownSessionId => envSession;
  String? envSession = '2';

  void _check() {
    if (failure != null) {
      throw failure!;
    }
  }

  @override
  Future<Map<String, dynamic>> diagnose() async {
    _check();
    return {
      'capabilities': {
        'backends': [
          {
            'backend': 'krdp',
            'version': '6.8.3',
            'curtain_mechanism': 'CompositorOutputs',
            'modes': {
              'PRIVATE_EXISTING': {'status': 'SUPPORTED'},
              'REMOTE_LOGIN': {'status': 'UNSUPPORTED', 'reason': 'ED-BKD-005'},
            },
            'features': {
              'AUDIO_OUT': {'status': 'SUPPORTED'},
            },
          },
        ],
      },
      'matrix_entries': 3,
      'matrix_error': null,
      'endpoints': [
        {
          'id': 'privado',
          'mode': 'PRIVATE_EXISTING',
          'backend': 'krdp',
          'port': 3389,
          'enabled': true,
          'listening': true,
        },
      ],
      'unmanaged_listeners': <int>[],
      'power': {'will_suspend': true, 'idle_action': 'suspend', 'sleep_masked': false},
      'firewall': {'managed': true, 'rules': 2, 'conflicts': <String>[], 'notes': <String>[]},
      'vpn': {'interfaces': <dynamic>[], 'networks_outside_vpn': <dynamic>[]},
      'remediation': [
        {'code': 'ED-PWR-001', 'message': 'A política de energia suspenderá o host.', 'detail': null},
      ],
    };
  }

  @override
  Future<Map<String, dynamic>> capabilities() async => (await diagnose())['capabilities'] as Map<String, dynamic>;

  @override
  Future<List<dynamic>> sessions() async => [
    {
      'session_id': '2',
      'uid': 1000,
      'handoff': 'PrivateRemoteActive',
      'privacy': 'PRIVATE_ACTIVE',
      'endpoint': 'privado',
    },
  ];

  @override
  Future<List<dynamic>> endpoints() async => [
    {'id': 'privado', 'bind': '*', 'port': 3389, 'backend': 'krdp', 'mode': 'PRIVATE_EXISTING', 'enabled': true},
  ];

  @override
  Future<Map<String, dynamic>> controlPlaneStatus() async => {'enrolled': false};

  String? matrixChannel;

  @override
  Future<Map<String, dynamic>> matrixStatus() async => {
    'channel_url': matrixChannel,
    'active_serial': 7,
    'origin': 'package',
    'entries': 3,
    'error': null,
    'channel': <String, dynamic>{},
  };

  @override
  Future<Map<String, dynamic>?> unattendedAccess() async =>
      readable ? jsonDecode(jsonEncode(stored)) as Map<String, dynamic> : null;

  @override
  Future<void> setUnattendedAccess(Map<String, dynamic> config, {String? acknowledgementText, String? version}) async {
    setConfig = config;
    ackText = acknowledgementText;
    stored = jsonDecode(jsonEncode(config)) as Map<String, dynamic>;
  }

  @override
  Future<Map<String, dynamic>> provisionEndpoint(Map<String, dynamic> spec) async {
    calls.add('provision ${spec['mode']} ${spec['explicit_opt_in']}${spec['system_login'] == true ? ' conta' : ''}');
    return {'endpoint': spec['id'], 'certificate_sha256': 'AA:BB', 'transport_password': 'senha-uma-vez'};
  }

  @override
  Future<void> setEndpointEnabled(String id, bool enabled) async => calls.add('enable $id $enabled');

  @override
  Future<void> removeEndpoint(String id) async => calls.add('remove $id');

  @override
  Future<String> requestPhysicalShare(String sessionId, String scope, int durationSecs) async {
    calls.add('share $sessionId $scope $durationSecs');
    return 'ok';
  }

  @override
  Future<void> revokePhysicalShare(String sessionId) async => calls.add('revoke $sessionId');

  @override
  Future<String> enroll(String url, String token) async => 'dev';

  @override
  Future<Map<String, dynamic>> updateMatrix() async {
    calls.add('matrix update');
    return {'outcome': 'installed', 'serial': 8, 'previous': 7, 'entries': 4};
  }

  @override
  Future<Map<String, dynamic>> rollbackMatrix() async => {'installed': 2};

  @override
  Future<List<dynamic>> readAudit({bool all = false, int limit = 200}) async => [
    {'ts': '2026-11-23T10:00:00Z', 'component': 'agentd', 'event': 'endpoint_enabled', 'severity': 'warning'},
  ];

  @override
  Future<({bool wanted, bool stored})?> accountPasswordStatus() async => accountPassword;

  /// Teto da política e escolha da conta para o servidor próprio (T-242, T-243).
  Map<String, bool> mediaPolicy = {'audio_out': true, 'microphone_in': true, 'camera_in': true};
  Map<String, bool> mediaAccount = {'audio_out': true, 'microphone_in': true, 'camera_in': true};

  @override
  Future<Map<String, dynamic>?> mediaSettings() async => {'policy': mediaPolicy, 'account': mediaAccount};

  @override
  Future<void> setMediaSettings({required bool audioOut, required bool microphoneIn, required bool cameraIn}) async {
    _check();
    calls.add('media $audioOut $microphoneIn $cameraIn');
    mediaAccount = {'audio_out': audioOut, 'microphone_in': microphoneIn, 'camera_in': cameraIn};
  }

  @override
  Future<void> close() async {}
}

/// Agente cuja leitura de diagnóstico espera o teste liberar.
class GatedAgent extends FakeAgent {
  Completer<void>? gate;
  int diagnoses = 0;

  @override
  Future<Map<String, dynamic>> diagnose() async {
    diagnoses++;
    await gate?.future;
    return super.diagnose();
  }
}

/// Recusa a primeira criação de endpoint, como o agente faz com o IP:porta tomado entre abrir e criar, e segura
/// a segunda até o teste soltar.
class RefusingAgent extends FakeAgent {
  final attempts = <String>[];
  final release = Completer<void>();

  @override
  Future<Map<String, dynamic>> provisionEndpoint(Map<String, dynamic> spec) async {
    attempts.add('${spec['id']} ${spec['bind']}:${spec['port']}');
    if (attempts.length == 1) {
      throw const AgentError("conflito de IP/porta com o endpoint 'outro'");
    }
    await release.future;
    return super.provisionEndpoint(spec);
  }
}

class FakeCtl extends CtlRunner {
  const FakeCtl();

  @override
  Future<(int, String)> run(List<String> args) async => (0, '[]');

  @override
  Future<int?> resolveId(String database, String name) async =>
      int.tryParse(name) ??
      switch ((database, name)) {
        ('passwd', 'maria') => 1000,
        ('passwd', 'joao') => 1001,
        ('group', 'suporte') => 1500,
        _ => null,
      };

  @override
  Future<({String name, int uid, List<int> gids})?> currentUser() async =>
      (name: 'maria', uid: 1000, gids: const [1000, 10]);

  @override
  Future<String?> lookupName(String database, int id) async => switch ((database, id)) {
    ('passwd', 1000) => 'maria',
    ('passwd', 1001) => 'joao',
    ('group', 10) => 'wheel',
    ('group', 1500) => 'suporte',
    _ => null,
  };

  @override
  Future<String?> packageVersion() async => '0.1.0+30';

  @override
  Future<List<String>> listPrincipals(String database) async =>
      database == 'group' ? const ['suporte', 'wheel'] : const ['joao', 'maria'];
}

/// `everydeskctl power`: a configuração lida e o que a tela Energia pediu para mudar.
class PowerCtl extends FakeCtl {
  PowerCtl();

  final calls = <String>[];
  Map<String, dynamic> settings = {
    'desktop': 'Kde',
    'idle_supported': true,
    'idle_minutes': null,
    'has_lid': true,
    'lid_supported': true,
    'lid': 'suspend',
    'wake_on_lan': [
      {'connection': 'Cabo', 'uuid': 'uuid-1', 'enabled': false},
    ],
    'logind_idle_action': null,
  };

  @override
  Future<(int, String)> run(List<String> args) async {
    if (args.join(' ') == '--json power settings') {
      return (0, jsonEncode(settings));
    }
    calls.add(args.join(' '));
    switch (args) {
      case ['power', 'idle', final minutes]:
        settings = {...settings, 'idle_minutes': int.parse(minutes)};
      case ['power', 'lid', final action]:
        settings = {...settings, 'lid': action};
      case ['power', 'wake-on-lan', final uuid, final state]:
        settings = {
          ...settings,
          'wake_on_lan': [
            {'connection': 'Cabo', 'uuid': uuid, 'enabled': state == 'on'},
          ],
        };
    }
    return (0, '');
  }
}

/// `everydeskctl account-password confirm`: grava o que recebeu e, com sucesso, o agente passa a
/// ter o hash.
class PasswordCtl extends FakeCtl {
  PasswordCtl(this.agent, {this.result = (0, '')});

  final FakeAgent agent;
  (int, String) result;
  final inputs = <(List<String>, String)>[];

  @override
  Future<(int, String)> runWithInput(List<String> args, String input) async {
    inputs.add((args, input));
    agent.calls.add('ctl ${args.join(' ')}');
    if (result.$1 == 0) {
      agent.accountPassword = (wanted: true, stored: true);
    }
    return result;
  }
}

/// Agente com o servidor próprio entre os backends; como o agentd, não gera senha de transporte para ele.
class OwnServerAgent extends FakeAgent {
  @override
  Future<Map<String, dynamic>> diagnose() async {
    final report = await super.diagnose();
    ((report['capabilities'] as Map<String, dynamic>)['backends'] as List).add({
      'backend': 'everydesk',
      'version': '0.1.0',
      'modes': {
        'SHARED_ASSISTANCE': {'status': 'SUPPORTED'},
      },
      'features': <String, dynamic>{},
    });
    return report;
  }

  @override
  Future<Map<String, dynamic>> provisionEndpoint(Map<String, dynamic> spec) async {
    calls.add('provision ${spec['backend']} ${spec['mode']} ${spec['system_login']}');
    // Como o agentd: com endpoint do servidor próprio, a conta passa a querer o hash.
    accountPassword = (wanted: true, stored: accountPassword?.stored ?? false);
    return {'endpoint': spec['id'], 'certificate_sha256': 'AA:BB'};
  }
}

/// Servidor próprio com os dois modos, e um endpoint que já oferece os dois (T-255).
class BothModesAgent extends OwnServerAgent {
  @override
  Future<Map<String, dynamic>> diagnose() async {
    final report = await super.diagnose();
    final backends = (report['capabilities'] as Map<String, dynamic>)['backends'] as List;
    ((backends.last as Map<String, dynamic>)['modes'] as Map<String, dynamic>)['PRIVATE_EXISTING'] = {
      'status': 'SUPPORTED',
    };
    return report;
  }

  @override
  Future<List<dynamic>> endpoints() async => [
    {
      'id': 'acesso',
      'bind': '*',
      'port': 3390,
      'backend': 'everydesk',
      'mode': 'PRIVATE_EXISTING',
      'extra_modes': ['SHARED_ASSISTANCE'],
      'enabled': true,
    },
  ];

  @override
  Future<Map<String, dynamic>> provisionEndpoint(Map<String, dynamic> spec) {
    calls.add('modos ${[spec['mode'], ...?spec['extra_modes'] as List?].join('+')} ${spec['explicit_opt_in']}');
    return super.provisionEndpoint(spec);
  }
}

/// Abre "Novo endpoint" com o servidor próprio escolhido e a confirmação do modo dada.
Future<void> openOwnServerProvision(WidgetTester tester) async {
  await tester.tap(find.text('Sessões'));
  await tester.pumpAndSettle();
  await tester.tap(find.text('Novo endpoint'));
  await tester.pumpAndSettle();
  await tester.tap(find.text('KRdp 6.8.3').last);
  await tester.pumpAndSettle();
  await tester.tap(find.text('EveryDesk 0.1.0').last);
  await tester.pumpAndSettle();
  await tester.tap(
    find.widgetWithText(
      CheckboxListTile,
      'Confirmo que este endpoint não atende a sessão existente com a tela protegida.',
    ),
  );
  await tester.pumpAndSettle();
}

/// Configuração de antes da regra de instância única: dois endpoints do KRdp na mesma conta, e só o
/// último escuta.
class SharedConfigAgent extends FakeAgent {
  @override
  Future<Map<String, dynamic>> diagnose() async {
    final report = await super.diagnose();
    (report['endpoints'] as List).insert(0, {
      'id': 'compartilhado',
      'mode': 'SHARED_ASSISTANCE',
      'backend': 'krdp',
      'port': 3388,
      'enabled': true,
      'listening': false,
    });
    (report['remediation'] as List).add({
      'code': 'ED-PORT-006',
      'message': 'O servidor deste endpoint já atende outro endpoint e só escuta na porta dele.',
      'detail': "endpoint compartilhado (porta 3388) fora do ar: o servidor escuta na porta 3389 de 'privado'",
    });
    return report;
  }

  @override
  Future<List<dynamic>> endpoints() async => [
    {'id': 'compartilhado', 'bind': '*', 'port': 3388, 'backend': 'krdp', 'mode': 'SHARED_ASSISTANCE', 'enabled': true},
    ...await super.endpoints(),
  ];
}

/// Endpoint do servidor próprio da conta de quem usa o app.
class EverydeskEndpointAgent extends FakeAgent {
  @override
  Future<List<dynamic>> endpoints() async => [
    {
      'id': 'everydesk_privado',
      'bind': '*',
      'port': 3389,
      'backend': 'everydesk',
      'mode': 'PRIVATE_EXISTING',
      'enabled': true,
      'owner_uid': 1000,
    },
  ];
}

/// Leitura dos registros de todos os usuários presa na autenticação do polkit até o teste liberar.
class SlowAllAuditAgent extends FakeAgent {
  final allGate = Completer<void>();

  @override
  Future<List<dynamic>> readAudit({bool all = false, int limit = 200}) async {
    final own = await super.readAudit(limit: limit);
    if (!all) {
      return own;
    }
    await allGate.future;
    return [
      ...own,
      {'ts': '2026-11-23T11:00:00Z', 'component': 'rdpd', 'event': 'session_started', 'severity': 'info'},
    ];
  }
}

/// Cliente D-Bus sem barramento: a falha chega como exceção comum, não como AgentError.
class UnreachableBusAgent extends FakeAgent {
  @override
  Future<Map<String, dynamic>> diagnose() async => throw Exception('barramento do sistema inacessível');
}

/// systemd falso: guarda as ações e muda o estado como o systemd faria.
class FakeServices implements ServiceControl {
  final Map<ServiceUnit, UnitState> states = {
    ServiceUnit.agent: UnitState(
      load: 'loaded',
      active: 'active',
      sub: 'running',
      since: DateTime(2026, 12, 11, 19, 41),
    ),
    ServiceUnit.server: const UnitState(load: 'loaded', active: 'inactive', sub: 'dead'),
  };
  final actions = <String>[];
  ServiceError? failure;

  @override
  Future<UnitState?> state(ServiceUnit unit) async => states[unit];

  @override
  Future<void> run(ServiceUnit unit, ServiceAction action) async {
    if (failure != null) {
      throw failure!;
    }
    actions.add('${unit.name} ${action.name}');
    states[unit] = UnitState(
      load: 'loaded',
      active: action == ServiceAction.stop ? 'inactive' : 'active',
      since: DateTime(2026, 12, 11, 20),
    );
  }
}

Future<FakeAgent> pumpHost(
  WidgetTester tester, {
  Locale locale = const Locale('pt'),
  FakeAgent? agent,
  CtlRunner ctl = const FakeCtl(),
  FakeServices? services,
}) async {
  tester.view.physicalSize = const Size(1600, 1100);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
  final fake = agent ?? FakeAgent();
  await tester.pumpWidget(
    HostApp(
      state: HostState(fake, ctl: ctl, services: services ?? FakeServices()),
      locale: locale,
    ),
  );
  await tester.pumpAndSettle();
  return fake;
}

TextEditingController networks(WidgetTester tester) =>
    tester.widget<TextField>(find.widgetWithText(TextField, 'Redes de origem (CIDR)')).controller!;

FilledButton saveButton(WidgetTester tester) => tester.widget<FilledButton>(
  find.ancestor(of: find.text('Salvar').first, matching: find.byWidgetPredicate((w) => w is FilledButton)),
);

void main() {
  testWidgets('sinais seguidos do agente viram uma leitura em andamento e uma na fila', (tester) async {
    final agent = GatedAgent();
    await pumpHost(tester, agent: agent);
    final before = agent.diagnoses;
    agent.gate = Completer<void>();
    for (var i = 0; i < 5; i++) {
      agent.changes$.add('StateChanged');
    }
    await tester.pump();
    agent.gate!.complete();
    await tester.pumpAndSettle();
    expect(agent.diagnoses - before, 2);
  });

  testWidgets('senha copiada sai da área de transferência depois do prazo, se ninguém copiou outra coisa', (
    tester,
  ) async {
    String? system;
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
      switch (call.method) {
        case 'Clipboard.setData':
          system = (call.arguments as Map)['text'] as String?;
        case 'Clipboard.getData':
          return {'text': system};
      }
      return null;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(SystemChannels.platform, null));

    await SecretClipboard.copy('senha de uso único');
    expect(system, 'senha de uso único');
    expect(SecretClipboard.isSecret('senha de uso único'), isTrue);
    expect(SecretClipboard.isSecret('outro texto'), isFalse);
    await tester.pump(SecretClipboard.clearAfter);
    await tester.pump();
    expect(system, '');

    await SecretClipboard.copy('outra senha');
    system = 'texto copiado depois';
    await tester.pump(SecretClipboard.clearAfter);
    await tester.pump();
    expect(system, 'texto copiado depois');
  });

  testWidgets('status mostra backends, endpoints e pendências com o catálogo', (tester) async {
    await pumpHost(tester);
    expect(find.text('Agente do EveryDesk'), findsOneWidget);
    expect(find.text('Em execução'), findsOneWidget);
    expect(find.text('KRdp 6.8.3'), findsOneWidget);
    expect(find.textContaining('Sessão existente, privada'), findsWidgets);
    expect(find.textContaining('ED-PWR-001'), findsWidgets);
  });

  testWidgets('endpoint habilitado sem servidor na porta aparece como fora do ar', (tester) async {
    await pumpHost(tester, agent: SharedConfigAgent());
    expect(find.textContaining('ED-PORT-006 O servidor deste endpoint já atende outro endpoint'), findsOneWidget);
    expect(find.text('KRdp :3388 · ativado · não escuta'), findsOneWidget);
    await tester.tap(find.text('Sessões'));
    await tester.pumpAndSettle();
    expect(find.text('KRdp · *:3388 · não escuta'), findsOneWidget);
    expect(find.text('KRdp · *:3389'), findsOneWidget);
  });

  testWidgets('endpoint fora de PRIVATE_EXISTING exige confirmação e a senha aparece uma vez', (tester) async {
    final agent = await pumpHost(tester);
    await tester.tap(find.text('Sessões'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Novo endpoint'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Sessão existente, privada').last);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Novo login (sessão separada)').last);
    await tester.pumpAndSettle();
    final create = find.widgetWithText(FilledButton, 'Criar');
    expect(tester.widget<FilledButton>(create).onPressed, isNull);
    await tester.tap(
      find.widgetWithText(
        CheckboxListTile,
        'Confirmo que este endpoint não atende a sessão existente com a tela protegida.',
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(create);
    await tester.pumpAndSettle();
    expect(agent.calls, contains('provision REMOTE_LOGIN true'));
    expect(find.text('senha-uma-vez'), findsOneWidget);
    expect(find.textContaining('não será exibida de novo'), findsOneWidget);
  });

  testWidgets('endpoint KRdp pode aceitar a senha da conta e avisa o que ligar no app', (tester) async {
    final agent = await pumpHost(tester);
    await tester.tap(find.text('Sessões'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Novo endpoint'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Permitir entrar com a senha da conta deste computador'));
    await tester.pumpAndSettle();
    // O KRdp confere a senha pelo PAM a cada conexão: não há o que guardar.
    expect(find.widgetWithText(TextField, 'Senha desta conta'), findsNothing);
    await tester.tap(find.widgetWithText(FilledButton, 'Criar'));
    await tester.pumpAndSettle();
    expect(agent.calls, contains('provision PRIVATE_EXISTING false conta'));
    expect(find.textContaining('Entrar com a senha da conta do computador'), findsOneWidget);
  });

  testWidgets('servidor próprio entra com a senha da conta, sem senha de suporte', (tester) async {
    final agent = OwnServerAgent();
    final ctl = PasswordCtl(agent);
    await pumpHost(tester, agent: agent, ctl: ctl);
    await openOwnServerProvision(tester);
    expect(find.textContaining('Não há senha de suporte'), findsOneWidget);
    expect(find.text('Permitir entrar com a senha da conta deste computador'), findsNothing);
    await tester.tap(find.widgetWithText(FilledButton, 'Criar'));
    await tester.pumpAndSettle();
    expect(agent.calls, contains('provision everydesk SHARED_ASSISTANCE false'));
    expect(find.textContaining('não será exibida de novo'), findsNothing);
    // Em branco na criação, a senha é pedida ali mesmo, sem ir ao cartão da tela Status.
    expect(ctl.inputs, isEmpty);
    expect(find.text('Senha da conta ainda não confirmada'), findsOneWidget);
    await tester.enterText(find.widgetWithText(TextField, 'Senha desta conta'), 'senha-de-teste');
    await tester.pump();
    await tester.tap(find.widgetWithText(FilledButton, 'Confirmar senha'));
    await tester.pumpAndSettle();
    expect(ctl.inputs.single.$1, ['account-password', 'confirm', '--stdin']);
    expect(ctl.inputs.single.$2, 'senha-de-teste');
    expect(find.text('Senha confirmada.'), findsOneWidget);
  });

  testWidgets('servidor próprio oferece os dois modos no mesmo endpoint, o privado como padrão', (tester) async {
    final agent = BothModesAgent();
    await pumpHost(tester, agent: agent, ctl: PasswordCtl(agent));
    await tester.tap(find.text('Sessões'));
    await tester.pumpAndSettle();
    expect(find.text('acesso · Sessão existente, privada + Sessão existente, compartilhada'), findsOneWidget);
    await tester.tap(find.text('Novo endpoint'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('KRdp 6.8.3').last);
    await tester.pumpAndSettle();
    await tester.tap(find.text('EveryDesk 0.1.0').last);
    await tester.pumpAndSettle();
    final optIn = find.widgetWithText(
      CheckboxListTile,
      'Confirmo que este endpoint não atende a sessão existente com a tela protegida.',
    );
    expect(optIn, findsNothing);
    // O último modo marcado não sai: o endpoint fica sempre com um.
    await tester.tap(find.widgetWithText(FilterChip, 'Sessão existente, privada'));
    await tester.pumpAndSettle();
    expect(tester.widget<FilterChip>(find.widgetWithText(FilterChip, 'Sessão existente, privada')).selected, isTrue);
    await tester.tap(find.widgetWithText(FilterChip, 'Sessão existente, compartilhada'));
    await tester.pumpAndSettle();
    final create = find.widgetWithText(FilledButton, 'Criar');
    expect(tester.widget<FilledButton>(create).onPressed, isNull);
    await tester.tap(optIn);
    await tester.pumpAndSettle();
    await tester.tap(create);
    await tester.pumpAndSettle();
    expect(agent.calls, contains('modos PRIVATE_EXISTING+SHARED_ASSISTANCE true'));
  });

  testWidgets('senha da conta informada em Novo endpoint é confirmada logo depois da criação', (tester) async {
    final agent = OwnServerAgent();
    final ctl = PasswordCtl(agent);
    await pumpHost(tester, agent: agent, ctl: ctl);
    await openOwnServerProvision(tester);
    expect(find.textContaining('próximo login ou desbloqueio da tela'), findsOneWidget);
    await tester.enterText(find.widgetWithText(TextField, 'Senha desta conta'), 'senha-de-teste');
    await tester.pump();
    await tester.tap(find.widgetWithText(FilledButton, 'Criar'));
    await tester.pumpAndSettle();
    // O agente só aceita o hash de conta com endpoint do servidor próprio: primeiro o endpoint.
    expect(agent.calls.where((c) => c.startsWith('provision') || c.startsWith('ctl')), [
      'provision everydesk SHARED_ASSISTANCE false',
      'ctl account-password confirm --stdin',
    ]);
    expect(ctl.inputs.single.$2, 'senha-de-teste');
    expect(find.text('Senha confirmada.'), findsOneWidget);
    expect(find.widgetWithText(TextField, 'Senha desta conta'), findsNothing);
  });

  testWidgets('senha recusada na criação é pedida de novo no diálogo do endpoint criado', (tester) async {
    final agent = OwnServerAgent();
    final ctl = PasswordCtl(agent, result: (1, 'Error: ED-AUTH-001: o PAM recusou na fase de autenticação'));
    await pumpHost(tester, agent: agent, ctl: ctl);
    await openOwnServerProvision(tester);
    await tester.enterText(find.widgetWithText(TextField, 'Senha desta conta'), 'senha-errada');
    await tester.pump();
    await tester.tap(find.widgetWithText(FilledButton, 'Criar'));
    await tester.pumpAndSettle();
    expect(agent.calls, contains('provision everydesk SHARED_ASSISTANCE false'));
    expect(find.text('O sistema recusou a senha.'), findsOneWidget);

    ctl.result = (0, '');
    await tester.enterText(find.widgetWithText(TextField, 'Senha desta conta'), 'senha-certa');
    await tester.pump();
    await tester.tap(find.widgetWithText(FilledButton, 'Confirmar senha'));
    await tester.pumpAndSettle();
    expect(ctl.inputs.map((i) => i.$2), ['senha-errada', 'senha-certa']);
    expect(find.text('Senha confirmada.'), findsOneWidget);
    expect(find.text('O sistema recusou a senha.'), findsNothing);
  });

  testWidgets('com a senha da conta já confirmada, o campo de Novo endpoint é opcional', (tester) async {
    final agent = OwnServerAgent()..accountPassword = (wanted: true, stored: true);
    final ctl = PasswordCtl(agent);
    await pumpHost(tester, agent: agent, ctl: ctl);
    await openOwnServerProvision(tester);
    expect(find.textContaining('Informe só se a trocou'), findsOneWidget);
    await tester.tap(find.widgetWithText(FilledButton, 'Criar'));
    await tester.pumpAndSettle();
    expect(ctl.inputs, isEmpty);
    expect(find.text('Senha da conta confirmada'), findsOneWidget);
    expect(find.widgetWithText(TextField, 'Senha desta conta'), findsNothing);
  });

  testWidgets('trocar o backend zera a confirmação dada para o modo anterior', (tester) async {
    await pumpHost(tester, agent: OwnServerAgent());
    await tester.tap(find.text('Sessões'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Novo endpoint'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Sessão existente, privada').last);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Novo login (sessão separada)').last);
    await tester.pumpAndSettle();
    final optIn = find.widgetWithText(
      CheckboxListTile,
      'Confirmo que este endpoint não atende a sessão existente com a tela protegida.',
    );
    await tester.tap(optIn);
    await tester.pumpAndSettle();
    expect(tester.widget<CheckboxListTile>(optIn).value, isTrue);

    // O servidor próprio só tem a assistência compartilhada: o modo muda junto, e o risco também.
    await tester.tap(find.text('KRdp 6.8.3').last);
    await tester.pumpAndSettle();
    await tester.tap(find.text('EveryDesk 0.1.0').last);
    await tester.pumpAndSettle();
    expect(find.text('A sessão existente fica visível na tela física do host.'), findsOneWidget);
    expect(tester.widget<CheckboxListTile>(optIn).value, isFalse);
    expect(tester.widget<FilledButton>(find.widgetWithText(FilledButton, 'Criar')).onPressed, isNull);
  });

  testWidgets('Novo endpoint sugere id e porta livres e aplica as regras enquanto se digita', (tester) async {
    await pumpHost(tester);
    await tester.tap(find.text('Sessões'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Novo endpoint'));
    await tester.pumpAndSettle();
    final id = find.byKey(const Key('endpoint-id'));
    final bind = find.byKey(const Key('endpoint-bind'));
    final port = find.byKey(const Key('endpoint-port'));
    final create = find.widgetWithText(FilledButton, 'Criar');
    String text(Finder field) => tester.widget<TextField>(field).controller!.text;
    // "privado" e a 3389 já são do endpoint que existe.
    expect((text(id), text(port)), ('privado-2', '3390'));
    expect(find.text('Letras minúsculas sem acento, números, - e _.'), findsOneWidget);

    await tester.enterText(id, 'Acesso Público!');
    await tester.pump();
    expect(text(id), 'acesso-publico');
    await tester.enterText(id, 'privado');
    await tester.pump();
    expect(find.text('Já existe um endpoint com esse identificador.'), findsOneWidget);
    expect(tester.widget<FilledButton>(create).onPressed, isNull);
    await tester.enterText(id, '');
    await tester.pump();
    expect(find.text('Informe um identificador.'), findsOneWidget);
    await tester.enterText(id, 'suporte');
    await tester.pump();
    expect(tester.widget<FilledButton>(create).onPressed, isNotNull);

    // A 3389 é do endpoint de todos os endereços: tomada também num IP só.
    await tester.enterText(port, '3389');
    await tester.enterText(bind, '192.168.0.10');
    await tester.pump();
    expect(find.text('Porta já usada pelo endpoint privado.'), findsOneWidget);
    expect(tester.widget<FilledButton>(create).onPressed, isNull);
    await tester.enterText(port, '0');
    await tester.pump();
    expect(find.text('Use uma porta de 1 a 65535.'), findsOneWidget);
    await tester.enterText(port, '3391');
    for (final wrong in ['0.0.0.0', '::', 'rede-local']) {
      await tester.enterText(bind, wrong);
      await tester.pump();
      expect(find.text('Use * para todos os endereços, ou um IP deste computador.'), findsOneWidget, reason: wrong);
      expect(tester.widget<FilledButton>(create).onPressed, isNull);
    }
    await tester.enterText(bind, '192.168.0.10');
    await tester.pump();
    expect(tester.widget<FilledButton>(create).onPressed, isNotNull);
  });

  testWidgets('o que o agente recusa aparece no diálogo, que fica com o preenchido para corrigir', (tester) async {
    final agent = RefusingAgent();
    await pumpHost(tester, agent: agent);
    await tester.tap(find.text('Sessões'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Novo endpoint'));
    await tester.pumpAndSettle();
    final id = find.byKey(const Key('endpoint-id'));
    final port = find.byKey(const Key('endpoint-port'));
    String text(Finder field) => tester.widget<TextField>(field).controller!.text;
    await tester.enterText(id, 'suporte');
    await tester.enterText(port, '3395');
    await tester.pump();
    await tester.tap(find.widgetWithText(FilledButton, 'Criar'));
    await tester.pumpAndSettle();
    expect(find.text("conflito de IP/porta com o endpoint 'outro'"), findsOneWidget);
    expect((text(id), text(port)), ('suporte', '3395'));

    // Corrigida a porta, a criação segue; até o agente responder, o diálogo não fecha.
    await tester.enterText(port, '3396');
    await tester.pump();
    await tester.tap(find.widgetWithText(FilledButton, 'Criar'));
    await tester.pump();
    expect(find.text("conflito de IP/porta com o endpoint 'outro'"), findsNothing);
    expect(tester.widget<TextButton>(find.widgetWithText(TextButton, 'Cancelar')).onPressed, isNull);
    await tester.sendKeyEvent(LogicalKeyboardKey.escape);
    await tester.pump();
    expect(id, findsOneWidget);
    agent.release.complete();
    await tester.pumpAndSettle();
    expect(id, findsNothing);
    expect(agent.attempts, ['suporte *:3395', 'suporte *:3396']);
    expect(find.text('senha-uma-vez'), findsOneWidget);
  });

  testWidgets('acesso não assistido só grava com o aceite exibido', (tester) async {
    final agent = await pumpHost(tester);
    await tester.tap(find.text('Autorizações'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Habilitar acesso não assistido'));
    await tester.pumpAndSettle();
    await tester.enterText(find.widgetWithText(TextField, 'Redes de origem (CIDR)'), '10.0.0.0/8');
    await tester.tap(find.text('Salvar').first);
    await tester.pumpAndSettle();
    final confirm = find.widgetWithText(FilledButton, 'Confirmar');
    expect(tester.widget<FilledButton>(confirm).onPressed, isNull);
    await tester.tap(find.byType(CheckboxListTile).last);
    await tester.pumpAndSettle();
    await tester.tap(confirm);
    await tester.pumpAndSettle();
    expect(agent.setConfig?['enabled'], isTrue);
    expect(agent.setConfig?['source_networks'], ['10.0.0.0/8']);
    expect(agent.ackText, contains('acesso não assistido'));
  });

  testWidgets('ligar o acesso não assistido inclui o próprio usuário entre os titulares', (tester) async {
    final agent = await pumpHost(tester);
    await tester.tap(find.text('Autorizações'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Habilitar acesso não assistido'));
    await tester.pumpAndSettle();
    expect(find.text('Seu usuário (maria) foi incluído entre os titulares permitidos.'), findsOneWidget);

    await tester.tap(find.text('Salvar').first);
    await tester.pumpAndSettle();
    await tester.tap(find.byType(CheckboxListTile).last);
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(FilledButton, 'Confirmar'));
    await tester.pumpAndSettle();
    expect(agent.setConfig?['allowed_uids'], [1000]);
  });

  testWidgets('a configuração gravada aparece de novo ao reabrir o app', (tester) async {
    final agent = FakeAgent()
      ..stored = {
        ...HostState.defaultUnattended(),
        'enabled': true,
        'allowed_uids': [1000],
        'source_networks': ['192.168.56.0/24'],
      };
    await pumpHost(tester, agent: agent);
    await tester.tap(find.text('Autorizações'));
    await tester.pumpAndSettle();
    expect(tester.widget<SwitchListTile>(find.byType(SwitchListTile).first).value, isTrue);
    expect(networks(tester).text, '192.168.56.0/24');
    expect(saveButton(tester).onPressed, isNotNull);
    expect(find.text('maria (você)'), findsOneWidget);
    expect(find.text('UID 1000'), findsOneWidget);
  });

  testWidgets('leitura com a tela aberta chega ao campo, sem trocar a edição pendente', (tester) async {
    final agent = await pumpHost(tester);
    await tester.tap(find.text('Autorizações'));
    await tester.pumpAndSettle();
    expect(networks(tester).text, isEmpty);

    agent.stored = {
      ...HostState.defaultUnattended(),
      'source_networks': ['192.168.56.0/24'],
    };
    agent.changes$.add('StateChanged');
    await tester.pumpAndSettle();
    expect(networks(tester).text, '192.168.56.0/24');

    await tester.enterText(find.widgetWithText(TextField, 'Redes de origem (CIDR)'), '10.0.0.0/8');
    agent.stored = {
      ...HostState.defaultUnattended(),
      'source_networks': ['172.16.0.0/12'],
    };
    agent.changes$.add('StateChanged');
    await tester.pumpAndSettle();
    expect(networks(tester).text, '10.0.0.0/8');
    await tester.tap(find.text('Salvar').first);
    await tester.pumpAndSettle();
    expect(agent.setConfig?['source_networks'], ['10.0.0.0/8']);
  });

  testWidgets('sem ler a configuração gravada, o app não salva por cima dela', (tester) async {
    await pumpHost(tester, agent: FakeAgent()..readable = false);
    await tester.tap(find.text('Autorizações'));
    await tester.pumpAndSettle();
    expect(find.textContaining('o app não salva daqui'), findsOneWidget);
    expect(saveButton(tester).onPressed, isNull);
  });

  testWidgets('campos de horário acompanham a janela que mostram, ao reler e ao remover outra', (tester) async {
    Map<String, dynamic> window(String start) => {
      'days': ['mon'],
      'start': start,
      'end': '18:00',
    };
    final agent = FakeAgent()
      ..stored = {
        ...HostState.defaultUnattended(),
        'time_windows': [window('08:00'), window('09:00')],
      };
    await pumpHost(tester, agent: agent);
    await tester.tap(find.text('Autorizações'));
    await tester.pumpAndSettle();
    List<String> starts() => tester
        .widgetList<TextField>(find.widgetWithText(TextField, 'Início (HH:MM)'))
        .map((f) => f.controller!.text)
        .toList();
    expect(starts(), ['08:00', '09:00']);

    // Outra ferramenta muda a configuração com a tela aberta e sem edição pendente.
    agent.stored = {
      ...HostState.defaultUnattended(),
      'time_windows': [window('07:30'), window('09:00')],
    };
    agent.changes$.add('StateChanged');
    await tester.pumpAndSettle();
    expect(starts(), ['07:30', '09:00']);

    expect(find.byTooltip('Remover'), findsNWidgets(2));
    await tester.tap(find.byTooltip('Remover').first);
    await tester.pumpAndSettle();
    final state = HostScope.read(tester.element(find.byType(SwitchListTile).first));
    expect((state.unattended['time_windows'] as List).cast<Map<String, dynamic>>().single['start'], '09:00');
    expect(starts(), ['09:00']);
  });

  test('grupo permitido já faz de quem usa o app um titular', () async {
    final state = HostState(FakeAgent(), ctl: const FakeCtl())..editUnattended((d) => d['allowed_gids'] = [10]);
    expect(await state.enableUnattended(), isNull);
    expect(state.unattended['allowed_uids'], isEmpty);
    expect(state.unattended['enabled'], isTrue);
  });

  testWidgets('titulares por nome viram UID e o compartilhamento pede ao agente', (tester) async {
    final agent = await pumpHost(tester);
    await tester.tap(find.text('Autorizações'));
    await tester.pumpAndSettle();
    expect(find.textContaining('Nenhum usuário ou grupo permitido'), findsOneWidget);
    await tester.enterText(find.widgetWithText(TextField, 'Nome ou número (UID/GID)'), 'maria');
    await tester.tap(find.widgetWithText(FilledButton, 'Adicionar'));
    await tester.pumpAndSettle();
    expect(find.text('maria (você)'), findsOneWidget);
    expect(find.text('UID 1000'), findsOneWidget);

    await tester.tap(find.text('Grupo'));
    await tester.pumpAndSettle();
    await tester.enterText(find.widgetWithText(TextField, 'Nome ou número (UID/GID)'), '1500');
    await tester.tap(find.widgetWithText(FilledButton, 'Adicionar'));
    await tester.pumpAndSettle();
    expect(find.text('suporte'), findsOneWidget);
    expect(find.text('GID 1500'), findsOneWidget);
    expect(find.text('1 usuário · 1 grupo'), findsOneWidget);

    await tester.enterText(find.widgetWithText(TextField, 'Nome ou número (UID/GID)'), 'suporte');
    await tester.tap(find.widgetWithText(FilledButton, 'Adicionar'));
    await tester.pumpAndSettle();
    expect(find.text('suporte já está na lista.'), findsOneWidget);

    await tester.tap(find.text('Compartilhar a minha sessão'));
    await tester.pumpAndSettle();
    expect(agent.calls, contains('share 2 view_only 1800'));
  });

  testWidgets('lista de titulares filtra pela pesquisa e remove pelo nome', (tester) async {
    final agent = FakeAgent()
      ..stored = {
        ...HostState.defaultUnattended(),
        'allowed_uids': [1000, 1001, 4242],
        'allowed_gids': [10],
      };
    await pumpHost(tester, agent: agent);
    await tester.tap(find.text('Autorizações'));
    await tester.pumpAndSettle();
    expect(find.text('joao'), findsOneWidget);
    expect(find.text('wheel'), findsOneWidget);
    // Conta que o NSS não conhece mais aparece pelo número.
    expect(find.text('Usuário 4242'), findsOneWidget);

    await tester.enterText(find.widgetWithText(TextField, 'Pesquisar usuário ou grupo'), 'jo');
    await tester.pumpAndSettle();
    expect(find.text('joao'), findsOneWidget);
    expect(find.text('maria (você)'), findsNothing);
    expect(find.text('wheel'), findsNothing);

    await tester.tap(find.byTooltip('Remover joao'));
    await tester.pumpAndSettle();
    expect(find.textContaining('Nenhum resultado para "jo"'), findsOneWidget);
    await tester.tap(find.byTooltip('Limpar a pesquisa'));
    await tester.pumpAndSettle();
    expect(find.text('2 usuários · 1 grupo'), findsOneWidget);

    await tester.tap(find.text('Salvar').first);
    await tester.pumpAndSettle();
    expect(agent.setConfig?['allowed_uids'], [1000, 4242]);
    expect(agent.setConfig?['allowed_gids'], [10]);
  });

  testWidgets('sessões mostram o estado em selos e o registro do dispositivo', (tester) async {
    await pumpHost(tester);
    await tester.tap(find.text('Sessões'));
    await tester.pumpAndSettle();
    expect(find.text('Sessão 2 · maria'), findsOneWidget);
    expect(find.text('Acesso remoto privado'), findsOneWidget);
    expect(find.text('Privado: tela física protegida'), findsOneWidget);
    expect(find.text('PRIVATE_ACTIVE'), findsNothing);
    expect(find.text('Dispositivo e Control Plane'), findsOneWidget);
    expect(find.text('Registrar'), findsOneWidget);
  });

  testWidgets('versão do pacote e matriz sem canal, sem botão que não funcionaria', (tester) async {
    await pumpHost(tester);
    expect(find.text('EveryDesk 0.1.0+30'), findsOneWidget);
    expect(find.text('Matriz de compatibilidade 7, do pacote, com 3 combinações conhecidas'), findsOneWidget);
    expect(find.text('Procurar matriz nova'), findsNothing);
    expect(find.text('Atualizações'), findsNothing);
  });

  testWidgets('com o canal da organização, a matriz nova se procura pelo app', (tester) async {
    final agent = FakeAgent()..matrixChannel = 'https://matriz.exemplo.invalid/';
    await pumpHost(tester, agent: agent);
    await tester.tap(find.text('Procurar matriz nova'));
    await tester.pumpAndSettle();
    expect(agent.calls, contains('matrix update'));
    expect(find.text('Matriz 8 instalada.'), findsOneWidget);
  });

  testWidgets('registros mostram a auditoria do agente', (tester) async {
    await pumpHost(tester);
    await tester.tap(find.text('Registros'));
    await tester.pumpAndSettle();
    expect(find.text('endpoint_enabled · agentd'), findsOneWidget);
  });

  testWidgets('registros de todos que chegam depois de desmarcar o filtro não substituem os da conta', (tester) async {
    final agent = SlowAllAuditAgent();
    await pumpHost(tester, agent: agent);
    await tester.tap(find.text('Registros'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Todos os usuários (administrador)'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Todos os usuários (administrador)'));
    await tester.pumpAndSettle();
    expect(tester.widget<FilterChip>(find.byType(FilterChip)).selected, isFalse);

    // O administrador termina de se autenticar no polkit depois.
    agent.allGate.complete();
    await tester.pumpAndSettle();
    expect(find.text('endpoint_enabled · agentd'), findsOneWidget);
    expect(find.text('session_started · rdpd'), findsNothing);
  });

  testWidgets('agente se reinicia e para pelo app, com confirmação para parar', (tester) async {
    final services = FakeServices();
    await pumpHost(tester, services: services);
    expect(find.text('Servidor de acesso desta sessão'), findsNothing);
    await tester.tap(find.widgetWithText(OutlinedButton, 'Reiniciar'));
    await tester.pumpAndSettle();
    expect(services.actions, ['agent restart']);

    await tester.tap(find.widgetWithText(OutlinedButton, 'Parar'));
    await tester.pumpAndSettle();
    expect(find.text('Parar o agente do EveryDesk?'), findsOneWidget);
    await tester.tap(find.widgetWithText(FilledButton, 'Parar'));
    await tester.pumpAndSettle();
    expect(services.actions, ['agent restart', 'agent stop']);
    expect(find.text('Parado'), findsOneWidget);
    expect(find.textContaining('Com o agente parado'), findsOneWidget);

    await tester.tap(find.widgetWithText(FilledButton, 'Iniciar'));
    await tester.pumpAndSettle();
    expect(services.actions.last, 'agent start');
    expect(find.text('Em execução'), findsOneWidget);
  });

  testWidgets('servidor próprio aparece para quem tem endpoint dele, e a senha recusada avisa', (tester) async {
    final services = FakeServices()
      ..failure = const ServiceError('cancelado', name: 'org.freedesktop.DBus.Error.AccessDenied');
    await pumpHost(tester, agent: EverydeskEndpointAgent(), services: services);
    expect(find.text('Servidor de acesso desta sessão'), findsOneWidget);
    expect(find.text('app-org.everydesk.Rdpd.service'), findsOneWidget);
    await tester.tap(find.widgetWithText(FilledButton, 'Iniciar'));
    await tester.pumpAndSettle();
    expect(find.textContaining('o polkit recusou'), findsOneWidget);
  });

  testWidgets('conta sem endpoint do servidor próprio não vê o pedido de senha', (tester) async {
    await pumpHost(tester);
    expect(find.text('Senha da conta para o acesso remoto'), findsNothing);
  });

  testWidgets('senha da conta vai ao everydeskctl pela entrada padrão', (tester) async {
    final agent = FakeAgent()..accountPassword = (wanted: true, stored: false);
    final ctl = PasswordCtl(agent);
    await pumpHost(tester, agent: agent, ctl: ctl);
    expect(find.text('Senha da conta ainda não confirmada'), findsOneWidget);
    final confirm = find.widgetWithText(FilledButton, 'Confirmar senha');
    expect(tester.widget<FilledButton>(confirm).onPressed, isNull);

    final field = find.widgetWithText(TextField, 'Senha desta conta');
    await tester.enterText(field, 'senha-de-teste');
    await tester.pump();
    await tester.tap(confirm);
    await tester.pumpAndSettle();
    expect(ctl.inputs.single.$1, ['account-password', 'confirm', '--stdin']);
    expect(ctl.inputs.single.$2, 'senha-de-teste');
    expect(find.text('Senha da conta confirmada'), findsOneWidget);
    expect(find.text('Senha confirmada.'), findsOneWidget);
    expect(tester.widget<TextField>(field).controller!.text, isEmpty);
  });

  testWidgets('senha recusada pelo PAM aparece como recusa do sistema', (tester) async {
    final agent = FakeAgent()..accountPassword = (wanted: true, stored: false);
    final ctl = PasswordCtl(agent, result: (1, 'Error: ED-AUTH-001: o PAM recusou na fase de autenticação'));
    await pumpHost(tester, agent: agent, ctl: ctl);
    await tester.enterText(find.widgetWithText(TextField, 'Senha desta conta'), 'senha-errada');
    await tester.pump();
    await tester.tap(find.widgetWithText(FilledButton, 'Confirmar senha'));
    await tester.pumpAndSettle();
    expect(find.text('O sistema recusou a senha.'), findsOneWidget);
    expect(find.text('Senha da conta ainda não confirmada'), findsOneWidget);
  });

  testWidgets('Mídia: a conta desliga o som e a câmera do próprio servidor, e a política é o teto', (tester) async {
    final agent = FakeAgent()..mediaPolicy = {'audio_out': true, 'microphone_in': false, 'camera_in': true};
    await pumpHost(tester, agent: agent);
    await tester.tap(find.text('Mídia'));
    await tester.pumpAndSettle();

    SwitchListTile tile(String title) => tester.widget<SwitchListTile>(find.widgetWithText(SwitchListTile, title));
    expect(tile('Som deste computador').value, isTrue);
    expect(tile('Microfone de quem acessa').value, isFalse);
    expect(tile('Microfone de quem acessa').onChanged, isNull);
    expect(find.text('Bloqueado pela política deste computador.'), findsOneWidget);
    expect(tile('Câmera de quem acessa').value, isTrue);

    await tester.tap(find.text('Som deste computador'));
    await tester.pumpAndSettle();
    expect(agent.calls, contains('media false true true'));
    expect(tile('Som deste computador').value, isFalse);

    // A escolha do som fica quando a câmera muda.
    await tester.ensureVisible(find.text('Câmera de quem acessa'));
    await tester.tap(find.text('Câmera de quem acessa'));
    await tester.pumpAndSettle();
    expect(agent.calls.last, 'media false true false');
    expect(tile('Câmera de quem acessa').value, isFalse);

    // Política que proíbe a câmera vence a escolha da conta.
    agent.mediaPolicy = {'audio_out': true, 'microphone_in': true, 'camera_in': false};
    agent.mediaAccount = {'audio_out': true, 'microphone_in': true, 'camera_in': true};
    await HostScope.read(tester.element(find.byType(SwitchListTile).first)).refresh();
    await tester.pumpAndSettle();
    expect(tile('Câmera de quem acessa').value, isFalse);
    expect(tile('Câmera de quem acessa').onChanged, isNull);
  });

  testWidgets('Energia: suspensão, tampa e Wake-on-LAN mudam pelo everydeskctl', (tester) async {
    final ctl = PowerCtl();
    await pumpHost(tester, ctl: ctl);
    await tester.tap(find.text('Energia'));
    await tester.pumpAndSettle();
    expect(find.text('Padrão do sistema'), findsOneWidget);
    expect(find.text('Usar o recomendado para acesso remoto'), findsOneWidget);

    await tester.tap(find.text('Padrão do sistema'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Nunca').last);
    await tester.pumpAndSettle();
    expect(ctl.calls, ['power idle 0']);
    expect(find.text('O computador fica acordado esperando o acesso remoto.'), findsOneWidget);

    await tester.tap(find.text('Suspender'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Bloquear a tela').last);
    await tester.pumpAndSettle();
    expect(ctl.calls.last, 'power lid lock');

    await tester.tap(find.text('Cabo'));
    await tester.pumpAndSettle();
    expect(ctl.calls.last, 'power wake-on-lan uuid-1 on');
    expect(find.text('Usar o recomendado para acesso remoto'), findsNothing);
  });

  testWidgets('Energia sem a tampa na sessão mostra que ela é do administrador', (tester) async {
    final ctl = PowerCtl()
      ..settings = {
        'desktop': 'Gnome',
        'idle_supported': true,
        'idle_minutes': 20,
        'has_lid': true,
        'lid_supported': false,
        'lid': null,
        'wake_on_lan': <dynamic>[],
        'logind_idle_action': 'suspend',
      };
    await pumpHost(tester, ctl: ctl);
    await tester.tap(find.text('Energia'));
    await tester.pumpAndSettle();
    expect(find.text('Após 20 min'), findsOneWidget);
    expect(find.textContaining('só o administrador a muda'), findsOneWidget);
    expect(find.text('Nenhuma conexão cabeada ativa.'), findsOneWidget);
    expect(find.text('O sistema suspende por inatividade (IdleAction=suspend)'), findsOneWidget);
  });

  testWidgets('agente ausente mostra como iniciar o serviço', (tester) async {
    final agent = FakeAgent()..failure = const AgentError('x', name: 'org.freedesktop.DBus.Error.ServiceUnknown');
    await pumpHost(tester, agent: agent);
    expect(find.textContaining('Inicie-o no cartão Serviço'), findsOneWidget);
  });

  testWidgets('barramento inacessível aparece como agente indisponível', (tester) async {
    await pumpHost(tester, agent: UnreachableBusAgent());
    expect(find.textContaining('barramento do sistema inacessível'), findsOneWidget);
  });

  test('sem XDG_SESSION_ID conhecido, a sessão própria é a única sessão gráfica da conta', () async {
    final agent = FakeAgent()..envSession = null;
    final state = HostState(agent, ctl: const FakeCtl(), services: FakeServices());
    addTearDown(state.dispose);
    expect(state.ownSessionId, isNull);
    await state.refresh();
    expect(state.ownSessionId, '2');
    agent.envSession = '99';
    expect(state.ownSessionId, '2');
    agent.envSession = '2';
    expect(state.ownSessionId, '2');
  });

  testWidgets('interface em inglês', (tester) async {
    await pumpHost(tester, locale: const Locale('en'));
    expect(find.text('EveryDesk agent'), findsOneWidget);
    expect(find.text('Running'), findsOneWidget);
    expect(find.textContaining('The power policy will suspend the host.'), findsWidgets);
  });

  // KRdp e servidor próprio podem escutar só no IP da VPN ou da rede interna; aí o loopback recusa.
  test('teste de porta acha o servidor que escuta só num IP da máquina', () async {
    final only = InternetAddress('127.0.0.2');
    final server = await ServerSocket.bind(only, 0);
    addTearDown(server.close);
    expect(await localPortOpen(server.port, addresses: () async => [only]), isTrue);
    expect(await localPortOpen(server.port, addresses: () async => []), isFalse);
  }, skip: Platform.isLinux ? null : 'endereço de loopback extra só no Linux');

  // O ctl sai sem ler a entrada quando a conta não usa senha no servidor próprio ou o agente está
  // fora do ar; a escrita da senha falha com EPIPE e o motivo não pode se perder nisso.
  test('ctl que não lê a entrada devolve código e saída de erro, sem exceção', () async {
    const ctl = CtlRunner(executable: 'sh');
    final (code, output) = await ctl.runWithInput([
      '-c',
      'exec 0<&-; sleep 0.2; echo recusado >&2; exit 3',
    ], 'x' * 200000);
    expect(code, 3);
    expect(output.trim(), 'recusado');
  }, skip: Platform.isWindows ? 'usa sh' : null);
}
