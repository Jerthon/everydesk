import 'dart:async';
import 'dart:convert';
import 'dart:ui' show AppExitResponse;

import 'package:everydesk_client/src/app/app.dart';
import 'package:everydesk_client/src/app/services.dart';
import 'package:everydesk_client/src/app/theme.dart';
import 'package:everydesk_client/src/core/core_api.dart';
import 'package:everydesk_client/src/core/events.dart';
import 'package:everydesk_client/src/core/models.dart';
import 'package:everydesk_client/src/core/platform_bridge.dart';
import 'package:everydesk_client/src/ui/connect_screen.dart';
import 'package:everydesk_client/src/ui/session_panel.dart';
import 'package:everydesk_client/src/ui/session_screen.dart';
import 'package:everydesk_client/src/ui/widgets/language.dart';
import 'package:everydesk_host/everydesk_host.dart';
import 'package:flutter/gestures.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'fake_core.dart';

/// Agente do host fora do ar: toda chamada falha como serviço ausente no barramento.
class AbsentAgent implements AgentApi {
  @override
  Stream<String> get changes => const Stream.empty();

  @override
  Stream<ShareRequest> get shareRequests => const Stream.empty();

  @override
  String? get ownSessionId => null;

  @override
  dynamic noSuchMethod(Invocation invocation) =>
      Future<Never>.error(const AgentError('ausente', name: 'org.freedesktop.DBus.Error.ServiceUnknown'));
}

/// Agente com a sessão gráfica de quem usa o app (a sessão 3), conectada pelo RDP.
class TrayAgent implements AgentApi {
  final changes$ = StreamController<String>.broadcast();
  final shareRequests$ = StreamController<ShareRequest>.broadcast();
  final calls = <String>[];
  String privacy = 'PRIVATE_ACTIVE';
  String handoff = 'PrivateRemoteActive';

  @override
  Stream<String> get changes => changes$.stream;

  @override
  Stream<ShareRequest> get shareRequests => shareRequests$.stream;

  @override
  String? get ownSessionId => '3';

  @override
  Future<Map<String, dynamic>> diagnose() async => {
    'capabilities': {'backends': <dynamic>[]},
  };

  @override
  Future<List<dynamic>> sessions() async => [
    {'session_id': '3', 'uid': 1000, 'privacy': privacy, 'handoff': handoff},
  ];

  @override
  Future<List<dynamic>> endpoints() async => const [];

  @override
  Future<Map<String, dynamic>> controlPlaneStatus() async => {'enrolled': false};

  @override
  Future<Map<String, dynamic>> matrixStatus() async => {};

  @override
  Future<({bool wanted, bool stored})?> accountPasswordStatus() async => null;

  @override
  Future<Map<String, dynamic>?> unattendedAccess() async => null;

  @override
  Future<Map<String, dynamic>?> mediaSettings() async => null;

  @override
  Future<String> requestPhysicalShare(String sessionId, String scope, int durationSecs) async {
    calls.add('share $sessionId $scope $durationSecs');
    return 'concedido';
  }

  @override
  Future<void> revokePhysicalShare(String sessionId) async => calls.add('revoke $sessionId');

  /// Avisa a mudança como o sinal StateChanged.
  void change({String? privacy, String? handoff}) {
    this.privacy = privacy ?? this.privacy;
    this.handoff = handoff ?? this.handoff;
    changes$.add('StateChanged');
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => Future<Never>.error(const AgentError('fora do teste'));
}

/// systemd em memória: o agente no ar e, por padrão, o servidor próprio desta sessão também.
class FakeServices implements ServiceControl {
  FakeServices({bool serverRunning = true, this.onRun}) {
    states[ServiceUnit.server] = UnitState(load: 'loaded', active: serverRunning ? 'active' : 'inactive');
  }

  final Map<ServiceUnit, UnitState> states = {ServiceUnit.agent: const UnitState(load: 'loaded', active: 'active')};
  final actions = <String>[];
  final failures = <ServiceUnit, ServiceError>{};
  final void Function(ServiceUnit unit, ServiceAction action)? onRun;

  @override
  Future<UnitState?> state(ServiceUnit unit) async => states[unit];

  @override
  Future<void> run(ServiceUnit unit, ServiceAction action) async {
    final failure = failures[unit];
    if (failure != null) {
      throw failure;
    }
    actions.add('${action.name} ${unit.name}');
    states[unit] = UnitState(load: 'loaded', active: action == ServiceAction.stop ? 'inactive' : 'active');
    onRun?.call(unit, action);
  }
}

/// Sem processos de verdade (dpkg-query, getent) nos testes do app.
class QuietCtl extends CtlRunner {
  const QuietCtl();

  @override
  Future<({String name, int uid, List<int> gids})?> currentUser() async => (name: 'maria', uid: 1000, gids: [1000]);

  @override
  Future<String?> packageVersion() async => null;

  @override
  Future<String?> lookupName(String database, int id) async => null;
}

class FakeNotifier implements DesktopNotifier {
  final sent = <({String summary, String body, bool critical})>[];

  @override
  Future<int> notify({
    required String summary,
    required String body,
    String icon = 'org.everydesk.EveryDesk',
    int replaces = 0,
    bool critical = false,
    int timeoutMs = 8000,
  }) async {
    sent.add((summary: summary, body: body, critical: critical));
    return sent.length;
  }
}

Future<FakeCoreApi> pumpApp(
  WidgetTester tester, {
  String language = 'pt',
  FakeCoreApi? core,
  HostState? host,
  FakeBridge? bridge,
  bool background = false,
  DesktopNotifier? notifier,
}) async {
  tester.view.physicalSize = const Size(1600, 1000);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
  final fake = core ?? FakeCoreApi();
  fake.uiPrefs = {...fake.uiPrefs, 'language': language};
  final services = await AppServices.create(fake, bridge: bridge ?? FakeBridge());
  await tester.pumpWidget(EverydeskApp(services: services, host: host, background: background, notifier: notifier));
  await tester.pumpAndSettle();
  return fake;
}

Map<String, dynamic> profileDoc(String id, {String mode = 'PRIVATE_EXISTING'}) => {
  'schema_version': 1,
  'id': id,
  'name': 'Escritório',
  'target': {'host': 'pc.empresa.example', 'port': 3389, 'mode': mode},
  'host_account': null,
  'gateway': null,
  'gateway_reuse_host_credentials': false,
  'cert_policy': {'kind': 'system_ca'},
  'audio': {'output': 'local', 'microphone': false, 'output_device': null, 'input_device': null},
  'clipboard': {'client_to_host': true, 'host_to_client': true},
  'display': {'width': null, 'height': null, 'scale_percent': 100, 'multimonitor': false, 'dynamic_resolution': true},
  'network_profile': 'auto',
  'route': 'never',
};

/// Telas com indicador de progresso nunca "assentam"; avança o relógio o bastante para as rotas.
Future<void> settle(WidgetTester tester) async {
  for (var i = 0; i < 10; i++) {
    await tester.pump(const Duration(milliseconds: 100));
  }
}

void main() {
  testWidgets('o mesmo app acessa outros computadores e mostra este computador', (tester) async {
    final services = FakeServices(serverRunning: false)
      ..states[ServiceUnit.agent] = const UnitState(load: 'loaded', active: 'inactive');
    await pumpApp(
      tester,
      host: HostState(AbsentAgent(), ctl: const QuietCtl(), services: services),
      notifier: FakeNotifier(),
    );
    expect(find.text('Nenhuma conexão cadastrada'), findsOneWidget);

    await tester.tap(find.widgetWithText(NavigationDestination, 'Este computador'));
    await tester.pumpAndSettle();
    expect(find.textContaining('O agente do EveryDesk não está em execução'), findsOneWidget);
    expect(find.widgetWithText(FilledButton, 'Iniciar'), findsOneWidget);

    await tester.tap(find.widgetWithText(NavigationDestination, 'Acessar'));
    await tester.pumpAndSettle();
    expect(find.text('Nenhuma conexão cadastrada'), findsOneWidget);
  });

  testWidgets('sem agente do host no sistema não há aba Este computador', (tester) async {
    await pumpApp(tester);
    expect(find.byType(NavigationBar), findsNothing);
  });

  testWidgets('cadastro parte de PRIVATE_EXISTING e grava pelo núcleo', (tester) async {
    final core = await pumpApp(tester);
    expect(find.text('Nenhuma conexão cadastrada'), findsOneWidget);

    await tester.tap(find.text('Nova conexão'));
    await tester.pumpAndSettle();
    expect(find.text('Minha sessão, privada (recomendado)'), findsOneWidget);

    await tester.enterText(find.widgetWithText(TextFormField, 'Nome da conexão'), 'Casa');
    await tester.enterText(find.widgetWithText(TextFormField, 'Endereço (nome ou IP)'), 'pc.lan');
    await tester.tap(find.text('Salvar'));
    await tester.pumpAndSettle();

    final saved = core.profiles.values.single;
    expect((saved['target'] as Map)['mode'], 'PRIVATE_EXISTING');
    expect(saved['system_login'], isFalse);
    expect(find.text('Casa'), findsOneWidget);
  });

  Future<void> editCamera(WidgetTester tester) async {
    await tester.tap(find.byTooltip('Mais ações'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Editar'));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.byKey(const Key('profile-camera')),
      300,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
  }

  testWidgets('câmera do perfil liga, escolhe o aparelho e grava', (tester) async {
    final core = FakeCoreApi()..profiles['p1'] = profileDoc('p1');
    await pumpApp(tester, core: core);
    await editCamera(tester);
    expect(find.byKey(const Key('profile-camera-device')), findsNothing);

    await tester.tap(find.byKey(const Key('profile-camera')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(const Key('profile-camera-device')));
    await tester.tap(find.byKey(const Key('profile-camera-device')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Webcam HD').last);
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('Salvar'));
    await tester.tap(find.text('Salvar'));
    await tester.pumpAndSettle();

    expect(core.profiles['p1']!['camera'], {'enabled': true, 'device': '/dev/v4l/by-id/usb-Webcam-video-index0'});
  });

  testWidgets('câmera escolhida que sumiu continua no perfil até a pessoa trocar', (tester) async {
    final doc = profileDoc('p1')..['camera'] = {'enabled': true, 'device': '/dev/v4l/by-id/usb-Outra-video-index0'};
    final core = FakeCoreApi()..profiles['p1'] = doc;
    await pumpApp(tester, core: core);
    await editCamera(tester);
    await tester.ensureVisible(find.byKey(const Key('profile-camera-device')));
    expect(find.text('Câmera escolhida (não encontrada agora)'), findsOneWidget);
    await tester.ensureVisible(find.text('Salvar'));
    await tester.tap(find.text('Salvar'));
    await tester.pumpAndSettle();
    expect((core.profiles['p1']!['camera'] as Map)['device'], '/dev/v4l/by-id/usb-Outra-video-index0');
  });

  testWidgets('motor sem câmera explica e não deixa ligar', (tester) async {
    final core = FakeCoreApi()
      ..profiles['p1'] = profileDoc('p1')
      ..cameras = const CameraList(supported: false);
    await pumpApp(tester, core: core);
    await editCamera(tester);
    expect(find.text('Esta versão do EveryDesk ainda não leva a câmera ao computador remoto.'), findsOneWidget);
    await tester.tap(find.byKey(const Key('profile-camera')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('profile-camera-device')), findsNothing);
  });

  testWidgets('login com a senha da conta do computador fica no perfil', (tester) async {
    final core = await pumpApp(tester);
    await tester.tap(find.text('Nova conexão'));
    await tester.pumpAndSettle();
    await tester.enterText(find.widgetWithText(TextFormField, 'Nome da conexão'), 'Casa');
    await tester.enterText(find.widgetWithText(TextFormField, 'Endereço (nome ou IP)'), 'pc.lan');
    await tester.ensureVisible(find.text('Entrar com a senha da conta do computador'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Entrar com a senha da conta do computador'));
    await tester.tap(find.text('Salvar'));
    await tester.pumpAndSettle();

    expect(core.profiles.values.single['system_login'], isTrue);
  });

  testWidgets('modo de sessão separada exige aviso e confirmação explícita', (tester) async {
    final core = await pumpApp(tester);
    await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
    await tester.sendKeyEvent(LogicalKeyboardKey.keyN);
    await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
    await tester.pumpAndSettle();
    expect(find.text('Nova conexão'), findsWidgets, reason: 'Ctrl+N abre o cadastro');

    await tester.enterText(find.widgetWithText(TextFormField, 'Nome da conexão'), 'Servidor');
    await tester.enterText(find.widgetWithText(TextFormField, 'Endereço (nome ou IP)'), 'srv.lan');
    await tester.tap(find.text('Novo login (sessão separada)'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Minha sessão, privada (recomendado)'));
    await tester.pumpAndSettle();
    expect(find.textContaining('Isto NÃO é a sua sessão existente'), findsOneWidget);

    await tester.tap(find.text('Salvar'));
    await tester.pumpAndSettle();
    expect(find.textContaining('Confirme que entende'), findsOneWidget);
    expect(core.profiles, isEmpty);

    await tester.tap(find.byType(CheckboxListTile));
    await tester.tap(find.text('Salvar'));
    await tester.pumpAndSettle();
    expect(core.profiles.values.single['target'], {'host': 'srv.lan', 'port': 3389, 'mode': 'REMOTE_LOGIN'});
  });

  testWidgets('perfil oferece mais de um modo e grava o padrão primeiro', (tester) async {
    final core = await pumpApp(tester);
    await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
    await tester.sendKeyEvent(LogicalKeyboardKey.keyN);
    await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
    await tester.pumpAndSettle();
    await tester.enterText(find.widgetWithText(TextFormField, 'Nome da conexão'), 'Servidor');
    await tester.enterText(find.widgetWithText(TextFormField, 'Endereço (nome ou IP)'), 'srv.lan');
    // O último modo marcado não sai: o perfil fica sempre com um.
    await tester.tap(find.text('Minha sessão, privada (recomendado)'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Minha sessão, compartilhada com a tela física'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Salvar'));
    await tester.pumpAndSettle();
    expect(core.profiles.values.single['target'], {
      'host': 'srv.lan',
      'port': 3389,
      'mode': 'PRIVATE_EXISTING',
      'extra_modes': ['SHARED_ASSISTANCE'],
    });
  });

  testWidgets('perfil com dois modos pergunta qual ao conectar e repete o escolhido na nova tentativa', (tester) async {
    final doc = profileDoc('p1');
    (doc['target'] as Map<String, dynamic>)['extra_modes'] = ['SHARED_ASSISTANCE'];
    final core = FakeCoreApi()..profiles['p1'] = doc;
    await pumpApp(tester, core: core);
    await tester.tap(find.text('Conectar'));
    await settle(tester);
    expect(find.text('Como você quer acessar?'), findsOneWidget);
    // Desistir da escolha não conecta.
    await tester.tapAt(const Offset(5, 5));
    await settle(tester);
    expect(core.connectModes, isEmpty);

    await tester.tap(find.text('Conectar'));
    await settle(tester);
    await tester.tap(find.text('Minha sessão, compartilhada com a tela física'));
    await settle(tester);
    expect(core.connectModes, [SessionMode.sharedAssistance]);
    core.emit(const ConnectFailed(1, 'tls', 'ED-NET-001', 'sem resposta'));
    await settle(tester);
    await tester.tap(find.text('Tentar novamente'));
    await settle(tester);
    expect(core.connectModes, [SessionMode.sharedAssistance, SessionMode.sharedAssistance]);
  });

  testWidgets('endpoint do CP com dois modos: o escolhido vai à autorização e à conexão', (tester) async {
    final core = FakeCoreApi()
      ..cp = const CpStatus(enrolled: true, baseUrl: 'https://cp.lan', deviceId: 'dev-1')
      ..cpLoggedIn = true
      ..cpHostList = const [
        CpHost(
          id: 'h1',
          hostname: 'pc-financeiro',
          online: true,
          endpoints: [
            CpEndpoint(
              id: 'e1',
              localId: 'acesso',
              address: '10.0.0.5',
              port: 3389,
              allowedModes: ['PRIVATE_EXISTING', 'SHARED_ASSISTANCE'],
            ),
          ],
        ),
      ];
    await pumpApp(tester, core: core);
    await tester.tap(find.widgetWithText(FilledButton, 'Conectar').first);
    await settle(tester);
    await tester.tap(find.text('Minha sessão, compartilhada com a tela física'));
    await settle(tester);
    expect(core.calls, contains('cp connect h1 e1 SHARED_ASSISTANCE'));
    expect(core.connectModes, [SessionMode.sharedAssistance]);
  });

  testWidgets('erro de conexão mostra código, mensagem e remediação do catálogo', (tester) async {
    final core = FakeCoreApi()..profiles['p1'] = profileDoc('p1');
    await pumpApp(tester, core: core);
    await tester.tap(find.text('Conectar'));
    await settle(tester);
    expect(core.calls, contains('connect p1'));

    core.emit(const StageEvent(1, 1, 'route', 'succeeded'));
    core.emit(const StageEvent(1, 1, 'tls', 'failed', code: 'ED-NET-001'));
    core.emit(const ConnectFailed(1, 'tls', 'ED-NET-001', 'sem resposta'));
    await settle(tester);

    expect(find.text('ED-NET-001'), findsWidgets);
    expect(find.text('O host não respondeu na rede.'), findsOneWidget);
    expect(find.textContaining('Verifique a conexão'), findsOneWidget);
    expect(find.text('Tentar novamente'), findsOneWidget);
  });

  testWidgets('ED-PROTO-002 oferece entrar com a senha da conta: marca a opção e reconecta', (tester) async {
    final core = FakeCoreApi()..profiles['p1'] = profileDoc('p1');
    await pumpApp(tester, core: core);
    await tester.tap(find.text('Conectar'));
    await settle(tester);
    core.emit(const ConnectFailed(1, 'tls', 'ED-PROTO-002', 'o servidor não aceitou NLA'));
    await settle(tester);

    expect(find.textContaining('marque “Entrar com a senha da conta do computador” na conexão'), findsOneWidget);
    await tester.tap(find.text('Entrar com a senha da conta'));
    await settle(tester);

    expect(core.profiles['p1']!['system_login'], isTrue);
    expect(core.calls.where((c) => c == 'connect p1'), hasLength(2));
    expect(find.text('Entrar com a senha da conta'), findsNothing, reason: 'tela nova, da conexão nova');
  });

  testWidgets('ED-PROTO-002 com a opção já marcada não oferece o botão', (tester) async {
    final core = FakeCoreApi()..profiles['p1'] = {...profileDoc('p1'), 'system_login': true};
    await pumpApp(tester, core: core);
    await tester.tap(find.text('Conectar'));
    await settle(tester);
    core.emit(const ConnectFailed(1, 'tls', 'ED-PROTO-002', 'o servidor não aceitou NLA'));
    await settle(tester);

    expect(find.text('ED-PROTO-002'), findsWidgets);
    expect(find.text('Entrar com a senha da conta'), findsNothing);
    expect(find.text('Tentar novamente'), findsOneWidget);
  });

  testWidgets('host que recusa depois da senha: a sessão fecha e o app diz o porquê', (tester) async {
    final core = FakeCoreApi()
      ..profiles['p1'] = profileDoc('p1', mode: 'SHARED_ASSISTANCE')
      ..frame = const FrameInfo(width: 1280, height: 800, seq: 1);
    await pumpApp(tester, core: core);

    // A recusa que chega junto com a conexão, antes de a tela da sessão existir, não a deixa aberta.
    await tester.tap(find.text('Conectar'));
    await settle(tester);
    core
      ..emit(const Connected(1, 1))
      ..emit(const Disconnected(1, 'server_denied', false))
      ..emit(const Closed(1));
    await settle(tester);
    expect(find.byType(SessionScreen), findsNothing);
    expect(find.textContaining('Escritório recusou a conexão. Confira, nesse computador,'), findsOneWidget);
    await tester.tap(find.byTooltip('Fechar'));
    await tester.pumpAndSettle();
    expect(find.byType(SnackBar), findsNothing);

    // Qualquer outro fim da sessão só volta à lista.
    await tester.tap(find.text('Conectar'));
    await settle(tester);
    core.emit(const Connected(2, 1));
    await settle(tester);
    expect(find.byType(SessionScreen), findsOneWidget);
    core
      ..emit(const Disconnected(2, 'logoff', false))
      ..emit(const Closed(2));
    await settle(tester);
    expect(find.byType(SessionScreen), findsNothing);
    expect(find.byType(SnackBar), findsNothing);
  });

  testWidgets('sem modo pedido, a recusa do host aponta para a permissão da conta', (tester) async {
    final core = FakeCoreApi()
      ..profiles['p1'] = profileDoc('p1', mode: 'AUTO')
      ..frame = const FrameInfo(width: 1280, height: 800, seq: 1);
    await pumpApp(tester, core: core);
    await tester.tap(find.text('Conectar'));
    await settle(tester);
    core.emit(const Connected(1, 1));
    await settle(tester);
    core
      ..emit(const Disconnected(1, 'server_denied', false))
      ..emit(const Closed(1));
    await settle(tester);
    expect(find.textContaining('Confira se esta conta tem permissão'), findsOneWidget);
  });

  testWidgets('conectar de novo volta para a sessão aberta, sem duplicar a conexão', (tester) async {
    final core = FakeCoreApi()..profiles['p1'] = profileDoc('p1');
    core.frame = const FrameInfo(width: 1280, height: 800, seq: 1);
    await pumpApp(tester, core: core);
    await tester.tap(find.text('Conectar'));
    await settle(tester);
    core.emit(const Connected(1, 1));
    await settle(tester);
    expect(find.byType(SessionScreen), findsOneWidget);

    await tester.tap(find.byTooltip('Voltar'));
    await settle(tester);
    expect(find.text('Conectada'), findsOneWidget);
    await tester.tap(find.text('Abrir'));
    await settle(tester);

    expect(core.calls.where((c) => c == 'connect p1'), hasLength(1));
    expect(find.byType(SessionScreen), findsOneWidget);
  });

  testWidgets('troca de resolução por reconexão avisa na sessão e some ao reconectar', (tester) async {
    final core = FakeCoreApi()..profiles['p1'] = profileDoc('p1');
    core.frame = const FrameInfo(width: 1280, height: 800, seq: 1);
    await pumpApp(tester, core: core);
    await tester.tap(find.text('Conectar'));
    await settle(tester);
    core.emit(const Connected(1, 1));
    await settle(tester);

    core.emit(const ResolutionChanging(1, 1920, 1080));
    await settle(tester);
    expect(find.text('Ajustando a resolução para 1920×1080…'), findsOneWidget);
    expect(find.textContaining('Reconectando'), findsNothing);

    core.emit(const Connected(1, 2));
    await settle(tester);
    expect(find.text('Ajustando a resolução para 1920×1080…'), findsNothing);
    expect(find.byType(SessionScreen), findsOneWidget);
  });

  Future<FakeCoreApi> connectWithMetrics(WidgetTester tester, {required bool showMetrics}) async {
    final core = FakeCoreApi()
      ..profiles['p1'] = profileDoc('p1')
      ..uiPrefs = {'show_metrics': showMetrics};
    core.frame = const FrameInfo(width: 1280, height: 800, seq: 1);
    await pumpApp(tester, core: core);
    await tester.tap(find.text('Conectar'));
    await settle(tester);
    core.emit(const Connected(1, 1));
    core.emit(
      const MetricsEvent(
        1,
        fps: 30,
        rttMs: 12,
        bitrateKbps: 2500,
        decodeMs: 3,
        codec: 'H.264',
        limitingFactor: 'network',
        limitingReason: '',
      ),
    );
    await settle(tester);
    return core;
  }

  testWidgets('senha recusada ao reconectar mostra o motivo, e não falha de rede', (tester) async {
    final core = FakeCoreApi()..profiles['p1'] = profileDoc('p1');
    await pumpApp(tester, core: core);
    await tester.tap(find.text('Conectar'));
    await settle(tester);
    core.emit(const Connected(1, 1));
    await settle(tester);

    core
      ..emit(const Disconnected(1, 'network_lost', true))
      ..emit(
        const ReconnectGaveUp(
          1,
          1,
          300,
          retryable: false,
          failure: ConnectFailed(1, 'nla', 'ED-AUTH-001', 'a senha não confere'),
        ),
      );
    await settle(tester);
    expect(find.text('ED-AUTH-001'), findsOneWidget);
    expect(find.text('Falha de autenticação.'), findsOneWidget);
    expect(find.textContaining('Confira o usuário e a senha'), findsOneWidget);
    expect(find.text('ED-NET-001'), findsNothing);

    // A queda seguinte tem o próprio motivo: o da anterior não fica na tela.
    core.emit(const Connected(1, 2));
    await settle(tester);
    core
      ..emit(const Disconnected(1, 'network_lost', true))
      ..emit(const ReconnectGaveUp(1, 9, 15000));
    await settle(tester);
    expect(find.text('ED-NET-001'), findsOneWidget);
    expect(find.text('ED-AUTH-001'), findsNothing);
  });

  testWidgets('medições sobre a tela remota aparecem com a preferência', (tester) async {
    await connectWithMetrics(tester, showMetrics: true);
    final overlay = find.byKey(const Key('session-metrics-overlay'));
    expect(overlay, findsOneWidget);
    expect(find.descendant(of: overlay, matching: find.text('Quadros/s: 30')), findsOneWidget);
  });

  testWidgets('sem a preferência, as medições ficam só no painel', (tester) async {
    await connectWithMetrics(tester, showMetrics: false);
    expect(find.byKey(const Key('session-metrics-overlay')), findsNothing);
  });

  testWidgets('falha vira estado no cartão do perfil e não se acumula', (tester) async {
    final core = FakeCoreApi()..profiles['p1'] = profileDoc('p1');
    await pumpApp(tester, core: core);
    for (final id in [1, 2]) {
      await tester.tap(find.text('Conectar'));
      await settle(tester);
      core.emit(ConnectFailed(id, 'tls', 'ED-NET-001', 'sem resposta'));
      core.emit(Closed(id));
      await settle(tester);
      await tester.tap(find.text('Voltar'));
      await settle(tester);
    }

    expect(core.calls, containsAllInOrder(['connect p1', 'connect p1', 'disconnect 1']));
    expect(find.text('Falhou'), findsOneWidget);
    expect(find.text('Conectar'), findsOneWidget);
  });

  testWidgets('pedido de credencial do gateway usa o rótulo da conta do gateway', (tester) async {
    final core = await pumpApp(tester);
    core.emit(
      const CredentialRequested(
        promptId: 7,
        profileId: 'p1',
        profileName: 'Escritório',
        namespace: 'gateway',
        suggestedUsername: 'CORP\\gw',
        reason: 'missing',
        canRemember: true,
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Conta do gateway'), findsWidgets);
    await tester.enterText(find.widgetWithText(TextField, 'Senha'), 'segredo');
    await tester.tap(find.text('Guardar no cofre do sistema'));
    await tester.tap(find.text('Continuar'));
    await tester.pumpAndSettle();
    expect(core.calls, contains(r'credential 7 CORP\gw 7 true'));
  });

  testWidgets('fixação de certificado mostra a impressão e só fixa com confirmação', (tester) async {
    final core = await pumpApp(tester);
    core.emit(
      const CertificatePinRequested(
        promptId: 3,
        profileId: 'p1',
        target: 'host',
        serverName: 'pc.lan',
        sha256: 'AA:BB:CC',
        subject: 'CN=pc.lan',
        issuer: 'CN=pc.lan',
        notBefore: null,
        notAfter: null,
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('AA:BB:CC'), findsOneWidget);
    await tester.tap(find.text('Não confiar'));
    await tester.pumpAndSettle();
    expect(core.calls, contains('pin answer 3 false'));
  });

  testWidgets('interface em inglês traduz telas e o catálogo ED-*', (tester) async {
    final core = FakeCoreApi()..profiles['p1'] = profileDoc('p1');
    await pumpApp(tester, language: 'en', core: core);
    expect(find.text('Connect'), findsOneWidget);
    await tester.tap(find.text('Connect'));
    await settle(tester);
    core.emit(const ConnectFailed(1, 'tls', 'ED-NET-001', 'sem resposta'));
    await settle(tester);
    expect(find.text('The host did not respond on the network.'), findsOneWidget);
  });

  testWidgets('tema de alto contraste vem da preferência', (tester) async {
    final core = FakeCoreApi()..uiPrefs = {'theme': 'highContrast'};
    await pumpApp(tester, core: core);
    final context = tester.element(find.byType(Scaffold).first);
    expect(Theme.of(context).colorScheme.primary, highContrastTheme(dark: false).colorScheme.primary);
  });

  testWidgets('sessão envia teclas físicas, Ctrl+Alt+Del e ponteiro em coordenadas remotas', (tester) async {
    final core = FakeCoreApi()..profiles['p1'] = profileDoc('p1');
    core.frame = const FrameInfo(width: 1280, height: 800, seq: 1);
    await pumpApp(tester, core: core);
    await tester.tap(find.text('Conectar'));
    await settle(tester);
    core.emit(const Connected(1, 1));
    await settle(tester);
    expect(find.byType(SessionScreen), findsOneWidget);
    core.emit(const FrameReady(1, 2));
    await settle(tester);

    await tester.sendKeyEvent(LogicalKeyboardKey.keyA, physicalKey: PhysicalKeyboardKey.keyA);
    expect(core.calls, contains('key 0x70004 true'));
    expect(core.calls, contains('key 0x70004 false'));

    await tester.scrollUntilVisible(
      find.text('Ctrl+Alt+Del'),
      200,
      scrollable: find.descendant(of: find.byType(SessionPanel), matching: find.byType(Scrollable)),
    );
    await tester.tap(find.text('Ctrl+Alt+Del'));
    expect(core.calls, contains('ctrl-alt-del'));

    final surface = find.bySemanticsLabel('Tela remota de Escritório');
    expect(surface, findsOneWidget);
    final gesture = await tester.createGesture(kind: PointerDeviceKind.mouse);
    final box = tester.getRect(find.byWidgetPredicate((w) => w is SizedBox && w.width == 1280 && w.height == 800));
    await gesture.addPointer(location: box.center);
    await gesture.moveTo(box.center + const Offset(1, 0));
    await tester.pump();
    expect(core.calls.where((c) => c.startsWith('move ')), isNotEmpty);
    final move = core.calls.lastWhere((c) => c.startsWith('move ')).split(' ');
    expect(int.parse(move[1]), inInclusiveRange(600, 680), reason: 'centro da tela remota de 1280 px');
    await gesture.removePointer();
  });

  testWidgets('cursor do host vale sobre a tela remota até a conexão cair', (tester) async {
    final core = FakeCoreApi()..profiles['p1'] = profileDoc('p1');
    core.frame = const FrameInfo(width: 1280, height: 800, seq: 1);
    await pumpApp(tester, core: core);
    await tester.tap(find.text('Conectar'));
    await settle(tester);
    core.emit(const Connected(1, 1));
    await settle(tester);
    core.emit(const FrameReady(1, 2));
    await settle(tester);
    Finder surfaceWith(MouseCursor cursor) => find.descendant(
      of: find.byWidgetPredicate((w) => w is SizedBox && w.width == 1280 && w.height == 800),
      matching: find.byWidgetPredicate((w) => w is MouseRegion && w.cursor == cursor),
    );
    expect(surfaceWith(SystemMouseCursors.basic), findsOneWidget);

    core.emit(const HostCursorEvent(1, hidden: true));
    await settle(tester);
    expect(surfaceWith(SystemMouseCursors.none), findsOneWidget);

    core.emit(const Disconnected(1, 'network', true));
    await settle(tester);
    expect(surfaceWith(SystemMouseCursors.basic), findsOneWidget);
  });

  testWidgets('no Linux, cada forma do host vira um cursor do runner, criado uma vez e ativado sobre a sessão', (
    tester,
  ) async {
    const native = MethodChannel('everydesk/native');
    final calls = <MethodCall>[];
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(native, (call) async {
      calls.add(call);
      return call.method == 'cursorCreate' ? true : null;
    });
    messenger.setMockMethodCallHandler(SystemChannels.mouseCursor, (_) async => null);
    addTearDown(() {
      messenger.setMockMethodCallHandler(native, null);
      messenger.setMockMethodCallHandler(SystemChannels.mouseCursor, null);
    });
    HostCursorEvent shape(String key) => HostCursorEvent(
      1,
      image: HostCursorImage(key: key, width: 2, height: 1, hotX: 1, hotY: 0, bgra: Uint8List(8)),
    );
    final cursors = HostCursors();

    expect(await cursors.resolve(null), SystemMouseCursors.basic);
    expect(await cursors.resolve(const HostCursorEvent(1)), SystemMouseCursors.basic);
    expect(await cursors.resolve(const HostCursorEvent(1, hidden: true)), SystemMouseCursors.none);
    final arrow = await cursors.resolve(shape('seta'));
    expect(arrow, isA<HostMouseCursor>().having((c) => c.key, 'key', 'seta'));
    expect(await cursors.resolve(shape('seta')), arrow);
    expect(calls.map((c) => c.method), ['cursorCreate']);
    expect(calls.single.arguments, {
      'key': 'seta',
      'width': 2,
      'height': 1,
      'hotX': 1,
      'hotY': 0,
      'bgra': Uint8List(8),
    });

    await tester.pumpWidget(
      Center(
        child: MouseRegion(cursor: arrow, child: const SizedBox(width: 50, height: 50)),
      ),
    );
    final gesture = await tester.createGesture(kind: PointerDeviceKind.mouse);
    await gesture.addPointer(location: tester.getCenter(find.byType(SizedBox)));
    await tester.pump();
    expect(calls.last, isMethodCall('cursorActivate', arguments: 'seta'));
    await gesture.removePointer();

    for (var i = 0; i < HostCursors.capacity; i++) {
      await cursors.resolve(shape('forma $i'));
    }
    expect(calls.where((c) => c.method == 'cursorDelete').map((c) => c.arguments), ['seta']);
    final broken = HostCursorEvent(
      1,
      image: HostCursorImage(key: 'curta', width: 2, height: 2, hotX: 0, hotY: 0, bgra: Uint8List(8)),
    );
    expect(await cursors.resolve(broken), SystemMouseCursors.basic);
    expect(calls.where((c) => c.arguments is Map && (c.arguments as Map)['key'] == 'curta'), isEmpty);
  }, variant: TargetPlatformVariant.only(TargetPlatform.linux));

  testWidgets('no Windows, a forma do host vai para os cursores personalizados do engine', (tester) async {
    final calls = <MethodCall>[];
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(SystemChannels.mouseCursor, (call) async {
      calls.add(call);
      return call.method == 'createCustomCursor/windows' ? (call.arguments as Map)['name'] : null;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(SystemChannels.mouseCursor, null));
    final bgra = Uint8List.fromList([0, 0, 0xFF, 0xFF, 0, 0xFF, 0, 0x80]);

    final cursor = await HostCursors().resolve(
      HostCursorEvent(
        1,
        image: HostCursorImage(key: 'k', width: 2, height: 1, hotX: 1, hotY: 0, bgra: bgra),
      ),
    );
    final create = calls.single;
    expect(create.method, 'createCustomCursor/windows');
    // O engine lê o ponto quente como double e falha com int.
    expect(create.arguments, {'name': 'k', 'buffer': bgra, 'width': 2, 'height': 1, 'hotX': 1.0, 'hotY': 0.0});
    expect((create.arguments as Map)['hotX'], isA<double>());

    await tester.pumpWidget(
      Center(
        child: MouseRegion(cursor: cursor, child: const SizedBox(width: 50, height: 50)),
      ),
    );
    final gesture = await tester.createGesture(kind: PointerDeviceKind.mouse);
    await gesture.addPointer(location: tester.getCenter(find.byType(SizedBox)));
    await tester.pump();
    expect(calls.last, isMethodCall('setCustomCursor/windows', arguments: {'name': 'k'}));
    await gesture.removePointer();
  }, variant: TargetPlatformVariant.only(TargetPlatform.windows));

  testWidgets('registro no Control Plane exige https e guarda o estado', (tester) async {
    final core = await pumpApp(tester);
    await tester.tap(find.byTooltip('Configurações'));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(find.text('Registrar'), 300, scrollable: find.byType(Scrollable).first);
    await tester.enterText(find.widgetWithText(TextField, 'Endereço do Control Plane'), 'http://cp.lan');
    await tester.enterText(find.widgetWithText(TextField, 'Token de uso único'), 'edt_abc');
    await tester.tap(find.text('Registrar'));
    await tester.pumpAndSettle();
    expect(find.text('O endereço do Control Plane precisa usar https.'), findsOneWidget);

    await tester.enterText(find.widgetWithText(TextField, 'Endereço do Control Plane'), 'https://cp.lan');
    await tester.tap(find.text('Registrar'));
    await tester.pumpAndSettle();
    expect(core.calls, contains('cp enroll https://cp.lan 7'));
    expect(find.text('Registrado em https://cp.lan'), findsOneWidget);
  });

  testWidgets('host corporativo: login por device code, conexão pinada e estado de privacidade', (tester) async {
    final core = FakeCoreApi()..cp = const CpStatus(enrolled: true, baseUrl: 'https://cp.lan', deviceId: 'dev-1');
    await pumpApp(tester, core: core);
    expect(find.text('Computadores da empresa'), findsOneWidget);
    await tester.tap(find.text('Entrar'));
    await settle(tester);
    expect(find.text('WDJB-MJHT'), findsOneWidget);
    expect(find.text('https://idp.example/device'), findsOneWidget);

    core.cpLoggedIn = true;
    core.emit(const CpLoginFinished(ok: true));
    await settle(tester);
    expect(find.text('pc-financeiro · privado'), findsOneWidget);

    await tester.tap(find.widgetWithText(FilledButton, 'Conectar').first);
    await settle(tester);
    expect(core.calls, contains('cp connect h1 e1'));
    expect(core.calls.where((c) => c.startsWith('connect ')), isNotEmpty);

    core.frame = const FrameInfo(width: 800, height: 600, seq: 1);
    core.emit(const Connected(1, 1));
    await settle(tester);
    expect(find.byType(SessionScreen), findsOneWidget);
    expect(find.text('Privado: a tela física do host está protegida'), findsOneWidget);
    expect(find.text('A confirmação final é do titular, com senha, na sessão remota.'), findsOneWidget);

    await tester.tap(find.text('Pedir compartilhamento com a tela física'));
    await settle(tester);
    expect(core.calls, contains('cp share s-1 view_only 30'));
    expect(find.text('Pedido enviado (estado: pending).'), findsOneWidget);
  });

  testWidgets('host liberado sem endpoint ativo aparece com o aviso, em vez de sumir', (tester) async {
    final core = FakeCoreApi()
      ..cp = const CpStatus(enrolled: true, baseUrl: 'https://cp.lan', deviceId: 'dev-1')
      ..cpLoggedIn = true
      ..cpHostList = const [CpHost(id: 'h2', hostname: 'seriguchi', online: true, endpoints: [])];
    await pumpApp(tester, core: core);
    expect(find.text('seriguchi'), findsOneWidget);
    expect(
      find.text('Nenhum acesso disponível agora. O administrador vê o motivo no console, na página do host.'),
      findsOneWidget,
    );
    expect(find.widgetWithText(FilledButton, 'Conectar'), findsNothing);
    expect(find.text('Nenhum computador liberado para você.'), findsNothing);
  });

  testWidgets('Configurações mostra Sair com login e Entrar sem ele', (tester) async {
    final core = FakeCoreApi()
      ..cp = const CpStatus(enrolled: true, baseUrl: 'https://cp.lan', deviceId: 'dev-1')
      ..cpLoggedIn = true;
    await pumpApp(tester, core: core);
    expect(find.text('pc-financeiro · privado'), findsOneWidget);
    await tester.tap(find.byTooltip('Configurações'));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('Sair do Control Plane'));
    await tester.pumpAndSettle();
    expect(find.text('Sessão iniciada. Os computadores liberados para você aparecem em Acessar.'), findsOneWidget);
    expect(find.widgetWithText(FilledButton, 'Entrar'), findsNothing);

    await tester.tap(find.text('Sair do Control Plane'));
    await tester.pumpAndSettle();
    expect(core.calls, contains('cp logout'));
    expect(find.text('Sessão do Control Plane encerrada neste dispositivo.'), findsOneWidget);
    expect(find.text('Sair do Control Plane'), findsNothing);
    expect(find.widgetWithText(FilledButton, 'Entrar'), findsOneWidget);
  });

  Future<FakeCoreApi> connectWith(WidgetTester tester, SessionFeatures features, FakeBridge bridge) async {
    final core = FakeCoreApi()
      ..profiles['p1'] = profileDoc('p1')
      ..features = features;
    core.frame = const FrameInfo(width: 1280, height: 800, seq: 1);
    await pumpApp(tester, core: core, bridge: bridge);
    await tester.tap(find.text('Conectar'));
    await settle(tester);
    core.emit(const Connected(1, 1));
    await settle(tester);
    return core;
  }

  Finder panelScroll() => find.descendant(of: find.byType(SessionPanel), matching: find.byType(Scrollable)).first;

  testWidgets('área de transferência: o texto do host chega aqui e o copiado aqui vai ao host, sem eco', (
    tester,
  ) async {
    final bridge = FakeBridge();
    final core = await connectWith(
      tester,
      const SessionFeatures(clipboardToHost: true, clipboardFromHost: true),
      bridge,
    );
    await tester.scrollUntilVisible(find.text('Copiar e colar nos dois sentidos.'), 200, scrollable: panelScroll());

    // Antes do canal negociado nada sai daqui.
    bridge.clipboard = 'copiado antes';
    await tester.pump(const Duration(milliseconds: 1100));
    expect(core.clipboardSent, isEmpty);

    core.emit(const ChannelStateEvent(1, 'cliprdr', 'negotiated'));
    core.emit(const ClipboardTextEvent(1, 'texto do host'));
    await settle(tester);
    expect(bridge.clipboard, 'texto do host');
    await tester.pump(const Duration(milliseconds: 1100));
    expect(core.clipboardSent, isEmpty, reason: 'o que veio do host não volta para ele');

    bridge.clipboard = 'copiado aqui';
    await tester.pump(const Duration(milliseconds: 1100));
    await tester.pump(const Duration(milliseconds: 1100));
    expect(core.clipboardSent, ['copiado aqui']);

    // A senha de uso único copiada na aba "Este computador" não vai ao computador remoto.
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async => null);
    addTearDown(() => messenger.setMockMethodCallHandler(SystemChannels.platform, null));
    await SecretClipboard.copy('senha de uso único');
    bridge.clipboard = 'senha de uso único';
    await tester.pump(const Duration(milliseconds: 1100));
    await tester.pump(SecretClipboard.clearAfter);
    expect(core.clipboardSent, ['copiado aqui']);

    core.clipboardError = const EdError('grande demais', kind: 'clipboard_too_large');
    bridge.clipboard = 'texto enorme';
    await tester.pump(const Duration(milliseconds: 1100));
    await tester.pump();
    expect(find.text('O texto copiado passa de 4 MB e não foi enviado ao computador remoto.'), findsOneWidget);

    core.emit(const Disconnected(1, 'user', false));
    core.emit(const Closed(1));
    await settle(tester);
  });

  testWidgets('área de transferência bloqueada pela política não lê nem envia nada', (tester) async {
    final bridge = FakeBridge()..clipboard = 'segredo';
    final core = await connectWith(tester, const SessionFeatures(), bridge);
    core.emit(const ChannelStateEvent(1, 'cliprdr', 'negotiated'));
    await tester.pump(const Duration(milliseconds: 2500));
    expect(core.clipboardSent, isEmpty);
    await tester.scrollUntilVisible(
      find.textContaining('Transferência de arquivos desligada nesta sessão'),
      200,
      scrollable: panelScroll(),
    );
    expect(find.text('Bloqueada pela política ou sem suporte neste motor.'), findsOneWidget);
  });

  testWidgets('pasta de troca: envia arquivo pelo painel, mostra recusas e avisa o que chega do host', (tester) async {
    const folder = '/home/u/.local/share/everydesk/transfer/s1';
    final bridge = FakeBridge();
    final core = await connectWith(
      tester,
      const SessionFeatures(transferFolder: folder, sendFiles: true, receiveFiles: true),
      bridge,
    );
    await tester.scrollUntilVisible(find.byKey(const Key('send-file-path')), 200, scrollable: panelScroll());
    expect(find.text(folder), findsOneWidget);

    await tester.enterText(find.byKey(const Key('send-file-path')), '/home/u/relatorio.pdf');
    await tester.tap(find.text('Enviar ao computador remoto'));
    await settle(tester);
    expect(core.calls, contains('send file /home/u/relatorio.pdf'));
    expect(find.textContaining('Arquivo enviado: 2048 bytes, SHA-256 abab'), findsOneWidget);

    core.sendFileResult = const TransferResult(
      direction: 'client_to_host',
      size: 10,
      sha256: '',
      violation: 'extension_blocked',
    );
    await tester.tap(find.text('Enviar ao computador remoto'));
    await settle(tester);
    expect(find.text('Arquivo recusado: extensão bloqueada pela política.'), findsOneWidget);

    core.sendFileError = const EdError('arquivo não encontrado', kind: 'file_io');
    await tester.tap(find.text('Enviar ao computador remoto'));
    await settle(tester);
    expect(find.text('Não foi possível ler o arquivo: arquivo não encontrado'), findsOneWidget);

    String audit(Object? violation) => jsonEncode({
      'event': violation == null ? 'file_received' : 'file_refused',
      'transfer': {'direction': 'host_to_client', 'size': 10, 'sha256': 'cd' * 32, 'violation': violation},
    });
    core.emit(AuditEvent(1, audit(null)));
    await settle(tester);
    expect(find.text('Arquivo recebido do computador remoto: 10 bytes, na pasta de troca.'), findsOneWidget);
    await tester.pump(const Duration(seconds: 5));
    await settle(tester);

    core.emit(AuditEvent(1, audit('too_large')));
    await settle(tester);
    expect(
      find.text('Arquivo do computador remoto removido da pasta de troca: acima do tamanho máximo da política.'),
      findsOneWidget,
    );
    await tester.pump(const Duration(seconds: 5));
    await settle(tester);

    await tester.tap(find.byTooltip('Abrir pasta'));
    await settle(tester);
    expect(bridge.opened, [folder]);
    bridge.openOk = false;
    await tester.tap(find.byTooltip('Abrir pasta'));
    await settle(tester);
    expect(find.text('Não foi possível abrir o gerenciador de arquivos. Pasta: $folder'), findsOneWidget);
  });

  testWidgets('pasta de troca só de recebimento não oferece envio', (tester) async {
    await connectWith(tester, const SessionFeatures(transferFolder: '/tmp/troca', receiveFiles: true), FakeBridge());
    await tester.scrollUntilVisible(find.byKey(const Key('session-files')), 200, scrollable: panelScroll());
    expect(find.byKey(const Key('send-file-path')), findsNothing);
    expect(find.text('Envio desligado pela política: só chegam arquivos do computador remoto.'), findsOneWidget);
  });

  testWidgets('Configurações grava a transferência de arquivos do perfil pessoal', (tester) async {
    final core = await pumpApp(tester);
    await tester.tap(find.byTooltip('Configurações'));
    await tester.pumpAndSettle();
    expect(find.text('Sensibilidade da rolagem'), findsNothing, reason: 'só o celular rola com dois dedos');
    await tester.scrollUntilVisible(
      find.byKey(const Key('transfer-blocked')),
      300,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.ensureVisible(find.byKey(const Key('transfer-send')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('transfer-send')));
    await tester.enterText(find.byKey(const Key('transfer-max-mb')), '50');
    await tester.enterText(find.byKey(const Key('transfer-allowed')), 'pdf, .DOCX');
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('Salvar'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Salvar'));
    await tester.pumpAndSettle();

    expect(core.settings['file_transfer'], {
      'client_to_host': true,
      'host_to_client': false,
      'max_file_mb': 50,
      'allowed_extensions': ['pdf', 'DOCX'],
      'blocked_extensions': ['exe', 'msi', 'sh'],
    });
  });

  testWidgets('Configurações no perfil corporativo só explica que a transferência fica desligada', (tester) async {
    final core = FakeCoreApi()..settings = {...FakeCoreApi().settings, 'policy': 'corporate'};
    await pumpApp(tester, core: core);
    await tester.tap(find.byTooltip('Configurações'));
    await tester.pumpAndSettle();
    await tester.scrollUntilVisible(
      find.text('No perfil corporativo a transferência de arquivos fica desligada.'),
      300,
      scrollable: find.byType(Scrollable).first,
    );
    expect(find.byKey(const Key('transfer-send')), findsNothing);
    await tester.ensureVisible(find.text('Salvar'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Salvar'));
    await tester.pumpAndSettle();
    expect(find.text('Configurações salvas.'), findsOneWidget);
    expect(core.settings.containsKey('file_transfer'), isFalse);
  });

  test('texto da área de transferência não aparece na descrição do evento', () {
    final event = CoreEvent.fromJson({'type': 'clipboard_text', 'connection_id': 4, 'text': 'senha copiada'});
    expect(event, isA<ClipboardTextEvent>().having((e) => e.text, 'text', 'senha copiada'));
    expect(event.toString(), isNot(contains('senha')));
  });

  test('cursor do host chega com a imagem decodificada e sem os pixels na descrição', () {
    final pixels = [0, 0, 0xFF, 0xFF, 0, 0xFF, 0, 0x80];
    final event = CoreEvent.fromJson({
      'type': 'cursor',
      'connection_id': 4,
      'kind': 'image',
      'image': {'key': 'abc', 'width': 2, 'height': 1, 'hotspot_x': 1, 'hotspot_y': 0, 'bgra': base64Encode(pixels)},
    });
    expect(event, isA<HostCursorEvent>().having((e) => e.hidden, 'hidden', isFalse));
    final image = (event! as HostCursorEvent).image!;
    expect((image.key, image.width, image.height, image.hotX, image.hotY), ('abc', 2, 1, 1, 0));
    expect(image.bgra, pixels);
    expect(image.toString(), 'HostCursorImage(abc, 2x1)');
    expect(
      CoreEvent.fromJson({'type': 'cursor', 'connection_id': 4, 'kind': 'hidden', 'image': null}),
      isA<HostCursorEvent>().having((e) => e.hidden, 'hidden', isTrue).having((e) => e.image, 'image', isNull),
    );
    expect(
      CoreEvent.fromJson({'type': 'cursor', 'connection_id': 4, 'kind': 'default', 'image': null}),
      isA<HostCursorEvent>().having((e) => e.hidden, 'hidden', isFalse).having((e) => e.image, 'image', isNull),
    );
  });

  test('eventos do núcleo são decodificados pelo discriminante type', () {
    final event = CoreEvent.fromJson({
      'type': 'connect_failed',
      'connection_id': 4,
      'stage': 'nla',
      'code': 'ED-AUTH-001',
      'message': 'x',
      'presented_sha256': null,
      'pinned_sha256': null,
    });
    expect(event, isA<ConnectFailed>().having((e) => e.code, 'code', 'ED-AUTH-001'));
    final gaveUp = {'type': 'reconnect_gave_up', 'connection_id': 4, 'attempts': 1, 'elapsed_ms': 300};
    expect(
      CoreEvent.fromJson({...gaveUp, 'retryable': false, 'code': 'ED-AUTH-001', 'message': 'x'}),
      isA<ReconnectGaveUp>()
          .having((e) => e.retryable, 'retryable', isFalse)
          .having((e) => e.failure?.code, 'code', 'ED-AUTH-001'),
    );
    expect(
      CoreEvent.fromJson({...gaveUp, 'retryable': true, 'code': null, 'message': null}),
      isA<ReconnectGaveUp>().having((e) => e.failure, 'failure', isNull),
    );
    expect(
      CoreEvent.fromJson({'type': 'resolution_changing', 'connection_id': 4, 'width': 1920, 'height': 1080}),
      isA<ResolutionChanging>().having((e) => e.width, 'width', 1920).having((e) => e.height, 'height', 1080),
    );
    expect(
      CoreEvent.fromJson({
        'type': 'remote_monitors',
        'connection_id': 4,
        'monitors': [
          {'left': 0, 'top': 0, 'width': 1920, 'height': 1080, 'primary': true},
          {'left': 1920, 'top': 0, 'width': 1280, 'height': 1080, 'primary': false},
        ],
      }),
      isA<RemoteMonitorsEvent>().having((e) => e.monitors, 'monitors', const [
        RemoteMonitor(left: 0, top: 0, width: 1920, height: 1080, primary: true),
        RemoteMonitor(left: 1920, top: 0, width: 1280, height: 1080),
      ]),
    );
    expect(CoreEvent.fromJson({'type': 'desconhecido'}), isNull);
    expect(SessionMode.fromWire('VIRTUAL_HEADLESS').isSeparateSession, isTrue);
    expect(SessionMode.fromWire('PRIVATE_EXISTING').isSeparateSession, isFalse);
  });

  testWidgets('bandeja mostra a privacidade da sessão, compartilha e revoga pelo menu', (tester) async {
    final agent = TrayAgent();
    final notifier = FakeNotifier();
    final core = await pumpApp(
      tester,
      host: HostState(agent, ctl: const QuietCtl(), services: FakeServices()),
      notifier: notifier,
    );
    await settle(tester);

    var model = core.trayModel!;
    expect(model['tooltip'], 'Privado: tela física protegida');
    expect(model['overlay'], 'security-high');
    expect(model['attention'], isFalse);
    final menu = (model['menu'] as List).cast<Map<String, dynamic>>();
    expect(menu.first, {'kind': 'item', 'id': 'open', 'label': 'Abrir o EveryDesk', 'enabled': true});
    expect(menu.last['id'], 'quit');
    final share = menu.firstWhere((m) => m['kind'] == 'submenu');
    expect(share['enabled'], isTrue);
    expect((share['items'] as List).map((i) => (i as Map)['id']), [
      'share:view_only:15',
      'share:view_only:60',
      'share:control:15',
      'share:control:60',
    ]);
    expect(menu.firstWhere((m) => m['id'] == 'revoke')['enabled'], isFalse);

    core.emit(const TrayMenuSelected('share:control:15'));
    await settle(tester);
    expect(agent.calls, ['share 3 control 900']);

    agent.change(privacy: 'SHARED_EXPLICIT');
    await settle(tester);
    model = core.trayModel!;
    expect(model['attention'], isTrue);
    expect(model['overlay'], 'dialog-warning');
    expect(
      (model['menu'] as List).cast<Map<String, dynamic>>().firstWhere((m) => m['id'] == 'revoke')['enabled'],
      isTrue,
    );
    expect(notifier.sent.single.critical, isTrue);
    expect(notifier.sent.single.body, contains('podem ver esta sessão'));

    core.emit(const TrayMenuSelected('revoke'));
    await settle(tester);
    expect(agent.calls.last, 'revoke 3');

    agent.shareRequests$.add((sessionId: '3', scope: 'control', minutes: 15));
    agent.shareRequests$.add((sessionId: '9', scope: 'control', minutes: 15));
    await settle(tester);
    expect(notifier.sent.last.summary, 'Pedido de compartilhamento');
    expect(notifier.sent.last.body, contains('ver e controlar esta sessão por 15 min'));
    expect(notifier.sent, hasLength(2));

    final bridge = AppScope.of(tester.element(find.byType(Scaffold).first)).bridge as FakeBridge;
    core.emit(const TrayActivated());
    await settle(tester);
    expect(bridge.window, ['show']);
  });

  testWidgets('fechar a janela com a bandeja só esconde; com conexão aberta, confirma e desconecta', (tester) async {
    final core = FakeCoreApi()..profiles['p1'] = profileDoc('p1');
    final bridge = FakeBridge();
    await pumpApp(
      tester,
      core: core,
      bridge: bridge,
      host: HostState(TrayAgent(), ctl: const QuietCtl(), services: FakeServices()),
      notifier: FakeNotifier(),
    );
    await settle(tester);

    expect(await tester.binding.handleRequestAppExit(), AppExitResponse.cancel);
    expect(bridge.window, ['hide']);

    await tester.tap(find.text('Conectar'));
    await settle(tester);
    core.emit(const Connected(1, 1));
    await settle(tester);

    var response = tester.binding.handleRequestAppExit();
    await settle(tester);
    expect(find.text('Fechar a janela?'), findsOneWidget);
    expect(find.textContaining('Há 1 conexão aberta.'), findsOneWidget);
    await tester.tap(find.text('Cancelar'));
    await settle(tester);
    expect(await response, AppExitResponse.cancel);
    expect(core.calls, isNot(contains('disconnect 1')));
    expect(bridge.window, ['hide']);

    response = tester.binding.handleRequestAppExit();
    await settle(tester);
    await tester.tap(find.text('Desconectar e fechar'));
    await settle(tester);
    expect(await response, AppExitResponse.cancel);
    expect(core.calls, contains('disconnect 1'));
    expect(bridge.window, ['hide', 'hide']);
  });

  testWidgets('conexão já encerrada no núcleo não impede fechar a janela nem derrubar as outras', (tester) async {
    final core = GoneConnectionCore()
      ..profiles['p1'] = profileDoc('p1')
      ..profiles['p2'] = profileDoc('p2');
    final bridge = FakeBridge();
    await pumpApp(
      tester,
      core: core,
      bridge: bridge,
      host: HostState(TrayAgent(), ctl: const QuietCtl(), services: FakeServices()),
      notifier: FakeNotifier(),
    );
    await settle(tester);
    final services = AppScope.of(tester.element(find.byType(Scaffold).first));
    for (final profile in await core.listProfiles()) {
      await services.connect(profile);
    }

    final response = tester.binding.handleRequestAppExit();
    await settle(tester);
    await tester.tap(find.text('Desconectar e fechar'));
    await settle(tester);
    expect(await response, AppExitResponse.cancel);
    expect(core.calls, contains('disconnect 2'));
    expect(bridge.window, ['hide']);
  });

  testWidgets('sem bandeja, fechar a janela fecha o app', (tester) async {
    final core = FakeCoreApi()..trayAvailable = false;
    await pumpApp(
      tester,
      core: core,
      host: HostState(TrayAgent(), ctl: const QuietCtl(), services: FakeServices()),
      notifier: FakeNotifier(),
    );
    await settle(tester);
    expect(await tester.binding.handleRequestAppExit(), AppExitResponse.exit);
  });

  testWidgets('Encerrar pela bandeja para o servidor, espera o bloqueio e para o agente', (tester) async {
    final agent = TrayAgent();
    final services = FakeServices(
      onRun: (unit, action) {
        // Sem o servidor, a conexão cai e o agente bloqueia a sessão.
        if (unit == ServiceUnit.server) {
          agent.handoff = 'LockedDisconnected';
        }
      },
    );
    final bridge = FakeBridge();
    final core = await pumpApp(
      tester,
      bridge: bridge,
      host: HostState(agent, ctl: const QuietCtl(), services: services),
      notifier: FakeNotifier(),
    );
    await settle(tester);

    core.emit(const TrayMenuSelected('quit'));
    await settle(tester);
    expect(bridge.window, ['show']);
    expect(find.text('Encerrar o EveryDesk?'), findsOneWidget);
    await tester.tap(find.text('Cancelar'));
    await settle(tester);
    expect(services.actions, isEmpty);

    core.emit(const TrayMenuSelected('quit'));
    await settle(tester);
    await tester.tap(find.widgetWithText(FilledButton, 'Encerrar'));
    await settle(tester);
    expect(services.actions, ['stop server', 'stop agent']);
    expect(core.trayModel, isNull);
    expect(bridge.window, ['show', 'show', 'exit']);
  });

  testWidgets('Encerrar sem a senha do administrador fecha o app e avisa que o agente ficou', (tester) async {
    final services = FakeServices(serverRunning: false)
      ..failures[ServiceUnit.agent] = const ServiceError('negado', name: 'org.freedesktop.DBus.Error.AccessDenied');
    final notifier = FakeNotifier();
    final bridge = FakeBridge();
    final core = await pumpApp(
      tester,
      bridge: bridge,
      host: HostState(TrayAgent(), ctl: const QuietCtl(), services: services),
      notifier: notifier,
    );
    await settle(tester);

    core.emit(const TrayMenuSelected('quit'));
    await settle(tester);
    await tester.tap(find.widgetWithText(FilledButton, 'Encerrar'));
    await settle(tester);
    expect(services.actions, isEmpty);
    expect(notifier.sent.single.body, contains('o agente continua em execução'));
    expect(bridge.window.last, 'exit');
  });

  testWidgets('agente parado: a bandeja avisa e oferece iniciar o serviço', (tester) async {
    final services = FakeServices(serverRunning: false)
      ..states[ServiceUnit.agent] = const UnitState(load: 'loaded', active: 'inactive');
    final core = await pumpApp(
      tester,
      host: HostState(AbsentAgent(), ctl: const QuietCtl(), services: services),
      notifier: FakeNotifier(),
    );
    await settle(tester);
    final model = core.trayModel!;
    expect(model['tooltip'], 'Serviço parado: sem acesso remoto');
    expect(model['overlay'], 'process-stop');

    core.emit(const TrayMenuSelected('start'));
    await settle(tester);
    expect(services.actions, ['start agent']);
  });

  testWidgets('aberto pelo login sem bandeja, o app desiste e sai depois de meio minuto', (tester) async {
    final core = FakeCoreApi()..trayAvailable = false;
    final bridge = FakeBridge();
    await pumpApp(
      tester,
      core: core,
      bridge: bridge,
      background: true,
      host: HostState(TrayAgent(), ctl: const QuietCtl(), services: FakeServices()),
      notifier: FakeNotifier(),
    );
    for (var i = 0; i < 14; i++) {
      await tester.pump(const Duration(seconds: 2));
    }
    expect(bridge.window, isEmpty);
    await tester.pump(const Duration(seconds: 2));
    await tester.pump(const Duration(seconds: 2));
    expect(bridge.window, ['exit']);
  });

  testWidgets('bandeja que aparece depois do app o segura, mesmo se cair de novo', (tester) async {
    final core = FakeCoreApi()..trayAvailable = false;
    final bridge = FakeBridge();
    await pumpApp(
      tester,
      core: core,
      bridge: bridge,
      background: true,
      host: HostState(TrayAgent(), ctl: const QuietCtl(), services: FakeServices()),
      notifier: FakeNotifier(),
    );
    for (var i = 0; i < 10; i++) {
      await tester.pump(const Duration(seconds: 2));
    }
    core.trayAvailable = true;
    await tester.pump(const Duration(seconds: 2));
    expect(core.trayModel, isNotNull);

    core
      ..trayAvailable = false
      ..emit(const TrayAvailability(available: false));
    for (var i = 0; i < 20; i++) {
      await tester.pump(const Duration(seconds: 2));
    }
    expect(bridge.window, isEmpty);
    expect(await tester.binding.handleRequestAppExit(), AppExitResponse.exit, reason: 'sem bandeja agora, fecha');
  });

  test('eventos da bandeja vêm do núcleo pelo discriminante type', () {
    expect(CoreEvent.fromJson({'type': 'tray_activated'}), isA<TrayActivated>());
    expect(
      CoreEvent.fromJson({'type': 'tray_menu', 'id': 'quit'}),
      isA<TrayMenuSelected>().having((e) => e.id, 'id', 'quit'),
    );
    expect(
      CoreEvent.fromJson({'type': 'tray_availability', 'available': true}),
      isA<TrayAvailability>().having((e) => e.available, 'available', isTrue),
    );
  });

  test('preferências da UI fazem ida e volta em JSON', () {
    const prefs = UiPrefs(
      theme: ThemeChoice.dark,
      language: LanguageChoice.en,
      releaseKey: ReleaseKey.ctrlAltHome,
      toolbarAnchor: Alignment(0.5, 1),
      scrollSpeed: 2.5,
    );
    final back = UiPrefs.fromJson(prefs.toJson());
    expect(back.theme, ThemeChoice.dark);
    expect(back.language, LanguageChoice.en);
    expect(back.releaseKey, ReleaseKey.ctrlAltHome);
    expect(back.toolbarAnchor, const Alignment(0.5, 1));
    expect(back.scrollSpeed, 2.5);
    expect(UiPrefs.fromJson({'theme': 'inexistente'}).theme, ThemeChoice.system);
    expect(UiPrefs.fromJson({}).toolbarAnchor, Alignment.topCenter);
    // Arquivo editado à mão não tira a barra da tela.
    expect(UiPrefs.fromJson({'toolbar_x': 7, 'toolbar_y': -3}).toolbarAnchor, Alignment.topRight);
    expect(UiPrefs.fromJson({}).scrollSpeed, 1);
    expect(UiPrefs.fromJson({'scroll_speed': 0}).scrollSpeed, UiPrefs.minScrollSpeed);
    expect(UiPrefs.fromJson({'scroll_speed': 50}).scrollSpeed, UiPrefs.maxScrollSpeed);
  });

  test('idioma do sistema: o primeiro que o app tem, senão inglês', () {
    const supported = [Locale('pt'), Locale('en'), Locale('es')];
    expect(resolveSystemLocale(const [Locale('pt', 'BR')], supported), const Locale('pt'));
    expect(resolveSystemLocale(const [Locale('es', 'MX')], supported), const Locale('es'));
    expect(resolveSystemLocale(const [Locale('fr', 'FR'), Locale('es')], supported), const Locale('es'));
    expect(resolveSystemLocale(const [Locale('fr')], supported), const Locale('en'));
    expect(resolveSystemLocale(null, supported), const Locale('en'));
  });

  testWidgets('sem escolha salva, o app abre no idioma do computador', (tester) async {
    tester.platformDispatcher.localesTestValue = const [Locale('es', 'MX')];
    addTearDown(tester.platformDispatcher.clearLocalesTestValue);
    await pumpApp(tester, language: 'system');
    expect(find.text('Nueva conexión'), findsWidgets);

    tester.platformDispatcher.localesTestValue = const [Locale('fr', 'FR')];
    await tester.pumpAndSettle();
    expect(find.text('New connection'), findsWidgets);
  });

  testWidgets('a bandeira na barra troca o idioma e a escolha fica salva', (tester) async {
    final core = await pumpApp(tester);
    await tester.tap(find.byType(PopupMenuButton<LanguageChoice>));
    await tester.pumpAndSettle();
    for (final name in ['Português (Brasil)', 'English', 'Español']) {
      expect(
        find.ancestor(of: find.text(name), matching: find.byType(LanguageLabel)),
        findsOneWidget,
        reason: name,
      );
    }
    expect(
      find.descendant(of: find.byType(PopupMenuItem<LanguageChoice>), matching: find.byType(LanguageFlag)),
      findsNWidgets(3),
    );

    await tester.tap(find.text('Español'));
    await tester.pumpAndSettle();
    expect(find.text('Nueva conexión'), findsWidgets);
    expect(core.uiPrefs['language'], 'es');
    expect((await AppServices.create(core, bridge: FakeBridge())).prefs.language, LanguageChoice.es);
  });

  testWidgets('interface em espanhol mostra o catálogo ED-* em espanhol, não no português do núcleo', (tester) async {
    final core = FakeCoreApi()..profiles['p1'] = profileDoc('p1');
    await pumpApp(tester, language: 'es', core: core);
    await tester.tap(find.text('Conectar'));
    await settle(tester);
    core.emit(const ConnectFailed(1, 'tls', 'ED-NET-001', 'sem resposta'));
    await settle(tester);
    expect(find.text('El host no respondió en la red.'), findsOneWidget);
    expect(find.text('O host não respondeu na rede.'), findsNothing);
  });

  testWidgets('Control Plane lento: clicar de novo em Conectar não autoriza outra sessão', (tester) async {
    final core = GatedCpCore()
      ..cp = const CpStatus(enrolled: true, baseUrl: 'https://cp.lan', deviceId: 'dev-1')
      ..cpLoggedIn = true;
    await pumpApp(tester, core: core);
    final connect = find.widgetWithText(FilledButton, 'Conectar').first;
    await tester.tap(connect);
    await settle(tester);
    await tester.tap(connect);
    await settle(tester);
    core.gate.complete();
    await settle(tester);
    expect(core.cpConnects, 1);
    expect(core.calls.where((c) => c.startsWith('connect ')), hasLength(1));
    expect(find.byType(ConnectScreen, skipOffstage: false), findsOneWidget);
  });

  testWidgets('host corporativo com conexão aberta: Conectar volta para ela sem outra sessão no CP', (tester) async {
    final core = GatedCpCore()
      ..cp = const CpStatus(enrolled: true, baseUrl: 'https://cp.lan', deviceId: 'dev-1')
      ..cpLoggedIn = true;
    core.gate.complete();
    await pumpApp(tester, core: core);
    await tester.tap(find.widgetWithText(FilledButton, 'Conectar').first);
    await settle(tester);
    Navigator.of(tester.element(find.byType(ConnectScreen))).pop();
    await settle(tester);
    await tester.tap(find.widgetWithText(FilledButton, 'Conectar').first);
    await settle(tester);
    expect(core.cpConnects, 1);
    expect(core.calls.where((c) => c.startsWith('connect ')), hasLength(1));
    expect(find.byType(ConnectScreen), findsOneWidget);
  });

  testWidgets('estado de privacidade não empilha consultas com o Control Plane sem resposta', (tester) async {
    final core = GatedCpCore()
      ..cp = const CpStatus(enrolled: true, baseUrl: 'https://cp.lan', deviceId: 'dev-1')
      ..cpLoggedIn = true;
    core.gate.complete();
    await pumpApp(tester, core: core);
    await tester.tap(find.widgetWithText(FilledButton, 'Conectar').first);
    await settle(tester);
    core.frame = const FrameInfo(width: 800, height: 600, seq: 1);
    core.sessionGate = Completer<void>();
    core.emit(const Connected(1, 1));
    await settle(tester);
    expect(find.byType(SessionScreen), findsOneWidget);
    for (var i = 0; i < 6; i++) {
      await tester.pump(const Duration(seconds: 5));
    }
    expect(core.sessionQueries, 1, reason: 'uma consulta pendente segura as seguintes');

    core.sessionGate!.complete();
    core.sessionGate = null;
    await tester.pump(const Duration(seconds: 5));
    expect(core.sessionQueries, 2);
  });
  testWidgets('falha do Control Plane ao pedir compartilhamento aparece no idioma da interface', (tester) async {
    final core = ShareFailCore()
      ..cp = const CpStatus(enrolled: true, baseUrl: 'https://cp.lan', deviceId: 'dev-1')
      ..cpLoggedIn = true;
    core.gate.complete();
    await pumpApp(tester, language: 'en', core: core);
    await tester.tap(find.widgetWithText(FilledButton, 'Connect').first);
    await settle(tester);
    core.frame = const FrameInfo(width: 800, height: 600, seq: 1);
    core.emit(const Connected(1, 1));
    await settle(tester);

    final request = find.text('Request sharing with the physical screen');
    await tester.scrollUntilVisible(
      request,
      200,
      scrollable: find.descendant(of: find.byType(SessionPanel), matching: find.byType(Scrollable)),
    );
    await tester.tap(request);
    await settle(tester);
    expect(find.text('No answer from the Control Plane; check the network.'), findsOneWidget);
    expect(find.text('sem resposta do Control Plane'), findsNothing);
  });

  testWidgets('quadro que chega durante a decodificação sem textura aparece depois dela', (tester) async {
    final core = CountingFrameCore()..profiles['p1'] = profileDoc('p1');
    core.frame = const FrameInfo(width: 64, height: 48, seq: 1);
    await pumpApp(tester, core: core);
    await tester.tap(find.text('Conectar'));
    await settle(tester);
    core.emit(const Connected(1, 1));
    await settle(tester);
    // O canal da textura (sem runner nos testes) e a decodificação respondem pelo laço de eventos real.
    Future<void> realTurns(bool Function() done) async {
      for (var i = 0; i < 10 && !done(); i++) {
        await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 20)));
        await tester.pump();
      }
    }

    await realTurns(() => core.copies > 0);
    expect(core.copies, 1);

    // Sem volta ao laço real, a decodificação do primeiro quadro segue em andamento.
    core.frame = const FrameInfo(width: 64, height: 48, seq: 2);
    core.emit(const FrameReady(1, 2));
    await settle(tester);
    expect(core.copies, 1);
    await realTurns(() => core.copies > 1);
    await tester.pump();
    expect(find.byType(RawImage), findsOneWidget, reason: 'o primeiro quadro foi decodificado');
    expect(core.copies, 2, reason: 'o quadro 2, que chegou no meio, é decodificado sem esperar outro aviso');
  });
}

/// Núcleo em que a conexão 1 já foi encerrada, mas o evento ainda não chegou à UI.
class GoneConnectionCore extends FakeCoreApi {
  @override
  Future<void> disconnect(int connectionId) async {
    if (connectionId == 1) {
      throw const EdError('conexão inexistente ou encerrada', kind: 'invalid');
    }
    await super.disconnect(connectionId);
  }
}

/// Control Plane fora do ar na hora de pedir o compartilhamento.
class ShareFailCore extends GatedCpCore {
  @override
  Future<CpShareResult> cpShare(String sessionId, String scope, int minutes) async =>
      throw const EdError('sem resposta do Control Plane', kind: 'network');
}

/// Núcleo que conta as cópias de quadro da tela sem textura.
class CountingFrameCore extends FakeCoreApi {
  int copies = 0;

  @override
  FrameCopy? copyFrame(int connectionId) {
    copies++;
    return super.copyFrame(connectionId);
  }
}

/// Control Plane que só responde quando o teste libera: `gate` segura o `cp_connect` e `sessionGate`,
/// quando existe, o `cp_session`.
class GatedCpCore extends FakeCoreApi {
  final gate = Completer<void>();
  Completer<void>? sessionGate;
  int cpConnects = 0;
  int sessionQueries = 0;

  @override
  Future<CpConnectResult> cpConnect(String hostId, String endpointId, String name, {SessionMode? mode}) async {
    cpConnects++;
    await gate.future;
    return super.cpConnect(hostId, endpointId, name, mode: mode);
  }

  @override
  Future<CpSessionView> cpSession(String sessionId) async {
    sessionQueries++;
    await sessionGate?.future;
    return super.cpSession(sessionId);
  }
}
