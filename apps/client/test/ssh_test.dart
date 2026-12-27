import 'dart:async';
import 'dart:typed_data';

import 'package:everydesk_client/src/app/app.dart';
import 'package:everydesk_client/src/app/services.dart';
import 'package:everydesk_client/src/core/events.dart';
import 'package:everydesk_client/src/core/models.dart';
import 'package:everydesk_client/src/core/ssh_service.dart';
import 'package:everydesk_client/src/ui/widgets/common.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:xterm/xterm.dart';

import 'fake_core.dart';

class FakeSshService implements SshService {
  final events$ = StreamController<SshEvent>.broadcast();
  final calls = <String>[];
  EdError? listError;

  void emit(SshEvent event) => events$.add(event);

  @override
  Stream<SshEvent> get events => events$.stream;

  @override
  Future<List<SshProfileData>> listProfiles() async => [
    const SshProfileData({
      'schema_version': 1,
      'id': 's1',
      'name': 'Servidor',
      'host': 'srv.lan',
      'port': 22,
      'username': 'maria',
      'auth': 'password',
    }),
  ];

  @override
  Future<Map<String, dynamic>> newProfile(String name, String host, String username, String auth) async => {
    'schema_version': 1,
    'id': 's2',
    'name': name,
    'host': host,
    'port': 22,
    'username': username,
    'auth': auth,
  };

  @override
  Future<String> saveProfile(Map<String, dynamic> json) async {
    calls.add('save ${json['name']}');
    return json['id'] as String;
  }

  @override
  Future<void> deleteProfile(String id) async => calls.add('delete $id');

  @override
  Future<void> storePassword(String profileId, String password) async => calls.add('store ${password.length}');

  @override
  Future<String> generateKey(String profileId) async => 'ssh-ed25519 AAAA everydesk:$profileId';

  @override
  Future<String> importKey(String profileId, String pem, String? passphrase) async => 'ssh-ed25519 BBBB';

  @override
  Future<int> connect(String profileId, {required int cols, required int rows}) async {
    calls.add('connect $profileId');
    return 7;
  }

  @override
  void write(int terminalId, List<int> data) => calls.add('write ${data.length}');

  @override
  void resize(int terminalId, int cols, int rows) => calls.add('resize');

  @override
  Future<void> close(int terminalId) async => calls.add('close $terminalId');

  @override
  Future<void> answerHostKey(int promptId, bool accept) async => calls.add('hostkey $promptId $accept');

  @override
  Future<void> answerPassword(int promptId, String? password, {bool remember = false}) async =>
      calls.add('password $promptId ${password?.length} $remember');

  @override
  Future<List<SftpEntry>> sftpList(int terminalId, String path) async => const [
    SftpEntry(name: 'docs', isDir: true),
    SftpEntry(name: 'relatorio.pdf', isDir: false, size: 2048),
  ];

  @override
  Future<SftpReport> sftpDownload(int terminalId, String remote, String local) async {
    calls.add('download $remote');
    throw const EdError('Transferência de arquivo bloqueada pela política.', code: 'ED-SSH-006');
  }

  @override
  Future<SftpReport> sftpUpload(int terminalId, String local, String remote) async =>
      const SftpReport(direction: 'upload', bytes: 10, sha256: 'ab');
}

/// Download e cofre que só respondem quando o teste libera.
class GatedSshService extends FakeSshService {
  final download = Completer<SftpReport>();
  final store = Completer<void>();

  @override
  Future<SftpReport> sftpDownload(int terminalId, String remote, String local) => download.future;

  @override
  Future<void> storePassword(String profileId, String password) => store.future;
}

Future<FakeSshService> openSsh(
  WidgetTester tester, [
  FakeSshService? service,
  Size size = const Size(1600, 1000),
]) async {
  tester.view.physicalSize = size;
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
  final ssh = service ?? FakeSshService();
  final core = FakeCoreApi()..uiPrefs = {'language': 'pt'};
  final services = await AppServices.create(core, ssh: ssh);
  await tester.pumpWidget(EverydeskApp(services: services));
  await tester.pumpAndSettle();
  if (isMobilePlatform) {
    // Na barra estreita do celular, o terminal fica no menu.
    await tester.tap(find.byTooltip('Mais ações'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Terminal SSH'));
  } else {
    await tester.tap(find.byTooltip('Terminal SSH'));
  }
  await tester.pumpAndSettle();
  return ssh;
}

void main() {
  testWidgets('chave desconhecida é perguntada e só fixa com confirmação', (tester) async {
    final ssh = await openSsh(tester);
    expect(find.text('Servidor'), findsOneWidget);
    await tester.tap(find.widgetWithText(FilledButton, 'Conectar'));
    await tester.pumpAndSettle();
    expect(ssh.calls, contains('connect s1'));

    ssh.emit(
      const SshHostKeyRequested(
        promptId: 1,
        profileName: 'Servidor',
        host: 'srv.lan',
        port: 22,
        algorithm: 'ssh-ed25519',
        fingerprint: 'SHA256:abc',
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('SHA256:abc'), findsOneWidget);
    await tester.tap(find.text('Confiar e fixar'));
    await tester.pumpAndSettle();
    expect(ssh.calls, contains('hostkey 1 true'));

    ssh.emit(const SshPasswordRequested(promptId: 2, profileName: 'Servidor', reason: 'missing', canRemember: true));
    await tester.pumpAndSettle();
    await tester.enterText(find.widgetWithText(TextField, 'Senha'), 'segredo');
    await tester.tap(find.text('Guardar no cofre do sistema'));
    await tester.tap(find.text('Continuar'));
    await tester.pumpAndSettle();
    expect(ssh.calls, contains('password 2 7 true'));

    ssh.emit(const SshConnected(7));
    ssh.emit(SshOutput(7, Uint8List.fromList('olá\r\n'.codeUnits)));
    await tester.pumpAndSettle();
    expect(find.byType(TerminalView), findsOneWidget);

    await tester.tap(find.byTooltip('Desconectar'));
    await tester.pumpAndSettle();
    expect(ssh.calls, contains('close 7'));
  });

  testWidgets('no celular a lista de perfis ocupa a tela até conectar e depois vira menu lateral', (tester) async {
    debugMobilePlatformOverride = true;
    addTearDown(() => debugMobilePlatformOverride = null);
    final ssh = await openSsh(tester, null, const Size(412, 915));
    expect(find.text('Servidor'), findsOneWidget);
    expect(find.byType(TerminalView), findsNothing, reason: 'sem sessão não há o que mostrar no terminal');
    expect(find.byType(EndDrawerButton), findsNothing);
    expect(find.byType(BackButton), findsOneWidget);

    await tester.tap(find.widgetWithText(FilledButton, 'Conectar'));
    await tester.pumpAndSettle();
    expect(ssh.calls, contains('connect s1'));
    expect(tester.getSize(find.byType(TerminalView)).width, 412, reason: 'o terminal ocupa a largura toda');
    expect(find.text('Servidor'), findsNothing);
    expect(find.byType(BackButton), findsOneWidget, reason: 'o menu dos perfis não toma o lugar do voltar');

    await tester.tap(find.byType(EndDrawerButton));
    await tester.pumpAndSettle();
    expect(find.text('Servidor'), findsOneWidget);
    expect(find.text('Novo perfil SSH'), findsOneWidget);
    await tester.tapAt(const Offset(20, 450));
    await tester.pumpAndSettle();
    expect(find.text('Servidor'), findsNothing);

    // A sessão que cai devolve a lista, com o motivo em cima.
    ssh.emit(const SshClosed(7, code: 'ED-SSH-004', message: 'conexão perdida'));
    await tester.pumpAndSettle();
    expect(find.byType(TerminalView), findsNothing);
    expect(find.text('ED-SSH-004'), findsOneWidget);
    expect(find.text('Servidor'), findsOneWidget);
    expect(find.byType(EndDrawerButton), findsNothing);

    // Com a sessão aberta, o voltar leva à tela inicial e encerra a sessão.
    await tester.tap(find.widgetWithText(FilledButton, 'Conectar'));
    await tester.pumpAndSettle();
    expect(find.byType(TerminalView), findsOneWidget);
    expect(ssh.calls, isNot(contains('close 7')));
    await tester.tap(find.byType(BackButton));
    await tester.pumpAndSettle();
    expect(find.byType(TerminalView), findsNothing);
    expect(find.byTooltip('Mais ações'), findsOneWidget);
    expect(ssh.calls, contains('close 7'));
  });

  testWidgets('troca de chave do host aparece como recusa ED-SSH-001', (tester) async {
    final ssh = await openSsh(tester);
    await tester.tap(find.widgetWithText(FilledButton, 'Conectar'));
    await tester.pumpAndSettle();
    ssh.emit(const SshHostKeyRejected(7, 'ED-SSH-001', 'ssh-ed25519', 'SHA256:novo'));
    await tester.pumpAndSettle();
    expect(find.text('ED-SSH-001'), findsOneWidget);
    expect(find.text('A chave do host SSH mudou.'), findsOneWidget);
  });

  testWidgets('SFTP lista e mostra o bloqueio da política', (tester) async {
    final ssh = await openSsh(tester);
    await tester.tap(find.widgetWithText(FilledButton, 'Conectar'));
    await tester.pumpAndSettle();
    ssh.emit(const SshConnected(7));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Arquivos (SFTP)'));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(FilledButton, 'Listar'));
    await tester.pumpAndSettle();
    expect(find.text('relatorio.pdf'), findsOneWidget);
    await tester.tap(find.byTooltip('Baixar'));
    await tester.pumpAndSettle();
    expect(ssh.calls, contains('download ./relatorio.pdf'));
    expect(find.text('ED-SSH-006'), findsOneWidget);
  });

  testWidgets('sessão que cai no meio do download não deixa erro no painel SFTP já fechado', (tester) async {
    final ssh = GatedSshService();
    await openSsh(tester, ssh);
    await tester.tap(find.widgetWithText(FilledButton, 'Conectar'));
    await tester.pumpAndSettle();
    ssh.emit(const SshConnected(7));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Arquivos (SFTP)'));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(FilledButton, 'Listar'));
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('Baixar'));
    await tester.pump();

    ssh.emit(const SshClosed(7, code: 'ED-SSH-004', message: 'conexão perdida'));
    await tester.pumpAndSettle();
    expect(find.text('Arquivos (SFTP)'), findsNothing);
    ssh.download.completeError(const EdError('canal fechado', code: 'ED-SSH-004'));
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
  });

  testWidgets('fechar o diálogo da credencial com o cofre ainda respondendo não deixa erro', (tester) async {
    final ssh = GatedSshService();
    await openSsh(tester, ssh);
    await tester.tap(find.byTooltip('Mais ações'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Credencial no cofre'));
    await tester.pumpAndSettle();
    await tester.enterText(find.widgetWithText(TextField, 'Senha'), 'segredo');
    await tester.tap(find.widgetWithText(FilledButton, 'Salvar'));
    await tester.pump();

    await tester.tap(find.text('Fechar'));
    await tester.pumpAndSettle();
    ssh.store.completeError(const EdError('cofre trancado', code: 'ED-SSH-009'));
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
  });
}
