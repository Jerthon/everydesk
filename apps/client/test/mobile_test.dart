import 'package:everydesk_client/src/core/events.dart';
import 'package:everydesk_client/src/core/models.dart';
import 'package:everydesk_client/src/ui/mobile_session_screen.dart';
import 'package:everydesk_client/src/ui/session_panel.dart';
import 'package:everydesk_client/src/ui/session_screen.dart';
import 'package:everydesk_client/src/ui/widgets/common.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'app_test.dart' show profileDoc, pumpApp, settle;
import 'fake_core.dart';

/// O texto fixo do campo do teclado do celular; o que vem depois dele é o digitado.
const _rest = '​​​​';

final _softKeyboard = find.byKey(const Key('soft-keyboard'));

/// Celular deitado, 800×400, para a sessão: no quadro de 160×80 a escala é 5 e o meio da tela é (80, 40).
Future<(FakeCoreApi, FakeBridge)> pumpPhone(
  WidgetTester tester, {
  FakeCoreApi? core,
  Size size = const Size(800, 400),
}) async {
  debugMobilePlatformOverride = true;
  addTearDown(() => debugMobilePlatformOverride = null);
  final bridge = FakeBridge();
  final fake = await pumpApp(tester, core: core ?? (FakeCoreApi()..profiles['p1'] = profileDoc('p1')), bridge: bridge);
  tester.view.physicalSize = size;
  await tester.pumpAndSettle();
  return (fake, bridge);
}

/// Conecta o p1 e espera o primeiro quadro, que se decodifica no laço de eventos real.
Future<void> openSession(WidgetTester tester, FakeCoreApi core, {int width = 160, int height = 80}) async {
  core.frame = FrameInfo(width: width, height: height, seq: 1);
  await tester.tap(find.byTooltip('Conectar'));
  await settle(tester);
  core.emit(const Connected(1, 1));
  await settle(tester);
  for (var i = 0; i < 20 && find.byType(CircularProgressIndicator).evaluate().isNotEmpty; i++) {
    await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 20)));
    await tester.pump();
  }
  expect(find.byType(MobileSessionScreen), findsOneWidget);
  expect(find.byType(CircularProgressIndicator), findsNothing, reason: 'o primeiro quadro foi decodificado');
  core.calls.clear();
}

/// Tecla do teclado do celular como o Android a manda: scancode 0, sem posição física, com o caractere. Vai só a
/// mensagem do canal, e o Flutter monta o evento dela; por isso ela precisa ser a primeira tecla do teste.
Future<void> sendSoftKey(WidgetTester tester, int androidKeyCode, String character) async {
  for (final type in ['keydown', 'keyup']) {
    await tester.binding.defaultBinaryMessenger.handlePlatformMessage(
      SystemChannels.keyEvent.name,
      SystemChannels.keyEvent.codec.encodeMessage(<String, Object>{
        'type': type,
        'keymap': 'android',
        'keyCode': androidKeyCode,
        'scanCode': 0,
        'codePoint': character.codeUnitAt(0),
        'character': character,
      }),
      (_) {},
    );
  }
  await tester.pump();
}

/// Teclado do celular aberto com esta altura, ou fechado com zero.
Future<void> showKeyboard(WidgetTester tester, double height) async {
  addTearDown(tester.view.resetViewInsets);
  tester.view.viewInsets = FakeViewPadding(bottom: height);
  await tester.pumpAndSettle();
}

/// O app sai da tela e volta como no Android: passa pelos estados do meio.
Future<void> leaveApp(WidgetTester tester) async {
  for (final state in [AppLifecycleState.inactive, AppLifecycleState.hidden, AppLifecycleState.paused]) {
    tester.binding.handleAppLifecycleStateChanged(state);
  }
  await tester.pump();
}

Future<void> returnToApp(WidgetTester tester) async {
  for (final state in [AppLifecycleState.hidden, AppLifecycleState.inactive, AppLifecycleState.resumed]) {
    tester.binding.handleAppLifecycleStateChanged(state);
  }
  await tester.pump();
}

/// Afasta ou aproxima dois dedos em volta de `focal`, na horizontal, de `from` para `to` de distância.
Future<void> pinch(WidgetTester tester, Offset focal, double from, double to) async {
  final a = await tester.startGesture(focal - Offset(from / 2, 0));
  final b = await tester.startGesture(focal + Offset(from / 2, 0));
  await a.moveBy(Offset((from - to) / 2, 0));
  await b.moveBy(Offset((to - from) / 2, 0));
  await a.up();
  await b.up();
  await tester.pump();
}

/// Os eventos emitidos chegam ao app, e a decodificação responde pelo laço de eventos real.
Future<void> settleFrames(WidgetTester tester) async {
  for (var i = 0; i < 10; i++) {
    await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 20)));
    await tester.pump();
  }
}

Future<void> chooseMenu(WidgetTester tester, String menuKey, String item) async {
  await tester.tap(find.byKey(Key(menuKey)));
  await tester.pumpAndSettle();
  await tester.tap(find.text(item));
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('a escolha do modo cabe no telefone em pé', (tester) async {
    final doc = profileDoc('p1');
    (doc['target'] as Map<String, dynamic>)['extra_modes'] = ['SHARED_ASSISTANCE'];
    await pumpPhone(tester, core: FakeCoreApi()..profiles['p1'] = doc, size: const Size(412, 915));
    await tester.tap(find.byTooltip('Conectar'));
    await settle(tester);
    final name = find.text('Minha sessão, privada (recomendado)');
    expect(tester.getSize(name).width, greaterThan(200));
    final badge = find.descendant(of: find.byType(SimpleDialog), matching: find.byType(ModeBadge));
    expect(tester.getTopLeft(badge.first).dy, greaterThan(tester.getTopLeft(name).dy));
  });

  testWidgets('no celular a tela inicial separa em abas os últimos acessos e os computadores salvos', (tester) async {
    HistoryRecord record(DateTime ts, String event, String profileId) =>
        HistoryRecord(ts: ts, event: event, profileId: profileId, engine: 'ironrdp');
    final core = FakeCoreApi()
      ..profiles['p1'] = profileDoc('p1')
      ..profiles['p2'] = (profileDoc('p2')..['name'] = 'Casa')
      ..historyRecords = [
        record(DateTime(2026, 12, 1, 8), 'session_established', 'p1'),
        record(DateTime(2026, 12, 10, 9, 30), 'session_established', 'p2'),
        record(DateTime(2026, 12, 10, 11), 'session_ended', 'p2'),
        record(DateTime(2026, 12, 11, 7), 'connect_failed', 'p1'),
        record(DateTime(2026, 12, 12, 7), 'session_established', 'apagado'),
      ];
    await pumpPhone(tester, core: core, size: const Size(412, 915));

    // As duas listas são abas: a dos últimos acessos abre primeiro, e nenhum computador aparece duas vezes.
    expect(find.widgetWithText(SegmentedButton<bool>, 'Últimos acessos'), findsOneWidget);
    expect(find.widgetWithText(SegmentedButton<bool>, 'Computadores salvos'), findsOneWidget);
    // Só a sessão aberta conta como acesso, e o perfil apagado sai da lista.
    expect(find.text('Último acesso: 10/12/2026 09:30'), findsOneWidget);
    expect(find.text('Último acesso: 01/12/2026 08:00'), findsOneWidget);
    expect(find.text('Casa'), findsOneWidget);
    double top(Finder finder) => tester.getTopLeft(finder).dy;
    expect(top(find.text('Casa')), lessThan(top(find.text('Escritório'))), reason: 'o mais recente primeiro');

    await tester.tap(find.text('Computadores salvos'));
    await tester.pumpAndSettle();
    expect(find.textContaining('Último acesso'), findsNothing);
    expect(find.text('Casa'), findsOneWidget);
    expect(top(find.text('Casa')), lessThan(top(find.text('Escritório'))), reason: 'em ordem alfabética');

    // A busca mostra só os salvos que combinam.
    await tester.enterText(find.byType(TextField), 'casa');
    await tester.pumpAndSettle();
    expect(find.text('Últimos acessos'), findsNothing);
    expect(find.text('Casa'), findsOneWidget);
    expect(find.text('Escritório'), findsNothing);

    await tester.tap(find.text('Casa'));
    await settle(tester);
    expect(core.calls, contains('connect p2'));
  });

  testWidgets('no celular o toque vira clique, botão direito e arraste no host', (tester) async {
    final (core, bridge) = await pumpPhone(tester);
    await openSession(tester, core);
    expect(bridge.screenOn, [true], reason: 'a tela não apaga durante a sessão');

    await tester.tapAt(const Offset(400, 300));
    expect(core.calls, ['move 80 60', 'button left true', 'button left false']);

    // O segundo toque quase no mesmo lugar cai no mesmo ponto do host: o clique duplo vale.
    core.calls.clear();
    await tester.tapAt(const Offset(405, 303));
    expect(core.calls, ['move 80 60', 'button left true', 'button left false']);

    core.calls.clear();
    await tester.longPressAt(const Offset(200, 300));
    expect(core.calls, ['move 40 60', 'move 40 60', 'button right true', 'button right false']);

    // Toque longo e arraste: o botão desce onde o dedo segurou e sobe onde ele saiu.
    core.calls.clear();
    final drag = await tester.startGesture(const Offset(200, 300));
    await tester.pump(const Duration(milliseconds: 500));
    await drag.moveBy(const Offset(100, 0));
    await drag.up();
    expect(core.calls, ['move 40 60', 'move 40 60', 'button left true', 'move 60 60', 'button left false']);

    // Toque com dois dedos: botão direito entre eles, quando o último sai.
    core.calls.clear();
    final c = await tester.startGesture(const Offset(300, 250));
    final d = await tester.startGesture(const Offset(500, 250));
    await c.up();
    expect(core.calls, isEmpty);
    await d.up();
    expect(core.calls, ['move 80 50', 'button right true', 'button right false']);
  });

  testWidgets('no celular dois dedos rolam a janela sob eles no passo dos dedos, com ou sem zoom', (tester) async {
    final (core, _) = await pumpPhone(tester);
    // Quadro de 1600×800 na tela de 800×400: escala 0,5, e cada pixel do dedo vale dois do host.
    await openSession(tester, core, width: 1600, height: 800);
    List<String> wheel() => core.calls.where((c) => c.startsWith('wheel')).toList();
    Future<void> twoFingers(Offset first, Offset second, List<Offset> moves) async {
      final a = await tester.startGesture(first);
      final b = await tester.startGesture(second);
      for (final (i, move) in moves.indexed) {
        await (i.isEven ? a : b).moveBy(move);
      }
      await a.up();
      await b.up();
      await tester.pump();
    }

    // Descendo, rolam para cima a janela sob eles: 40 pixels do dedo, 80 do host, 160 unidades da roda.
    await twoFingers(const Offset(300, 250), const Offset(500, 250), const [Offset(0, 40), Offset(0, 40)]);
    expect(core.calls, ['move 800 500', 'wheel true 80', 'wheel true 80']);

    // Para a esquerda, a janela rola para a direita.
    core.calls.clear();
    await twoFingers(const Offset(300, 100), const Offset(300, 300), const [Offset(-40, 0), Offset(-40, 0)]);
    expect(wheel(), ['wheel false 80', 'wheel false 80']);

    // O gesto rápido passa de quatro degraus num movimento só e vai em pedaços, sem perder o resto.
    core.calls.clear();
    await twoFingers(const Offset(300, 100), const Offset(500, 100), const [Offset(0, 30), Offset(0, 280)]);
    expect(wheel(), ['wheel true 60', 'wheel true 480', 'wheel true 80']);

    // Ampliada duas vezes, a imagem anda o dobro por pixel do host: a mesma rolagem pede a metade.
    await twoFingers(const Offset(300, 200), const Offset(500, 200), const [Offset(-100, 0), Offset(100, 0)]);
    core.calls.clear();
    await twoFingers(const Offset(300, 250), const Offset(500, 250), const [Offset(0, 40), Offset(0, 40)]);
    expect(wheel(), ['wheel true 40', 'wheel true 40']);
  });

  testWidgets('no celular a sensibilidade da rolagem fica nas configurações e multiplica a dos dois dedos', (
    tester,
  ) async {
    final (core, _) = await pumpPhone(tester);
    await tester.tap(find.byTooltip('Configurações'));
    await tester.pumpAndSettle();
    expect(find.text('Sensibilidade da rolagem'), findsOneWidget);
    expect(find.text('1×'), findsOneWidget);

    tester.widget<Slider>(find.byKey(const Key('scroll-speed'))).onChanged!(2);
    await tester.pumpAndSettle();
    expect(find.text('2×'), findsOneWidget);
    expect(core.uiPrefs['scroll_speed'], 2);

    await tester.tap(find.byType(BackButton));
    await tester.pumpAndSettle();
    await openSession(tester, core, width: 1600, height: 800);
    final a = await tester.startGesture(const Offset(300, 250));
    final b = await tester.startGesture(const Offset(500, 250));
    await a.moveBy(const Offset(0, 40));
    await b.moveBy(const Offset(0, 40));
    await a.up();
    await b.up();
    expect(core.calls, ['move 800 500', 'wheel true 160', 'wheel true 160']);
  });

  testWidgets('no celular a pinça amplia, um dedo move a imagem e ajustar à tela volta ao todo', (tester) async {
    final (core, _) = await pumpPhone(tester);
    await openSession(tester, core);

    // Os dedos se afastam até o dobro em volta do meio da tela: escala 10.
    final a = await tester.startGesture(const Offset(300, 200));
    final b = await tester.startGesture(const Offset(500, 200));
    await a.moveBy(const Offset(-100, 0));
    await b.moveBy(const Offset(100, 0));
    await a.up();
    await b.up();
    await tester.pump();
    expect(core.calls, isEmpty, reason: 'a pinça só muda a vista');
    await tester.tapAt(const Offset(400, 300));
    expect(core.calls, ['move 80 50', 'button left true', 'button left false']);

    core.calls.clear();
    final pan = await tester.startGesture(const Offset(400, 150));
    await pan.moveBy(const Offset(-100, 0));
    await pan.up();
    await tester.pump();
    expect(core.calls, isEmpty, reason: 'mover a imagem não clica');
    await tester.tapAt(const Offset(400, 250));
    expect(core.calls, ['move 90 45', 'button left true', 'button left false']);

    core.calls.clear();
    await chooseMenu(tester, 'session-more', 'Ajustar à tela');
    await tester.tapAt(const Offset(400, 350));
    expect(core.calls, ['move 80 70', 'button left true', 'button left false']);
  });

  testWidgets('no modo trackpad o dedo move o ponteiro e o toque clica onde ele está', (tester) async {
    final (core, _) = await pumpPhone(tester);
    await openSession(tester, core);

    await tester.tap(find.byKey(const Key('input-mode')));
    await tester.pump();
    expect(core.calls, ['move 80 40'], reason: 'o ponteiro aparece no meio da tela');
    expect(find.textContaining('Um dedo: mover o ponteiro'), findsOneWidget);

    core.calls.clear();
    final finger = await tester.startGesture(const Offset(400, 150));
    await finger.moveBy(const Offset(50, 0));
    await finger.up();
    expect(core.calls, ['move 95 40'], reason: 'o ponteiro anda 1,5 vez o dedo');

    core.calls.clear();
    await tester.tapAt(const Offset(100, 200));
    expect(core.calls, ['move 95 40', 'button left true', 'button left false']);

    core.calls.clear();
    await tester.longPressAt(const Offset(600, 150));
    expect(core.calls, ['move 95 40', 'button right true', 'button right false']);
  });

  testWidgets('no celular a barra de teclas extras soma Ctrl, Alt e Shift ao teclado do aparelho', (tester) async {
    final (core, _) = await pumpPhone(tester);
    await openSession(tester, core);
    expect(find.byKey(const Key('extra-keys')), findsNothing);

    await tester.tap(find.byKey(const Key('toggle-keyboard')));
    await tester.pump();
    expect(tester.testTextInput.isVisible, isTrue);
    final field = tester.widget<TextField>(_softKeyboard);
    expect((field.smartQuotesType, field.smartDashesType), (SmartQuotesType.disabled, SmartDashesType.disabled));
    await tester.tap(find.byKey(const Key('toggle-extra-keys')));
    await tester.pump();
    expect(find.byKey(const Key('extra-keys')), findsOneWidget);
    expect(tester.testTextInput.isVisible, isTrue, reason: 'tocar na barra não fecha o teclado');

    // Ctrl de um toque vale para a próxima tecla, que vai pela posição no teclado US.
    await tester.tap(find.text('Ctrl'));
    await tester.pump();
    await tester.enterText(_softKeyboard, '${_rest}c');
    expect(core.calls, ['scancode 0x1d true', 'scancode 0x2e true', 'scancode 0x2e false', 'scancode 0x1d false']);

    // Dois toques travam o Ctrl até outro toque; a maiúscula do teclado vira Shift.
    core.calls.clear();
    await tester.tap(find.text('Ctrl'));
    await tester.pump();
    await tester.tap(find.text('Ctrl'));
    await tester.pump();
    expect(find.byIcon(Icons.lock), findsOneWidget);
    await tester.enterText(_softKeyboard, '${_rest}V');
    await tester.enterText(_softKeyboard, '${_rest}a');
    await tester.tap(find.text('Ctrl'));
    await tester.pump();
    expect(core.calls, [
      'scancode 0x1d true',
      'scancode 0x2a true',
      'scancode 0x2f true',
      'scancode 0x2f false',
      'scancode 0x2a false',
      'scancode 0x1e true',
      'scancode 0x1e false',
      'scancode 0x1d false',
    ]);

    // Shift da barra com letra: maiúscula como texto.
    core.calls.clear();
    await tester.tap(find.text('Shift'));
    await tester.pump();
    await tester.enterText(_softKeyboard, '${_rest}a');
    expect(core.calls, ['scancode 0x2a true', 'unicode 65 true', 'unicode 65 false', 'scancode 0x2a false']);

    core.calls.clear();
    await tester.tap(find.text('Alt'));
    await tester.pump();
    await tester.tap(find.text('Tab'));
    await tester.pump();
    expect(core.calls, ['scancode 0x38 true', 'scancode 0xf true', 'scancode 0xf false', 'scancode 0x38 false']);

    // O Enter da barra soma o modificador, como o Ctrl+Enter que envia mensagens.
    core.calls.clear();
    await tester.tap(find.text('Ctrl'));
    await tester.pump();
    await tester.tap(find.text('Enter'));
    await tester.pump();
    expect(core.calls, ['scancode 0x1d true', 'scancode 0x1c true', 'scancode 0x1c false', 'scancode 0x1d false']);

    // Sem modificador o texto vai como Unicode, o Enter por tecla, e o apagar do teclado vira Backspace.
    core.calls.clear();
    await tester.enterText(_softKeyboard, '$_restç\n');
    await tester.enterText(_softKeyboard, _rest.substring(1));
    expect(core.calls, [
      'unicode 231 true',
      'unicode 231 false',
      'scancode 0x1c true',
      'scancode 0x1c false',
      'scancode 0xe true',
      'scancode 0xe false',
    ]);

    // O cursor andando pelo texto fixo não apaga nada no host, e o texto no meio dele vale.
    core.calls.clear();
    tester.testTextInput.updateEditingValue(
      const TextEditingValue(text: _rest, selection: TextSelection.collapsed(offset: 1)),
    );
    await tester.pump();
    tester.testTextInput.updateEditingValue(
      const TextEditingValue(text: '​x​​​', selection: TextSelection.collapsed(offset: 2)),
    );
    await tester.pump();
    expect(core.calls, ['unicode 120 true', 'unicode 120 false']);

    // Teclado físico, com o do celular aberto ou não: pela posição da tecla, uma vez só.
    core.calls.clear();
    await tester.sendKeyEvent(LogicalKeyboardKey.keyA);
    await tester.sendKeyEvent(LogicalKeyboardKey.arrowLeft);
    expect(core.calls, ['key 0x70004 true', 'key 0x70004 false', 'key 0x70050 true', 'key 0x70050 false']);

    core.calls.clear();
    await tester.tap(find.byKey(const Key('toggle-keyboard')));
    await tester.pump();
    expect(tester.testTextInput.isVisible, isFalse);
    await tester.sendKeyEvent(LogicalKeyboardKey.keyA);
    expect(core.calls, ['key 0x70004 true', 'key 0x70004 false'], reason: 'o foco volta para a sessão');
  });

  testWidgets('no celular o Enter do teclado do aparelho vai como a tecla Enter, e não como texto', (tester) async {
    final (core, _) = await pumpPhone(tester);
    await openSession(tester, core);
    await tester.tap(find.byKey(const Key('toggle-keyboard')));
    await tester.pump();
    expect(tester.testTextInput.isVisible, isTrue);

    // Vários teclados do Android mandam o Enter como tecla sem posição física, fora do USB HID; o "\n" que ela
    // traz, como Unicode, não faz nada no host.
    await sendSoftKey(tester, 66, '\n');
    expect(core.calls, ['scancode 0x1c true', 'scancode 0x1c false']);
    expect(tester.widget<TextField>(_softKeyboard).controller!.text, _rest, reason: 'não vira texto no campo');
  });

  testWidgets('no celular o seletor mostra uma tela do host por vez e alterna entre elas', (tester) async {
    final (core, _) = await pumpPhone(tester);
    await openSession(tester, core, width: 320, height: 100);
    expect(find.byKey(const Key('screen-menu')), findsNothing, reason: 'com uma tela não há o que escolher');

    core.emit(
      const RemoteMonitorsEvent(1, [
        RemoteMonitor(left: 0, top: 0, width: 160, height: 100, primary: true),
        RemoteMonitor(left: 160, top: 0, width: 160, height: 100),
      ]),
    );
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('screen-menu')), findsOneWidget);

    // As duas telas inteiras: escala 2,5.
    await tester.tapAt(const Offset(400, 300));
    expect(core.calls, ['move 160 90', 'button left true', 'button left false']);

    // Só a tela 2, escala 4: o mesmo meio da tela do celular cai no meio dela.
    core.calls.clear();
    await tester.tap(find.byKey(const Key('screen-menu')));
    await tester.pumpAndSettle();
    expect(find.text('Todas as telas'), findsOneWidget);
    expect(find.text('Tela 1 (principal)'), findsOneWidget);
    await tester.tap(find.text('Tela 2'));
    await tester.pumpAndSettle();
    await tester.tapAt(const Offset(400, 340));
    expect(core.calls, ['move 240 85', 'button left true', 'button left false']);

    // Próxima tela: volta à primeira.
    core.calls.clear();
    await tester.tap(find.byKey(const Key('next-screen')));
    await tester.pump();
    await tester.tapAt(const Offset(400, 260));
    expect(core.calls, ['move 80 65', 'button left true', 'button left false']);

    core.calls.clear();
    await chooseMenu(tester, 'screen-menu', 'Todas as telas');
    await tester.tapAt(const Offset(600, 300));
    expect(core.calls, ['move 240 90', 'button left true', 'button left false']);

    // O host voltou a uma tela: o seletor some e a vista volta ao quadro inteiro.
    await chooseMenu(tester, 'screen-menu', 'Tela 2');
    core.emit(const RemoteMonitorsEvent(1, []));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('screen-menu')), findsNothing);
    core.calls.clear();
    await tester.tapAt(const Offset(200, 300));
    expect(core.calls, ['move 80 90', 'button left true', 'button left false']);
  });

  testWidgets('no celular o menu da sessão tem Ctrl+Alt+Del, o painel e o desconectar', (tester) async {
    final (core, bridge) = await pumpPhone(tester);
    await openSession(tester, core);

    await chooseMenu(tester, 'session-more', 'Ctrl+Alt+Del');
    expect(core.calls, ['ctrl-alt-del']);

    // O painel é o do desktop, sem as opções de captura de teclado, que no celular não existem.
    await chooseMenu(tester, 'session-more', 'Painel da sessão');
    expect(find.byType(SessionPanel), findsOneWidget);
    await tester.scrollUntilVisible(
      find.text('Somente visualização'),
      100,
      scrollable: find.descendant(of: find.byType(SessionPanel), matching: find.byType(Scrollable)).first,
    );
    expect(find.text('Capturar atalhos do sistema', skipOffstage: false), findsNothing);
    expect(find.text('Modo texto (IME)', skipOffstage: false), findsNothing);
    await tester.tapAt(const Offset(400, 20));
    await tester.pumpAndSettle();

    // Em segundo plano nada fica apertado no host, e a barra volta ao normal.
    await tester.tap(find.byKey(const Key('toggle-extra-keys')));
    await tester.pump();
    core.calls.clear();
    await tester.tap(find.text('Ctrl'));
    await tester.pump();
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    await tester.pump();
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pump();
    expect(core.calls, ['scancode 0x1d true', 'release all']);
    await tester.tap(find.text('Ctrl'));
    await tester.pump();
    expect(core.calls.last, 'scancode 0x1d true', reason: 'o Ctrl solto volta a apertar');

    core.calls.clear();
    await chooseMenu(tester, 'session-more', 'Desconectar');
    await tester.tap(find.widgetWithText(FilledButton, 'Desconectar'));
    await settle(tester);
    expect(core.calls, containsAllInOrder(['disconnect 1', 'release all']));
    expect(find.byType(MobileSessionScreen), findsNothing);
    expect(bridge.screenOn, [true, false]);
  });

  test('a tela pedida ao host é a do aparelho, em pixels físicos, com a escala que cabe nela', () {
    // Pixel 7 em pé: a escala de 150% ainda deixa 720×1600 de área útil.
    expect(screenDesktop(const Size(411.43, 914.29), 2.625), (width: 1080, height: 2400, scalePercent: 150));
    expect(screenDesktop(const Size(1280, 800), 2), (width: 2560, height: 1600, scalePercent: 200));
    // Celular estreito: a densidade não cabe sem encolher a área útil abaixo de 720 pontos.
    expect(screenDesktop(const Size(360, 800), 2), (width: 720, height: 1600, scalePercent: 100));
    // A escala desce ao múltiplo de 25, a largura ao número par, e o tamanho fica nos limites do protocolo.
    expect(screenDesktop(const Size(400, 666.67), 3), (width: 1200, height: 2000, scalePercent: 150));
    expect(screenDesktop(const Size(401, 300), 1), (width: 400, height: 300, scalePercent: 100));
    expect(screenDesktop(const Size(50, 50), 1), (width: 200, height: 200, scalePercent: 100));
    expect(screenDesktop(const Size(5000, 3000), 3), (width: 8192, height: 8192, scalePercent: 300));
  });

  testWidgets('no celular a sessão nasce do tamanho do aparelho e o acompanha ao girar', (tester) async {
    final (core, _) = await pumpPhone(tester);
    await openSession(tester, core);
    expect(core.connectDesktops, [(width: 800, height: 400, scalePercent: 100)]);

    // Os tamanhos do meio da rotação não vão ao host; só o final, depois de assentar.
    tester.view.physicalSize = const Size(600, 600);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 200));
    tester.view.physicalSize = const Size(400, 800);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 399));
    expect(core.calls, isEmpty);
    await tester.pump(const Duration(milliseconds: 1));
    expect(core.calls, ['resize 400 800 100']);

    // Girar e voltar antes de assentar não pede nada.
    core.calls.clear();
    tester.view.physicalSize = const Size(800, 400);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 200));
    tester.view.physicalSize = const Size(400, 800);
    await tester.pump();
    await tester.pump(const Duration(seconds: 1));
    expect(core.calls, isEmpty);

    // Ampliada no quadro antigo (escala 2,5 vezes 2), a vista volta ao todo quando o quadro muda de tamanho.
    final a = await tester.startGesture(const Offset(150, 400));
    final b = await tester.startGesture(const Offset(250, 400));
    await a.moveBy(const Offset(-50, 0));
    await b.moveBy(const Offset(50, 0));
    await a.up();
    await b.up();
    await tester.pump();
    await tester.tapAt(const Offset(100, 420));
    expect(core.calls, ['move 60 44', 'button left true', 'button left false']);

    core.frame = const FrameInfo(width: 80, height: 160, seq: 2);
    core.emit(const FrameReady(1, 2));
    // A decodificação responde pelo laço de eventos real.
    for (var i = 0; i < 10; i++) {
      await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 20)));
      await tester.pump();
    }
    core.calls.clear();
    await tester.tapAt(const Offset(100, 600));
    expect(core.calls, ['move 20 120', 'button left true', 'button left false']);
  });

  testWidgets('no celular o teclado não encolhe a imagem: ela sobe até o ponteiro, e a pinça a reduz', (tester) async {
    final (core, _) = await pumpPhone(tester);
    await openSession(tester, core);
    Future<String> remoteAt(Offset local) async {
      core.calls.clear();
      await tester.tapAt(local);
      await tester.pump();
      return core.calls.first;
    }

    // Ponteiro no alto: o teclado só cobre a parte de baixo, sem mexer em nada.
    expect(await remoteAt(const Offset(700, 50)), 'move 140 10');
    await showKeyboard(tester, 200);
    expect(await remoteAt(const Offset(100, 50)), 'move 20 10');
    await showKeyboard(tester, 0);

    // Ponteiro onde o teclado cobriria, em (80, 60): a escala continua 5 e a imagem sobe até ele ficar acima do
    // teclado, com um terço da vista de folga; o alto da vista passa a ser y = 33,3.
    expect(await remoteAt(const Offset(400, 300)), 'move 80 60');
    await showKeyboard(tester, 200);
    expect(await remoteAt(const Offset(600, 133)), 'move 120 60');
    expect(await remoteAt(const Offset(0, 0)), 'move 0 33');

    // Um dedo mostra o resto da imagem, até a borda dela.
    final pan = await tester.startGesture(const Offset(400, 150));
    await pan.moveBy(const Offset(0, -300));
    await pan.up();
    await tester.pump();
    expect(await remoteAt(const Offset(400, 199)), 'move 80 79');

    // A pinça reduz só até a imagem inteira caber acima do teclado: escala 2,5, de x = 200 a 600.
    await pinch(tester, const Offset(400, 100), 400, 40);
    expect(await remoteAt(const Offset(200, 5)), 'move 0 2');
    expect(await remoteAt(const Offset(500, 150)), 'move 120 60');

    // Sem o teclado a imagem volta a ocupar a tela; de novo com ele, vale o tamanho que a pessoa escolheu.
    await showKeyboard(tester, 0);
    expect(await remoteAt(const Offset(600, 300)), 'move 120 60');
    await showKeyboard(tester, 200);
    expect(await remoteAt(const Offset(500, 150)), 'move 120 60');

    // Ampliada de novo e reduzida com o teclado fechado, a imagem não encolhe ao abrir o teclado.
    await showKeyboard(tester, 0);
    await pinch(tester, const Offset(400, 200), 100, 200);
    await pinch(tester, const Offset(400, 200), 400, 40);
    expect(await remoteAt(const Offset(700, 50)), 'move 140 10');
    await showKeyboard(tester, 200);
    expect(await remoteAt(const Offset(100, 50)), 'move 20 10');
  });

  testWidgets('no celular o botão do teclado acompanha o que o sistema fecha, e um toque o reabre', (tester) async {
    final (core, _) = await pumpPhone(tester);
    await openSession(tester, core);
    final button = find.byKey(const Key('toggle-keyboard'));
    bool open() => tester.widget<IconButton>(button).isSelected!;
    Future<void> toggle() async {
      await tester.tap(button);
      await tester.pumpAndSettle();
    }

    Future<void> reopen() async {
      tester.testTextInput.log.clear();
      await toggle();
      expect(tester.testTextInput.log.map((call) => call.method), contains('TextInput.show'));
      await showKeyboard(tester, 200);
      expect(open(), isTrue);
    }

    await toggle();
    await showKeyboard(tester, 200);
    expect(open(), isTrue);

    // O Voltar do Android e a saída do app fecham o teclado e deixam o foco no campo.
    await showKeyboard(tester, 0);
    expect(open(), isFalse);
    await reopen();
    await leaveApp(tester);
    await showKeyboard(tester, 0);
    await returnToApp(tester);
    expect(open(), isFalse);
    await reopen();

    // O menu devolve o foco a quem o tinha: reabre o teclado que estava aberto, e não o que a pessoa fechou.
    Future<void> peekMenu() async {
      await tester.tap(find.byKey(const Key('session-more')));
      await tester.pumpAndSettle();
      await showKeyboard(tester, 0);
      await tester.tapAt(const Offset(5, 5));
      await tester.pumpAndSettle();
    }

    await peekMenu();
    expect(tester.testTextInput.isVisible, isTrue);
    await showKeyboard(tester, 200);
    expect(open(), isTrue);
    await showKeyboard(tester, 0);
    await peekMenu();
    expect(tester.testTextInput.isVisible, isFalse);
    expect(open(), isFalse);

    // O teclado flutuante não ocupa a tela: continua contando como aberto, também quando ela muda, e o botão o
    // fecha.
    await toggle();
    addTearDown(tester.view.resetViewPadding);
    tester.view.viewPadding = const FakeViewPadding(top: 10);
    await tester.pumpAndSettle();
    expect(open(), isTrue);
    await toggle();
    expect(tester.testTextInput.isVisible, isFalse);
    expect(open(), isFalse);
  });

  testWidgets('no celular a vista segue o ponteiro com o teclado aberto, e quem olha outra parte fica nela', (
    tester,
  ) async {
    final (core, _) = await pumpPhone(tester);
    await openSession(tester, core);

    // A barra de teclas extras também só cobre a imagem.
    await tester.tapAt(const Offset(400, 390));
    await tester.tap(find.byKey(const Key('toggle-extra-keys')));
    await tester.pumpAndSettle();
    final view = tester.getSize(find.byKey(const Key('remote-screen')));
    expect(view.height, lessThan(400));
    core.calls.clear();
    await tester.tapAt(Offset(795, view.height - 1));
    expect(core.calls.first, 'move 159 79', reason: 'a mesma largura, e o fim da imagem à vista');
    await tester.tap(find.byKey(const Key('toggle-extra-keys')));
    await tester.pumpAndSettle();

    // Pelo trackpad, o ponteiro empurra a vista.
    await showKeyboard(tester, 200);
    Future<String> remoteAfterSlide(double dy, Offset tap) async {
      await tester.tap(find.byKey(const Key('input-mode')));
      await tester.pump();
      final finger = await tester.startGesture(const Offset(700, 60));
      await finger.moveBy(Offset(0, dy));
      await finger.up();
      await tester.tap(find.byKey(const Key('input-mode')));
      await tester.pump();
      core.calls.clear();
      await tester.tapAt(tap);
      await tester.pump();
      return core.calls.first;
    }

    expect(await remoteAfterSlide(-600, const Offset(700, 50)), 'move 140 10', reason: 'o alto da imagem');
    expect(await remoteAfterSlide(600, const Offset(100, 50)), 'move 20 50', reason: 'o fim da imagem');
    await showKeyboard(tester, 0);

    // Ampliada e arrastada para longe do ponteiro, que saiu da vista: abrir o teclado não tira a pessoa de lá.
    await tester.tapAt(const Offset(10, 10));
    await pinch(tester, const Offset(400, 200), 100, 400);
    final pan = await tester.startGesture(const Offset(400, 150));
    await pan.moveBy(const Offset(-3000, -3000));
    await pan.up();
    await tester.pump();
    core.calls.clear();
    await showKeyboard(tester, 200);
    await tester.tapAt(const Offset(700, 1));
    expect(core.calls.first, 'move 155 60', reason: 'o alto da vista é o mesmo de antes do teclado');
  });

  testWidgets('no celular Ajustar à tela com o teclado aberto mostra a imagem inteira acima dele', (tester) async {
    final (core, _) = await pumpPhone(tester);
    await openSession(tester, core);
    await showKeyboard(tester, 200);

    // O menu tira o foco do campo: o Android fecha o teclado e o abre de novo depois da escolha.
    await tester.tap(find.byKey(const Key('session-more')));
    await tester.pumpAndSettle();
    await showKeyboard(tester, 0);
    await tester.tap(find.text('Ajustar à tela'));
    await tester.pumpAndSettle();
    await showKeyboard(tester, 200);
    core.calls.clear();
    await tester.tapAt(const Offset(500, 150));
    expect(core.calls.first, 'move 120 60');
    await showKeyboard(tester, 0);

    // Com o teclado fechado, a mesma opção volta ao padrão: abrir o teclado não encolhe a imagem.
    await chooseMenu(tester, 'session-more', 'Ajustar à tela');
    await tester.tapAt(const Offset(700, 50));
    await showKeyboard(tester, 200);
    core.calls.clear();
    await tester.tapAt(const Offset(100, 50));
    expect(core.calls.first, 'move 20 10');
  });

  testWidgets('no celular a sessão segue com o app fora da tela, sem a imagem, e a que caiu volta sozinha', (
    tester,
  ) async {
    final (core, bridge) = await pumpPhone(tester);
    expect(bridge.notices, isEmpty);
    await openSession(tester, core);
    List<String> calls() => [...core.calls.where((c) => c != 'release all')];
    // O serviço sobe já na conexão, para quem sai buscar a senha em outro app, e a notificação, que pode
    // aparecer na tela de bloqueio, não diz qual é o computador.
    final notice = bridge.notices.single!;
    expect(notice, (
      title: 'Sessão remota aberta',
      text: 'O EveryDesk continua conectado. Toque para voltar.',
      disconnect: 'Desconectar',
      microphone: false,
    ));

    // Só sem foco (a cortina de notificações), a imagem continua vindo.
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pump();
    expect(calls(), isEmpty);

    core.calls.clear();
    await leaveApp(tester);
    expect(core.calls, contains('release all'));
    expect(calls(), ['visible 1 false']);
    expect(bridge.notices, hasLength(1), reason: 'a sessão segue aberta');

    // O quadro que chega fora da tela só é decodificado na volta; ele muda o tamanho da imagem.
    core.frame = const FrameInfo(width: 80, height: 40, seq: 2);
    final copied = core.framesCopied;
    core.emit(const FrameReady(1, 2));
    await settleFrames(tester);
    expect(core.framesCopied, copied);
    core.calls.clear();
    await returnToApp(tester);
    await settleFrames(tester);
    expect(calls(), ['visible 1 true']);
    core.calls.clear();
    await tester.tapAt(const Offset(400, 300));
    expect(core.calls.first, 'move 40 30');

    // A rede sumiu por mais tempo do que a reconexão automática espera: na volta, tenta de novo sem perguntar.
    await leaveApp(tester);
    core
      ..emit(const Disconnected(1, 'network_lost', true))
      ..emit(const ReconnectGaveUp(1, 9, 15000));
    await tester.pump();
    expect(bridge.notices.last, isNull, reason: 'sem sessão, o serviço para');
    core.calls.clear();
    await returnToApp(tester);
    expect(calls(), ['visible 1 true', 'reconnect 1']);
    core.emit(const Reconnecting(1, 1, 250));
    await tester.pump();
    await tester.pump();
    expect(find.byType(ReconnectingOverlay), findsOneWidget);
    expect(bridge.notices.last, notice);
    core.emit(const Connected(1, 12));
    await settle(tester);
    expect(find.byType(ReconnectingOverlay), findsNothing);

    // Senha recusada: insistir a cada volta só bloquearia a conta.
    await leaveApp(tester);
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
    await tester.pump();
    core.calls.clear();
    await returnToApp(tester);
    expect(calls(), ['visible 1 true']);
    expect(find.widgetWithText(FilledButton, 'Reconectar'), findsOneWidget);
    expect(find.text('ED-AUTH-001'), findsOneWidget);
    expect(find.text('ED-NET-001'), findsNothing);
  });

  testWidgets('no celular a conexão que abre com o app fora da tela já nasce sem a imagem', (tester) async {
    final (core, bridge) = await pumpPhone(tester);
    core.frame = const FrameInfo(width: 160, height: 80, seq: 1);
    await tester.tap(find.byTooltip('Conectar'));
    await settle(tester);
    expect(bridge.notices, hasLength(1));
    await leaveApp(tester);
    core.calls.clear();
    core.emit(const Connected(1, 1));
    await tester.pump();
    expect(core.calls, ['visible 1 false']);

    core.calls.clear();
    await returnToApp(tester);
    expect(core.calls, contains('visible 1 true'));
    expect(bridge.notices, hasLength(2), reason: 'o Android recusa o serviço pedido fora da tela: pede de novo');
  });

  testWidgets('no celular o painel liga o microfone, e a barra mostra quando ele está em uso', (tester) async {
    final (core, bridge) = await pumpPhone(tester);
    await openSession(tester, core);
    core.emit(const ChannelStateEvent(1, 'audin', 'not_requested'));
    await tester.pump();
    final button = find.byKey(const Key('session-microphone'));
    expect(button, findsNothing);
    expect(bridge.microphoneRequests, 0, reason: 'sem microfone no perfil, nada a perguntar');

    await chooseMenu(tester, 'session-more', 'Painel da sessão');
    final toggle = find.widgetWithText(SwitchListTile, 'Microfone');
    await tester.scrollUntilVisible(
      toggle,
      100,
      scrollable: find.descendant(of: find.byType(SessionPanel), matching: find.byType(Scrollable)).first,
    );
    await tester.ensureVisible(toggle);
    await tester.pumpAndSettle();
    bool on() => tester.widget<SwitchListTile>(toggle).value;
    expect(on(), isFalse, reason: 'o microfone que a sessão não pediu não aparece ligado');
    expect(find.textContaining('Desligado. Ligar refaz a conexão'), findsOneWidget);
    core.calls.clear();
    await tester.tap(toggle);
    await tester.pump();
    expect(bridge.microphoneRequests, 1);
    expect(core.calls, ['enableMicrophone true']);

    core
      ..emit(const Reconnecting(1, 1, 0))
      ..emit(const ChannelStateEvent(1, 'audin', 'negotiating'))
      ..emit(const Connected(1, 2));
    await settle(tester);
    expect(on(), isTrue);
    expect(find.textContaining('só abre quando um programa'), findsOneWidget);
    expect(bridge.notices.last!.microphone, isTrue, reason: 'fora da tela, o Android só deixa gravar com isto');
    core.calls.clear();
    await tester.tap(toggle);
    expect(core.calls, ['mic true'], reason: 'desligar cala, sem refazer a conexão');

    await tester.tapAt(const Offset(20, 380));
    await tester.pumpAndSettle();
    expect(find.descendant(of: button, matching: find.byIcon(Icons.mic_none)), findsOneWidget);
    core.emit(const ChannelStateEvent(1, 'audin', 'negotiated'));
    await tester.pump();
    await tester.pump();
    expect(find.descendant(of: button, matching: find.byIcon(Icons.mic)), findsOneWidget);
    await tester.tap(find.byKey(const Key('hide-toolbar')));
    await tester.pump();
    expect(find.byIcon(Icons.mic), findsOneWidget, reason: 'recolhida, a barra ainda mostra o microfone em uso');
    core.emit(const MicrophoneMuted(1, true));
    await tester.pump();
    await tester.pump();
    expect(find.byIcon(Icons.mic), findsNothing);

    // A queda fecha o canal, mas tirar o microfone do serviço com o app fora da tela seria definitivo.
    await leaveApp(tester);
    core
      ..emit(const ChannelStateEvent(1, 'audin', 'closed'))
      ..emit(const Disconnected(1, 'network_lost', true));
    await tester.pump();
    expect(bridge.notices.last!.microphone, isTrue);
  });

  testWidgets('no celular o perfil com microfone pede a permissão antes de conectar', (tester) async {
    final doc = profileDoc('p1');
    (doc['audio'] as Map<String, dynamic>)['microphone'] = true;
    final (core, bridge) = await pumpPhone(tester, core: FakeCoreApi()..profiles['p1'] = doc);
    bridge.microphoneAnswer = false;
    await openSession(tester, core);
    expect(bridge.microphoneRequests, 1);
    expect(core.connectMicPermissions, [false]);
  });

  testWidgets('no celular o som do computador pede o foco do áudio e obedece ao volume do sistema', (tester) async {
    final (core, bridge) = await pumpPhone(tester);
    await openSession(tester, core);
    core.emit(const SoundPlaying(1, true));
    await tester.pump();
    expect(bridge.audioFocus, [true]);

    // Ligação: o som cala, e a reconexão no meio dela não o traz de volta.
    core.calls.clear();
    bridge.soundVolume!(0);
    expect(core.calls, ['volume 1 0']);
    core
      ..emit(const Disconnected(1, 'network_lost', true))
      ..emit(const Connected(1, 2));
    await tester.pump();
    expect(bridge.audioFocus, [true, false], reason: 'a sessão que caiu não segura o foco');
    expect(core.calls.where((c) => c.startsWith('volume')), ['volume 1 0', 'volume 1 0']);

    core.emit(const SoundPlaying(1, true));
    await tester.pump();
    await leaveApp(tester);
    await returnToApp(tester);
    expect(bridge.audioFocus, [true, false, true, true], reason: 'na volta, toma o foco que outro aplicativo levou');
    core.emit(const SoundPlaying(1, false));
    await tester.pump();
    expect(bridge.audioFocus.last, isFalse);
  });

  testWidgets('no celular Desconectar na notificação encerra as sessões abertas', (tester) async {
    final (core, bridge) = await pumpPhone(tester);
    await openSession(tester, core);
    bridge.disconnectRequest!();
    expect(core.calls, ['disconnect 1']);
    core
      ..emit(const Disconnected(1, 'user_requested', false))
      ..emit(const Closed(1));
    await tester.pumpAndSettle();
    expect(find.byType(MobileSessionScreen), findsNothing);
    expect(find.byType(SnackBar), findsNothing);
    expect(bridge.notices.last, isNull);

    // O terminal SSH aberto também mantém o app conectado.
    core.emit(const SshConnected(7));
    await tester.pump();
    expect(bridge.notices.last, isNotNull);
    core.emit(const SshClosed(7));
    await tester.pump();
    expect(bridge.notices.last, isNull);
  });

  testWidgets('no celular o modo recusado pelo host volta à lista dizendo o porquê', (tester) async {
    final core = FakeCoreApi()..profiles['p1'] = profileDoc('p1', mode: 'SHARED_ASSISTANCE');
    await pumpPhone(tester, core: core);
    await tester.tap(find.byTooltip('Conectar'));
    await settle(tester);
    // A recusa pode chegar antes de a tela da sessão existir.
    core
      ..emit(const Connected(1, 1))
      ..emit(const Disconnected(1, 'server_denied', false))
      ..emit(const Closed(1));
    await settle(tester);
    expect(find.byType(MobileSessionScreen), findsNothing);
    expect(find.textContaining('Escritório recusou a conexão. Confira, nesse computador,'), findsOneWidget);
  });

  testWidgets('no celular a barra ocupa só os botões e vai, aberta ou recolhida, aonde for arrastada', (tester) async {
    final (core, _) = await pumpPhone(tester);
    await openSession(tester, core);
    final toolbar = find.byKey(const Key('session-toolbar'));
    expect(tester.getSize(toolbar).width, lessThan(400));
    expect(tester.getCenter(toolbar).dx, moreOrLessEquals(400), reason: 'começa no alto, no meio');
    expect(tester.getTopLeft(toolbar).dy, moreOrLessEquals(8));

    // Pela alça até o canto: o host não recebe nada e o lugar fica salvo.
    await tester.drag(find.byIcon(Icons.drag_indicator), const Offset(1000, 1000));
    await tester.pumpAndSettle();
    expect(core.calls, isEmpty);
    expect(tester.getBottomRight(toolbar), offsetMoreOrLessEquals(const Offset(792, 392)));
    expect((core.uiPrefs['toolbar_x'], core.uiPrefs['toolbar_y']), (1.0, 1.0));

    // Recolhida, vira a bolha no mesmo canto, que também se arrasta sem abrir a barra.
    await tester.tap(find.byKey(const Key('hide-toolbar')));
    await tester.pumpAndSettle();
    expect(toolbar, findsNothing);
    final bubble = find.byKey(const Key('show-toolbar'));
    expect(tester.getBottomRight(bubble), offsetMoreOrLessEquals(const Offset(792, 392)));
    await tester.drag(bubble, const Offset(-1000, -1000));
    await tester.pumpAndSettle();
    expect(core.calls, isEmpty);
    expect(toolbar, findsNothing);
    expect(tester.getTopLeft(bubble), offsetMoreOrLessEquals(const Offset(8, 8)));
    expect((core.uiPrefs['toolbar_x'], core.uiPrefs['toolbar_y']), (-1.0, -1.0));

    await tester.tap(bubble);
    await tester.pumpAndSettle();
    expect(tester.getTopLeft(toolbar), offsetMoreOrLessEquals(const Offset(8, 8)));

    // Tela estreita com o seletor de telas: a barra quebra em duas linhas em vez de sair da tela.
    tester.view.physicalSize = const Size(300, 600);
    core.emit(
      const RemoteMonitorsEvent(1, [
        RemoteMonitor(left: 0, top: 0, width: 160, height: 100, primary: true),
        RemoteMonitor(left: 160, top: 0, width: 160, height: 100),
      ]),
    );
    await tester.pumpAndSettle();
    final narrow = tester.getRect(toolbar);
    expect(narrow.left, moreOrLessEquals(8));
    expect(narrow.right, lessThanOrEqualTo(300));
    expect(narrow.height, greaterThan(80));

    // O nome do computador, que saiu da barra, fica no alto do menu.
    await tester.tap(find.byKey(const Key('session-more')));
    await tester.pumpAndSettle();
    expect(find.descendant(of: find.byType(PopupMenuItem<String>), matching: find.text('Escritório')), findsOneWidget);
  });
}
