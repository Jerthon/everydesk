import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';

/// Scancodes PS/2 set 1 (com 0xE0 na frente, as estendidas) das teclas que o celular não tem.
abstract final class Scancodes {
  static const esc = 0x01;
  static const backspace = 0x0E;
  static const tab = 0x0F;
  static const enter = 0x1C;
  static const ctrl = 0x1D;
  static const shift = 0x2A;
  static const alt = 0x38;
  static const win = 0xE05B;
  static const menu = 0xE05D;
  static const up = 0xE048;
  static const down = 0xE050;
  static const left = 0xE04B;
  static const right = 0xE04D;
  static const home = 0xE047;
  static const end = 0xE04F;
  static const pageUp = 0xE049;
  static const pageDown = 0xE051;
  static const insert = 0xE052;
  static const delete = 0xE053;
  static const printScreen = 0xE037;

  static int function(int n) => n <= 10 ? 0x3A + n : 0x4C + n;
}

const _usRows = <String, int>{
  '1': 0x02, '2': 0x03, '3': 0x04, '4': 0x05, '5': 0x06, '6': 0x07, '7': 0x08, '8': 0x09, '9': 0x0A, '0': 0x0B, //
  '-': 0x0C, '=': 0x0D, 'q': 0x10, 'w': 0x11, 'e': 0x12, 'r': 0x13, 't': 0x14, 'y': 0x15, 'u': 0x16, 'i': 0x17,
  'o': 0x18, 'p': 0x19, '[': 0x1A, ']': 0x1B, 'a': 0x1E, 's': 0x1F, 'd': 0x20, 'f': 0x21, 'g': 0x22, 'h': 0x23,
  'j': 0x24, 'k': 0x25, 'l': 0x26, ';': 0x27, "'": 0x28, '`': 0x29, r'\': 0x2B, 'z': 0x2C, 'x': 0x2D, 'c': 0x2E,
  'v': 0x2F, 'b': 0x30, 'n': 0x31, 'm': 0x32, ',': 0x33, '.': 0x34, '/': 0x35, ' ': 0x39,
};

const _usShifted = <String, String>{
  '!': '1', '@': '2', '#': '3', r'$': '4', '%': '5', '^': '6', '&': '7', '*': '8', '(': '9', ')': '0', //
  '_': '-', '+': '=', '{': '[', '}': ']', ':': ';', '"': "'", '~': '`', '|': r'\', '<': ',', '>': '.', '?': '/',
};

/// Tecla do teclado US para o caractere, com Shift quando ele é o de cima da tecla. Atalhos (Ctrl+C) vão
/// por scancode, que o host lê pela posição; texto puro vai como Unicode e não depende do layout.
({int scancode, bool shift})? usKey(String char) {
  if (_usRows[char] case final code?) {
    return (scancode: code, shift: false);
  }
  final lower = char.toLowerCase();
  if (lower != char && _usRows[lower] != null) {
    return (scancode: _usRows[lower]!, shift: true);
  }
  if (_usShifted[char] case final base?) {
    return (scancode: _usRows[base]!, shift: true);
  }
  return null;
}

enum Modifier {
  ctrl('Ctrl', Scancodes.ctrl),
  alt('Alt', Scancodes.alt),
  shift('Shift', Scancodes.shift),
  win('Win', Scancodes.win);

  const Modifier(this.label, this.scancode);

  final String label;
  final int scancode;
}

enum Latch { off, once, locked }

/// Ctrl, Alt, Shift e Win da barra. A tecla fica apertada no host enquanto está ativa, e assim vale também
/// para o clique (Ctrl+clique). Um toque: até a próxima tecla ou clique. Dois toques seguidos: travada até
/// outro toque.
class ModifierKeys extends ChangeNotifier {
  ModifierKeys(this._send);

  static const doubleTap = Duration(milliseconds: 400);

  final void Function(int scancode, bool pressed) _send;
  final _state = {for (final m in Modifier.values) m: Latch.off};
  final _lastTap = <Modifier, DateTime>{};

  Latch operator [](Modifier m) => _state[m]!;

  bool isActive(Modifier m) => _state[m] != Latch.off;

  /// Com Ctrl, Alt ou Win, o texto digitado vira atalho e vai por scancode.
  bool get shortcut => isActive(Modifier.ctrl) || isActive(Modifier.alt) || isActive(Modifier.win);

  void tap(Modifier m, {DateTime? now}) {
    now ??= DateTime.now();
    final last = _lastTap[m];
    _lastTap[m] = now;
    switch (_state[m]!) {
      case Latch.off:
        _state[m] = Latch.once;
        _send(m.scancode, true);
      case Latch.once when last != null && now.difference(last) < doubleTap:
        _state[m] = Latch.locked;
      case Latch.once || Latch.locked:
        _state[m] = Latch.off;
        _send(m.scancode, false);
    }
    notifyListeners();
  }

  /// Depois de uma tecla ou clique, as de um toque só soltam.
  void consumed() {
    var changed = false;
    for (final m in Modifier.values.reversed) {
      if (_state[m] == Latch.once) {
        _state[m] = Latch.off;
        _send(m.scancode, false);
        changed = true;
      }
    }
    if (changed) {
      notifyListeners();
    }
  }

  /// O núcleo já soltou tudo no host (app em segundo plano, fim da sessão): só a barra volta ao normal.
  void reset() {
    if (_state.values.every((latch) => latch == Latch.off)) {
      return;
    }
    _state.updateAll((_, _) => Latch.off);
    notifyListeners();
  }
}

/// Barra das teclas que o teclado do celular não tem, rolável na horizontal.
class ExtraKeysBar extends StatelessWidget {
  const ExtraKeysBar({super.key, required this.modifiers, required this.onKey, required this.onCtrlAltDel});

  final ModifierKeys modifiers;

  /// Tecla apertada (`true`) e solta; segurar uma tecla repete como no teclado físico.
  final void Function(int scancode, bool pressed) onKey;
  final VoidCallback onCtrlAltDel;

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    Widget key(String label, int scancode, {IconData? icon, bool repeat = false}) =>
        _Key(label: label, icon: icon, scancode: scancode, repeat: repeat, onKey: onKey);
    return Material(
      key: const Key('extra-keys'),
      color: Theme.of(context).colorScheme.surfaceContainerHigh,
      child: SizedBox(
        height: 48,
        child: ListenableBuilder(
          listenable: modifiers,
          builder: (context, _) => ListView(
            scrollDirection: Axis.horizontal,
            padding: const EdgeInsets.symmetric(horizontal: 4, vertical: 4),
            children: [
              for (final m in Modifier.values)
                _ModifierKey(
                  label: m == Modifier.win ? l.keyWin : m.label,
                  latch: modifiers[m],
                  onTap: () => modifiers.tap(m),
                ),
              key('Esc', Scancodes.esc),
              key('Tab', Scancodes.tab),
              key('Enter', Scancodes.enter),
              key('←', Scancodes.left, icon: Icons.keyboard_arrow_left, repeat: true),
              key('↑', Scancodes.up, icon: Icons.keyboard_arrow_up, repeat: true),
              key('↓', Scancodes.down, icon: Icons.keyboard_arrow_down, repeat: true),
              key('→', Scancodes.right, icon: Icons.keyboard_arrow_right, repeat: true),
              key('Home', Scancodes.home),
              key('End', Scancodes.end),
              key('PgUp', Scancodes.pageUp, repeat: true),
              key('PgDn', Scancodes.pageDown, repeat: true),
              key('Del', Scancodes.delete, repeat: true),
              key('Ins', Scancodes.insert),
              for (var n = 1; n <= 12; n++) key('F$n', Scancodes.function(n)),
              key('PrtSc', Scancodes.printScreen),
              key('Menu', Scancodes.menu),
              Padding(
                padding: const EdgeInsets.symmetric(horizontal: 2),
                child: ActionChip(label: const Text('Ctrl+Alt+Del'), onPressed: onCtrlAltDel),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _ModifierKey extends StatelessWidget {
  const _ModifierKey({required this.label, required this.latch, required this.onTap});

  final String label;
  final Latch latch;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;
    final (background, foreground) = switch (latch) {
      Latch.off => (scheme.surface, scheme.onSurface),
      Latch.once => (scheme.secondaryContainer, scheme.onSecondaryContainer),
      Latch.locked => (scheme.primary, scheme.onPrimary),
    };
    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 2),
      child: Semantics(
        button: true,
        toggled: latch != Latch.off,
        label: switch (latch) {
          Latch.off => label,
          Latch.once => l.modifierOnce(label),
          Latch.locked => l.modifierLocked(label),
        },
        excludeSemantics: true,
        child: Material(
          color: background,
          shape: StadiumBorder(side: BorderSide(color: scheme.outline)),
          child: InkWell(
            customBorder: const StadiumBorder(),
            onTap: onTap,
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 14),
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  if (latch == Latch.locked) ...[
                    Icon(Icons.lock, size: 14, color: foreground),
                    const SizedBox(width: 4),
                  ],
                  Text(
                    label,
                    style: TextStyle(color: foreground, fontWeight: FontWeight.w600),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _Key extends StatefulWidget {
  const _Key({required this.label, required this.scancode, required this.onKey, this.icon, this.repeat = false});

  final String label;
  final int scancode;
  final IconData? icon;
  final bool repeat;
  final void Function(int scancode, bool pressed) onKey;

  @override
  State<_Key> createState() => _KeyState();
}

class _KeyState extends State<_Key> {
  Timer? _repeat;

  @override
  void dispose() {
    _stop();
    super.dispose();
  }

  void _stop() {
    if (_repeat != null) {
      _repeat!.cancel();
      _repeat = null;
      widget.onKey(widget.scancode, false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 2),
      child: Semantics(
        button: true,
        label: widget.label,
        excludeSemantics: true,
        child: Material(
          color: scheme.surface,
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(8),
            side: BorderSide(color: scheme.outlineVariant),
          ),
          child: InkWell(
            borderRadius: BorderRadius.circular(8),
            onTap: () {
              widget.onKey(widget.scancode, true);
              widget.onKey(widget.scancode, false);
            },
            // O host não repete tecla sozinho: segurar manda a tecla de novo, como o teclado físico.
            onLongPress: widget.repeat
                ? () {
                    widget.onKey(widget.scancode, true);
                    _repeat = Timer.periodic(
                      const Duration(milliseconds: 60),
                      (_) => widget.onKey(widget.scancode, true),
                    );
                  }
                : null,
            onLongPressUp: widget.repeat ? _stop : null,
            child: ConstrainedBox(
              constraints: const BoxConstraints(minWidth: 44),
              child: Center(
                child: Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 10),
                  child: widget.icon != null ? Icon(widget.icon, size: 20) : Text(widget.label),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

/// Campo invisível que recebe o teclado do celular. Mantém um texto fixo e compara cada mudança com ele:
/// sem isso o Backspace num campo vazio nem chega aqui em boa parte dos teclados do Android.
class SoftKeyboardSink extends StatefulWidget {
  const SoftKeyboardSink({super.key, required this.focusNode, required this.onText, required this.onBackspace});

  final FocusNode focusNode;
  final ValueChanged<String> onText;
  final VoidCallback onBackspace;

  @override
  State<SoftKeyboardSink> createState() => _SoftKeyboardSinkState();
}

class _SoftKeyboardSinkState extends State<SoftKeyboardSink> {
  static const _zeroWidth = '​';
  static const _sentinel = '$_zeroWidth$_zeroWidth$_zeroWidth$_zeroWidth';
  static const _rest = TextEditingValue(
    text: _sentinel,
    selection: TextSelection.collapsed(offset: _sentinel.length),
  );

  final _controller = TextEditingController.fromValue(_rest);
  bool _resetting = false;

  @override
  void initState() {
    super.initState();
    _controller.addListener(_changed);
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  void _changed() {
    if (_resetting) {
      return;
    }
    final value = _controller.value;
    // Durante a composição do IME o trecho ainda pode mudar: só o texto confirmado vai ao host.
    if (value.composing.isValid || value == _rest) {
      return;
    }
    // O cursor anda pelo texto fixo (o arrastar na barra de espaço do Gboard): conta o que sumiu dele, onde
    // quer que estivesse, e o põe de volta no fim, para o próximo apagar ter o que apagar.
    final typed = value.text.replaceAll(_zeroWidth, '');
    for (var kept = value.text.length - typed.length; kept < _sentinel.length; kept++) {
      widget.onBackspace();
    }
    if (typed.isNotEmpty) {
      widget.onText(typed);
    }
    _resetting = true;
    _controller.value = _rest;
    _resetting = false;
  }

  @override
  Widget build(BuildContext context) => SizedBox(
    width: 1,
    height: 1,
    child: Opacity(
      opacity: 0,
      child: TextField(
        key: const Key('soft-keyboard'),
        controller: _controller,
        focusNode: widget.focusNode,
        keyboardType: TextInputType.multiline,
        maxLines: null,
        autocorrect: false,
        enableSuggestions: false,
        // O iOS trocaria " e -- por “ e —, que quebram comandos e senhas no host.
        smartQuotesType: SmartQuotesType.disabled,
        smartDashesType: SmartDashesType.disabled,
        // Senhas digitadas para o host não podem ensinar o dicionário do teclado.
        enableIMEPersonalizedLearning: false,
        enableInteractiveSelection: false,
        showCursor: false,
        decoration: const InputDecoration.collapsed(hintText: null),
      ),
    ),
  );
}
