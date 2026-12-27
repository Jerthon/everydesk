import 'package:material_ui/material_ui.dart';

import '../../../l10n/app_localizations.dart';
import '../../app/services.dart';

/// Cada idioma no próprio idioma, como nos seletores de sistema: quem não lê a interface atual acha o seu.
const languageNativeNames = {'pt': 'Português (Brasil)', 'en': 'English', 'es': 'Español'};

/// Idioma do sistema quando o app o tem; senão inglês, o mais provável de quem não lê português.
Locale resolveSystemLocale(List<Locale>? system, Iterable<Locale> supported) {
  for (final locale in system ?? const <Locale>[]) {
    if (supported.any((s) => s.languageCode == locale.languageCode)) {
      return Locale(locale.languageCode);
    }
  }
  return const Locale('en');
}

String systemLanguageCode() => resolveSystemLocale(
  WidgetsBinding.instance.platformDispatcher.locales,
  AppLocalizations.supportedLocales,
).languageCode;

/// Bandeira simplificada (sem brasão nem estrelas), legível no tamanho de um ícone.
class LanguageFlag extends StatelessWidget {
  const LanguageFlag(this.code, {super.key, this.width = 24});

  final String code;
  final double width;

  @override
  Widget build(BuildContext context) => ExcludeSemantics(
    child: Container(
      width: width,
      height: width * 2 / 3,
      decoration: BoxDecoration(
        borderRadius: BorderRadius.circular(2),
        border: Border.all(color: Theme.of(context).colorScheme.outlineVariant, width: 0.5),
      ),
      clipBehavior: Clip.antiAlias,
      child: CustomPaint(painter: _FlagPainter(code)),
    ),
  );
}

class _FlagPainter extends CustomPainter {
  const _FlagPainter(this.code);

  final String code;

  @override
  void paint(Canvas canvas, Size size) {
    final w = size.width;
    final h = size.height;
    Paint fill(int color) => Paint()..color = Color(color);
    switch (code) {
      case 'pt':
        canvas.drawRect(Offset.zero & size, fill(0xFF009C3B));
        final diamond = Path()
          ..moveTo(w * 0.5, h * 0.1)
          ..lineTo(w * 0.92, h * 0.5)
          ..lineTo(w * 0.5, h * 0.9)
          ..lineTo(w * 0.08, h * 0.5)
          ..close();
        canvas.drawPath(diamond, fill(0xFFFFDF00));
        canvas.drawCircle(Offset(w * 0.5, h * 0.5), h * 0.24, fill(0xFF002776));
      case 'en':
        final stripe = h / 13;
        canvas.drawRect(Offset.zero & size, fill(0xFFFFFFFF));
        for (var i = 0; i < 13; i += 2) {
          canvas.drawRect(Rect.fromLTWH(0, i * stripe, w, stripe), fill(0xFFB22234));
        }
        canvas.drawRect(Rect.fromLTWH(0, 0, w * 0.4, stripe * 7), fill(0xFF3C3B6E));
      case 'es':
        canvas.drawRect(Offset.zero & size, fill(0xFFAA151B));
        canvas.drawRect(Rect.fromLTWH(0, h * 0.25, w, h * 0.5), fill(0xFFF1BF00));
    }
  }

  @override
  bool shouldRepaint(_FlagPainter old) => old.code != code;
}

/// Bandeira e nome; "do sistema" mostra o idioma que o sistema escolheu.
class LanguageLabel extends StatelessWidget {
  const LanguageLabel(this.choice, {super.key});

  final LanguageChoice choice;

  @override
  Widget build(BuildContext context) {
    final system = choice == LanguageChoice.system;
    final code = system ? systemLanguageCode() : choice.name;
    final name = languageNativeNames[code] ?? code;
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        if (system) const Icon(Icons.computer_outlined, size: 18) else LanguageFlag(code),
        const SizedBox(width: 12),
        Flexible(
          child: Text(
            system ? '${AppLocalizations.of(context).languageName('system')} · $name' : name,
            overflow: TextOverflow.ellipsis,
          ),
        ),
      ],
    );
  }
}

/// Atalho na barra das duas abas: a bandeira do idioma em uso abre a lista.
class LanguageButton extends StatelessWidget {
  const LanguageButton({super.key});

  @override
  Widget build(BuildContext context) {
    final services = AppScope.of(context);
    final prefs = services.prefs;
    final current = prefs.language == LanguageChoice.system ? systemLanguageCode() : prefs.language.name;
    return PopupMenuButton<LanguageChoice>(
      tooltip: AppLocalizations.of(context).language,
      initialValue: prefs.language,
      icon: LanguageFlag(current),
      onSelected: (c) => services.updatePrefs(prefs.copyWith(language: c)),
      itemBuilder: (context) => [
        for (final c in LanguageChoice.values) PopupMenuItem(value: c, child: LanguageLabel(c)),
      ],
    );
  }
}
