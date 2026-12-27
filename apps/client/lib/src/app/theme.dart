import 'package:material_ui/material_ui.dart';

/// Cores tiradas dos arquivos de `Logos/`: azul da marca, ciano do traço e o azul-marinho do fundo
/// escuro.
abstract final class BrandColors {
  static const primary = Color(0xFF1753CA);
  static const accent = Color(0xFF2BB9F2);
  static const navy = Color(0xFF051027);
  static const navyLight = Color(0xFF052758);
  static const mist = Color(0xFFEDF4FB);
}

ThemeData _base(ColorScheme scheme) => ThemeData(
  colorScheme: scheme,
  useMaterial3: true,
  visualDensity: VisualDensity.standard,
  // Foco visível para quem navega só pelo teclado.
  focusColor: scheme.primary.withValues(alpha: 0.24),
  inputDecorationTheme: const InputDecorationTheme(border: OutlineInputBorder()),
  snackBarTheme: const SnackBarThemeData(behavior: SnackBarBehavior.floating),
);

ThemeData lightTheme() => _base(
  ColorScheme.fromSeed(
    seedColor: BrandColors.primary,
    primary: BrandColors.primary,
    secondary: BrandColors.accent,
    surface: Colors.white,
  ),
);

ThemeData darkTheme() => _base(
  ColorScheme.fromSeed(
    seedColor: BrandColors.primary,
    brightness: Brightness.dark,
    primary: const Color(0xFF8DB4FF),
    secondary: BrandColors.accent,
    surface: BrandColors.navy,
  ),
);

/// Alto contraste: cores fixas com razão de contraste alta, sem tons derivados da semente.
ThemeData highContrastTheme({required bool dark}) {
  final scheme = dark
      ? const ColorScheme.highContrastDark(
          primary: Color(0xFFFFFF00),
          onPrimary: Colors.black,
          secondary: Color(0xFF00FFFF),
          surface: Colors.black,
          onSurface: Colors.white,
          error: Color(0xFFFF6B6B),
        )
      : const ColorScheme.highContrastLight(
          primary: Color(0xFF002B80),
          onPrimary: Colors.white,
          secondary: Color(0xFF00405E),
          surface: Colors.white,
          onSurface: Colors.black,
          error: Color(0xFF9B0000),
        );
  return _base(scheme).copyWith(
    dividerTheme: DividerThemeData(color: scheme.onSurface, thickness: 1.5),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(side: BorderSide(color: scheme.onSurface, width: 2)),
    ),
  );
}
