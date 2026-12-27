import 'dart:io';
import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

import '../../../l10n/app_localizations.dart';
import '../../app/services.dart';
import '../../core/core_api.dart';
import '../../core/models.dart';

/// Os testes de widget simulam o celular por aqui: o `defaultTargetPlatform` deles é sempre Android.
@visibleForTesting
bool? debugMobilePlatformOverride;

/// Android e iOS: só o lado de acessar, com a sessão pensada para toque.
bool get isMobilePlatform => debugMobilePlatformOverride ?? (Platform.isAndroid || Platform.isIOS);

/// A sessão do tamanho da tela inteira do celular, em pixels físicos. A escala segue a do aparelho, limitada
/// para a área útil do Windows não ficar menor que 720 × 1280, onde janelas e diálogos deixam de caber.
DesktopSize screenDesktop(Size logical, double devicePixelRatio) {
  final width = (logical.width * devicePixelRatio).round().clamp(200, 8192) & ~1;
  final height = (logical.height * devicePixelRatio).round().clamp(200, 8192);
  final room = math.min(math.min(width, height) / 720, math.max(width, height) / 1280);
  final factor = math.max(1.0, math.min(devicePixelRatio, room));
  return (width: width, height: height, scalePercent: ((factor * 100) ~/ 25 * 25).clamp(100, 500));
}

/// No celular a sessão já nasce do tamanho da tela; no desktop, a janela pede o dela depois de conectar.
DesktopSize? deviceDesktop(BuildContext context) =>
    isMobilePlatform ? screenDesktop(MediaQuery.sizeOf(context), MediaQuery.devicePixelRatioOf(context)) : null;

/// Logomarca adequada ao brilho do tema; no alto contraste, só o texto (sem gradiente).
class BrandLogo extends StatelessWidget {
  const BrandLogo({super.key, this.height = 48});

  final double height;

  @override
  Widget build(BuildContext context) {
    final dark = Theme.of(context).brightness == Brightness.dark;
    return Semantics(
      label: 'EveryDesk',
      image: true,
      child: ExcludeSemantics(
        child: Image.asset(
          dark ? 'assets/brand/logo_dark.png' : 'assets/brand/logo_light.png',
          height: height,
          cacheHeight: (height * MediaQuery.devicePixelRatioOf(context)).round(),
          errorBuilder: (_, _, _) => Text('EveryDesk', style: Theme.of(context).textTheme.titleLarge),
        ),
      ),
    );
  }
}

/// Erro com código `ED-*`, mensagem e remediação do catálogo do core no idioma da UI.
class ReasonCard extends StatelessWidget {
  const ReasonCard({super.key, required this.code, this.fallbackMessage, this.detail, this.actions = const []});

  final String? code;
  final String? fallbackMessage;
  final String? detail;
  final List<Widget> actions;

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final services = AppScope.of(context);
    final language = Localizations.localeOf(context).languageCode;
    final entry = services.catalog.lookup(code, languageCode: language);
    final scheme = Theme.of(context).colorScheme;
    final message = entry?.message ?? fallbackMessage ?? l.errorUnknown;
    return Card(
      color: scheme.errorContainer,
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Semantics(
          liveRegion: true,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Icon(Icons.error_outline, color: scheme.onErrorContainer),
                  const SizedBox(width: 8),
                  if (code != null)
                    SelectableText(
                      code!,
                      style: Theme.of(context).textTheme.labelLarge?.copyWith(color: scheme.onErrorContainer),
                    ),
                ],
              ),
              const SizedBox(height: 8),
              Text(message, style: TextStyle(color: scheme.onErrorContainer)),
              if (entry?.remediation case final remediation?) ...[
                const SizedBox(height: 8),
                Text(
                  '${l.remediation}: $remediation',
                  style: TextStyle(color: scheme.onErrorContainer, fontWeight: FontWeight.w600),
                ),
              ],
              if (detail != null && detail!.isNotEmpty && detail != message) ...[
                const SizedBox(height: 8),
                SelectableText(detail!, style: Theme.of(context).textTheme.bodySmall),
              ],
              if (actions.isNotEmpty) ...[
                const SizedBox(height: 12),
                Wrap(spacing: 8, runSpacing: 8, children: actions),
              ],
            ],
          ),
        ),
      ),
    );
  }
}

/// Indicação "sessão existente" × "sessão separada".
class ModeBadge extends StatelessWidget {
  const ModeBadge({super.key, required this.mode});

  final SessionMode mode;

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;
    final (label, icon, color) = switch (mode) {
      SessionMode.privateExisting => (l.badgePrivateExisting, Icons.lock_outline, scheme.primary),
      SessionMode.sharedAssistance => (l.badgeShared, Icons.visibility_outlined, scheme.tertiary),
      SessionMode.remoteLogin || SessionMode.virtualHeadless => (l.badgeSeparate, Icons.add_to_queue, scheme.secondary),
      SessionMode.shadow => (l.badgeShadow, Icons.visibility_outlined, scheme.tertiary),
      SessionMode.auto => (l.badgeAuto, Icons.auto_mode, scheme.outline),
    };
    return Chip(
      avatar: Icon(icon, size: 18, color: color),
      label: Text(label),
      visualDensity: VisualDensity.compact,
    );
  }
}

String? modeWarningText(AppLocalizations l, SessionMode mode) => switch (mode) {
  SessionMode.remoteLogin || SessionMode.virtualHeadless => l.warningSeparateSession,
  SessionMode.sharedAssistance => l.warningSharedVisible,
  SessionMode.shadow => l.warningShadow,
  _ => null,
};

/// Pergunta o modo da conexão quando o perfil ou o endpoint oferece mais de um (T-255), o padrão primeiro.
/// `null`: a pessoa desistiu de conectar.
Future<SessionMode?> chooseMode(BuildContext context, List<SessionMode> modes) {
  final l = AppLocalizations.of(context);
  return showDialog<SessionMode>(
    context: context,
    builder: (context) => SimpleDialog(
      title: Text(l.chooseModeTitle),
      children: [
        for (final m in modes)
          SimpleDialogOption(
            onPressed: () => Navigator.pop(context, m),
            child: ListTile(
              contentPadding: EdgeInsets.zero,
              title: Text(l.modeName(m.wire)),
              // O selo ao lado do nome deixava uma palavra por linha no telefone.
              subtitle: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  ModeBadge(mode: m),
                  if (modeWarningText(l, m) case final text?) Text(text),
                ],
              ),
            ),
          ),
      ],
    ),
  );
}

/// Sessão encerrada: a tela dela fecha. O host próprio recusa só depois da senha, com a sessão já aberta aqui, e
/// sem o aviso a pessoa só veria o app voltar (T-266).
void leaveEndedSession(BuildContext context, ConnectionController controller) {
  if (controller.disconnected?.reason == 'server_denied') {
    final l = AppLocalizations.of(context);
    final name = controller.profile.name;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(controller.sessionMode == SessionMode.auto ? l.hostRefused(name) : l.hostRefusedMode(name)),
        duration: const Duration(seconds: 12),
        showCloseIcon: true,
      ),
    );
  }
  Navigator.of(context).maybePop();
}

/// Aviso fixo para modos fora de PRIVATE_EXISTING (tela 2).
class ModeWarning extends StatelessWidget {
  const ModeWarning({super.key, required this.mode});

  final SessionMode mode;

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final text = modeWarningText(l, mode);
    if (text == null) {
      return const SizedBox.shrink();
    }
    final scheme = Theme.of(context).colorScheme;
    return Semantics(
      liveRegion: true,
      child: Container(
        padding: const EdgeInsets.all(12),
        decoration: BoxDecoration(
          color: scheme.tertiaryContainer,
          borderRadius: BorderRadius.circular(8),
          border: Border.all(color: scheme.tertiary),
        ),
        child: Row(
          children: [
            Icon(Icons.warning_amber_rounded, color: scheme.onTertiaryContainer),
            const SizedBox(width: 12),
            Expanded(
              child: Text(
                text,
                style: TextStyle(color: scheme.onTertiaryContainer, fontWeight: FontWeight.w600),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// Impressão SHA-256 em blocos legíveis e selecionável para conferência fora de banda.
class FingerprintText extends StatelessWidget {
  const FingerprintText(this.sha256, {super.key});

  final String sha256;

  @override
  Widget build(BuildContext context) =>
      SelectableText(sha256, style: const TextStyle(fontFamily: 'monospace', fontSize: 13, height: 1.4));
}

Future<bool> confirm(
  BuildContext context, {
  required String title,
  required String body,
  required String action,
}) async {
  final l = AppLocalizations.of(context);
  final result = await showDialog<bool>(
    context: context,
    builder: (context) => AlertDialog(
      title: Text(title),
      content: Text(body),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context, false), child: Text(l.cancel)),
        FilledButton(onPressed: () => Navigator.pop(context, true), child: Text(action)),
      ],
    ),
  );
  return result ?? false;
}

String errorText(BuildContext context, Object error) {
  if (error is EdError) {
    final services = AppScope.read(context);
    final language = Localizations.localeOf(context).languageCode;
    final entry = services.catalog.lookup(error.code, languageCode: language);
    if (entry != null) {
      return '${entry.code}: ${entry.message}';
    }
    return error.toString();
  }
  return error.toString();
}
