import 'package:everydesk_catalog/everydesk_catalog.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n/host_localizations.dart';
import 'agent_api.dart';
import 'secret_clipboard.dart';

class SectionCard extends StatelessWidget {
  const SectionCard({super.key, required this.title, required this.children, this.trailing});

  final String title;
  final List<Widget> children;
  final Widget? trailing;

  @override
  Widget build(BuildContext context) => Card(
    child: Padding(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              Expanded(
                child: Semantics(header: true, child: Text(title, style: Theme.of(context).textTheme.titleMedium)),
              ),
              ?trailing,
            ],
          ),
          const SizedBox(height: 8),
          ...children,
        ],
      ),
    ),
  );
}

/// Código `ED-*` com a mensagem do catálogo compartilhado no idioma da UI.
class ReasonText extends StatelessWidget {
  const ReasonText(this.code, {super.key, this.detail});

  final String? code;
  final String? detail;

  @override
  Widget build(BuildContext context) {
    final entry = reasonEntry(code, Localizations.localeOf(context).languageCode);
    final l = HostLocalizations.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text('${code ?? ''} ${entry?.message ?? detail ?? ''}'.trim()),
        if (entry?.remediation case final remediation?)
          Text('${l.remediation}: $remediation', style: Theme.of(context).textTheme.bodySmall),
      ],
    );
  }
}

/// Estado de capacidade (`SUPPORTED`, `PARTIAL`, `UNSUPPORTED` com motivo).
class CapabilityChip extends StatelessWidget {
  const CapabilityChip(this.label, this.status, {super.key});

  final String label;
  final Map<String, dynamic>? status;

  @override
  Widget build(BuildContext context) {
    final l = HostLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;
    final value = status?['status'] as String? ?? 'UNSUPPORTED';
    final reason = status?['reason'] as String?;
    final (icon, color) = switch (value) {
      'SUPPORTED' => (Icons.check_circle, Colors.green.shade700),
      'PARTIAL' => (Icons.change_circle_outlined, scheme.tertiary),
      _ => (Icons.block, scheme.error),
    };
    final entry = reasonEntry(reason, Localizations.localeOf(context).languageCode);
    return Tooltip(
      message: entry == null ? l.capabilityStatus(value) : '${entry.code}: ${entry.message}',
      child: Chip(
        avatar: Icon(icon, color: color, size: 18),
        label: Text('$label · ${l.capabilityStatus(value)}'),
        visualDensity: VisualDensity.compact,
      ),
    );
  }
}

enum BadgeTone { positive, warning, danger, info, neutral }

/// Selo de estado: cor pelo significado, nunca só pela cor (o texto diz o estado).
class StatusBadge extends StatelessWidget {
  const StatusBadge(this.label, {super.key, this.tone = BadgeTone.neutral, this.icon});

  final String label;
  final BadgeTone tone;
  final IconData? icon;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final dark = Theme.of(context).brightness == Brightness.dark;
    final (background, foreground) = switch (tone) {
      BadgeTone.positive =>
        dark ? (Colors.green.shade900, Colors.green.shade100) : (Colors.green.shade50, Colors.green.shade900),
      BadgeTone.warning =>
        dark ? (Colors.amber.shade900, Colors.amber.shade50) : (Colors.amber.shade100, Colors.brown.shade900),
      BadgeTone.danger => (scheme.errorContainer, scheme.onErrorContainer),
      BadgeTone.info => (scheme.primaryContainer, scheme.onPrimaryContainer),
      BadgeTone.neutral => (scheme.surfaceContainerHighest, scheme.onSurfaceVariant),
    };
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
      decoration: BoxDecoration(
        color: background,
        borderRadius: BorderRadius.circular(999),
        border: Border.all(color: foreground.withValues(alpha: 0.25)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          if (icon != null) ...[Icon(icon, size: 14, color: foreground), const SizedBox(width: 4)],
          Text(
            label,
            style: Theme.of(context).textTheme.labelMedium?.copyWith(color: foreground, fontWeight: FontWeight.w600),
          ),
        ],
      ),
    );
  }
}

/// Os modos de um endpoint (`mode` e `extra_modes`, T-255), o padrão primeiro.
String endpointModes(HostLocalizations l, Map<String, dynamic> endpoint) =>
    [endpoint['mode'], ...?(endpoint['extra_modes'] as List?)].map((m) => l.modeName('$m')).join(' + ');

String agentErrorText(BuildContext context, Object error) {
  final l = HostLocalizations.of(context);
  if (error is AgentError) {
    if (error.agentMissing) {
      return l.errorAgentMissing;
    }
    if (error.accessDenied) {
      return l.errorAccessDenied;
    }
    return error.message;
  }
  return error.toString();
}

class ErrorBanner extends StatelessWidget {
  const ErrorBanner(this.error, {super.key});

  final Object error;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Semantics(
      liveRegion: true,
      child: Card(
        color: scheme.errorContainer,
        child: ListTile(
          leading: Icon(Icons.error_outline, color: scheme.onErrorContainer),
          title: Text(agentErrorText(context, error), style: TextStyle(color: scheme.onErrorContainer)),
        ),
      ),
    );
  }
}

Future<bool> confirmAction(
  BuildContext context, {
  required String title,
  required String body,
  required String action,
}) async {
  final l = HostLocalizations.of(context);
  return await showDialog<bool>(
        context: context,
        builder: (context) => AlertDialog(
          title: Text(title),
          content: Text(body),
          actions: [
            TextButton(onPressed: () => Navigator.pop(context, false), child: Text(l.cancel)),
            FilledButton(onPressed: () => Navigator.pop(context, true), child: Text(action)),
          ],
        ),
      ) ??
      false;
}

/// Segredo exibido uma única vez (senha de transporte do endpoint, ADR-023): copiar e anotar já.
/// `accountPassword` é o estado da senha da conta no servidor próprio, que entra com ela.
Future<void> showOneTimeSecret(
  BuildContext context, {
  String? fingerprint,
  String? password,
  bool systemLogin = false,
  Widget? accountPassword,
}) => showDialog<void>(
  context: context,
  barrierDismissible: false,
  builder: (context) {
    final l = HostLocalizations.of(context);
    return AlertDialog(
      title: Text(l.endpointCreated),
      content: SizedBox(
        width: 520,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              if (fingerprint != null) ...[
                Text(l.certificateFingerprint, style: Theme.of(context).textTheme.labelLarge),
                SelectableText(fingerprint, style: const TextStyle(fontFamily: 'monospace')),
                const SizedBox(height: 12),
              ],
              if (password != null) ...[
                Text(l.transportPassword, style: Theme.of(context).textTheme.labelLarge),
                Row(
                  children: [
                    Expanded(
                      child: SelectableText(password, style: const TextStyle(fontFamily: 'monospace')),
                    ),
                    IconButton(
                      tooltip: l.copy,
                      icon: const Icon(Icons.copy),
                      onPressed: () => SecretClipboard.copy(password),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                Text(l.transportPasswordOnce, style: const TextStyle(fontWeight: FontWeight.w600)),
              ],
              if (systemLogin) ...[const SizedBox(height: 12), Text(l.systemLoginCreated)],
              if (accountPassword != null) ...[
                const SizedBox(height: 12),
                Text(l.everydeskCreated),
                const SizedBox(height: 8),
                accountPassword,
              ],
            ],
          ),
        ),
      ),
      actions: [FilledButton(onPressed: () => Navigator.pop(context), child: Text(l.done))],
    );
  },
);

class BrandLogo extends StatelessWidget {
  const BrandLogo({super.key, this.height = 36});

  final double height;

  @override
  Widget build(BuildContext context) {
    final dark = Theme.of(context).brightness == Brightness.dark;
    return Image.asset(
      dark ? 'assets/brand/logo_dark.png' : 'assets/brand/logo_light.png',
      height: height,
      semanticLabel: 'EveryDesk',
      errorBuilder: (_, _, _) => const Text('EveryDesk'),
    );
  }
}
