import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';
import '../app/services.dart';
import '../core/events.dart';
import 'widgets/common.dart';

/// Responde aos pedidos do núcleo (credencial, fixação de certificado) com diálogos. Fica acima
/// das rotas para funcionar em qualquer tela; pedidos são atendidos um de cada vez, em ordem.
class PromptHandler extends StatefulWidget {
  const PromptHandler({super.key, required this.navigatorKey, required this.child});

  final GlobalKey<NavigatorState> navigatorKey;
  final Widget child;

  @override
  State<PromptHandler> createState() => _PromptHandlerState();
}

class _PromptHandlerState extends State<PromptHandler> {
  StreamSubscription<CoreEvent>? _subscription;
  Future<void> _queue = Future.value();

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _subscription ??= AppScope.read(context).prompts.listen((event) {
      _queue = _queue.then((_) => _handle(event));
    });
  }

  @override
  void dispose() {
    unawaited(_subscription?.cancel());
    super.dispose();
  }

  Future<void> _handle(CoreEvent event) async {
    final navigatorContext = widget.navigatorKey.currentContext;
    if (navigatorContext == null || !navigatorContext.mounted) {
      return;
    }
    final core = AppScope.read(context).core;
    switch (event) {
      case CredentialRequested():
        final answer = await showDialog<_CredentialAnswer>(
          context: navigatorContext,
          barrierDismissible: false,
          builder: (_) => CredentialDialog(request: event),
        );
        if (answer == null) {
          await core.cancelCredential(event.promptId);
        } else {
          await core.answerCredential(event.promptId, answer.username, answer.password, answer.remember);
        }
      case CertificatePinRequested():
        final pin = await showDialog<bool>(
          context: navigatorContext,
          barrierDismissible: false,
          builder: (_) => CertificatePinDialog(request: event),
        );
        await core.answerPin(event.promptId, pin ?? false);
      default:
        return;
    }
  }

  @override
  Widget build(BuildContext context) => widget.child;
}

class _CredentialAnswer {
  const _CredentialAnswer(this.username, this.password, this.remember);
  final String username;
  final String password;
  final bool remember;
}

class CredentialDialog extends StatefulWidget {
  const CredentialDialog({super.key, required this.request});

  final CredentialRequested request;

  @override
  State<CredentialDialog> createState() => _CredentialDialogState();
}

class _CredentialDialogState extends State<CredentialDialog> {
  late final _user = TextEditingController(text: widget.request.suggestedUsername ?? '');
  final _password = TextEditingController();
  bool _remember = false;
  bool _obscure = true;

  @override
  void dispose() {
    _user.dispose();
    // Some do campo antes do descarte; o texto ainda vive na memória do Dart até a coleta.
    _password
      ..clear()
      ..dispose();
    super.dispose();
  }

  void _submit() {
    if (_user.text.trim().isEmpty || _password.text.isEmpty) {
      return;
    }
    Navigator.pop(context, _CredentialAnswer(_user.text.trim(), _password.text, _remember));
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final gateway = widget.request.namespace == 'gateway';
    return AlertDialog(
      title: Text(gateway ? l.gatewayAccountTitle : l.hostAccountTitle),
      content: SizedBox(
        width: 420,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(l.credentialFor(widget.request.profileName)),
            if (widget.request.reason == 'vault_unavailable') ...[
              const SizedBox(height: 8),
              const ReasonCard(code: 'ED-VLT-001'),
            ],
            const SizedBox(height: 16),
            TextField(
              controller: _user,
              autofocus: _user.text.isEmpty,
              decoration: InputDecoration(labelText: gateway ? l.gatewayAccount : l.hostAccount),
              textInputAction: TextInputAction.next,
            ),
            const SizedBox(height: 12),
            TextField(
              controller: _password,
              autofocus: _user.text.isNotEmpty,
              obscureText: _obscure,
              enableSuggestions: false,
              autocorrect: false,
              decoration: InputDecoration(
                labelText: l.password,
                suffixIcon: IconButton(
                  tooltip: _obscure ? l.showPassword : l.hidePassword,
                  icon: Icon(_obscure ? Icons.visibility_outlined : Icons.visibility_off_outlined),
                  onPressed: () => setState(() => _obscure = !_obscure),
                ),
              ),
              onSubmitted: (_) => _submit(),
            ),
            if (widget.request.canRemember)
              CheckboxListTile(
                contentPadding: EdgeInsets.zero,
                value: _remember,
                onChanged: (v) => setState(() => _remember = v ?? false),
                title: Text(l.rememberInVault),
                controlAffinity: ListTileControlAffinity.leading,
              ),
          ],
        ),
      ),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context), child: Text(l.cancel)),
        FilledButton(onPressed: _submit, child: Text(l.continueAction)),
      ],
    );
  }
}

/// Fixação manual (TOFU) com a impressão para conferência fora de banda.
class CertificatePinDialog extends StatelessWidget {
  const CertificatePinDialog({super.key, required this.request});

  final CertificatePinRequested request;

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final locale = Localizations.localeOf(context).toLanguageTag();
    String date(DateTime? d) => d == null ? '—' : MaterialLocalizations.of(context).formatMediumDate(d);
    return AlertDialog(
      icon: const Icon(Icons.gpp_maybe_outlined, size: 40),
      title: Text(request.target == 'gateway' ? l.pinGatewayTitle : l.pinHostTitle),
      content: SizedBox(
        width: 520,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(l.pinExplanation(request.serverName)),
              const SizedBox(height: 16),
              Text(l.fingerprintSha256, style: Theme.of(context).textTheme.labelLarge),
              FingerprintText(request.sha256),
              const SizedBox(height: 12),
              Text('${l.certSubject}: ${request.subject}'),
              Text('${l.certIssuer}: ${request.issuer}'),
              Text('${l.certValidity}: ${date(request.notBefore)} – ${date(request.notAfter)}', key: ValueKey(locale)),
              const SizedBox(height: 12),
              Text(l.pinCompareWarning, style: const TextStyle(fontWeight: FontWeight.w600)),
            ],
          ),
        ),
      ),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context, false), child: Text(l.doNotTrust)),
        FilledButton(onPressed: () => Navigator.pop(context, true), child: Text(l.trustAndPin)),
      ],
    );
  }
}
