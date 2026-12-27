import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';
import '../app/services.dart';
import '../core/events.dart';
import '../core/models.dart';
import 'connect_screen.dart';
import 'widgets/common.dart';

/// Texto da UI para as categorias de erro do Control Plane (`EdError.kind`).
String cpErrorText(BuildContext context, Object error) {
  final l = AppLocalizations.of(context);
  if (error is EdError && error.code == null && error.kind != null) {
    return l.cpErrorKind(error.kind!);
  }
  return errorText(context, error);
}

/// Login OIDC por device code: mostra o código e a URL e espera a confirmação no navegador.
class CpLoginDialog extends StatefulWidget {
  const CpLoginDialog({super.key});

  static Future<bool> show(BuildContext context) async =>
      await showDialog<bool>(context: context, barrierDismissible: false, builder: (_) => const CpLoginDialog()) ??
      false;

  @override
  State<CpLoginDialog> createState() => _CpLoginDialogState();
}

class _CpLoginDialogState extends State<CpLoginDialog> {
  CpLogin? _login;
  Object? _error;
  StreamSubscription<CpLoginFinished>? _subscription;

  @override
  void initState() {
    super.initState();
    final services = AppScope.read(context);
    _subscription = services.cpLogin.listen((event) {
      if (!mounted) {
        return;
      }
      if (event.ok) {
        Navigator.of(context).pop(true);
      } else {
        setState(() => _error = EdError(event.message ?? '', kind: event.kind));
      }
    });
    unawaited(_start());
  }

  @override
  void dispose() {
    unawaited(_subscription?.cancel());
    super.dispose();
  }

  Future<void> _start() async {
    try {
      final login = await AppScope.read(context).core.cpStartLogin();
      if (mounted) {
        setState(() {
          _login = login;
          _error = null;
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() => _error = e);
      }
    }
  }

  Future<void> _cancel() async {
    await AppScope.read(context).core.cpCancelLogin();
    if (mounted) {
      Navigator.of(context).pop(false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final login = _login;
    final url = login?.verificationUri;
    return AlertDialog(
      title: Text(l.cpLoginTitle),
      content: SizedBox(
        width: 460,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            if (_error != null) ...[
              ReasonCard(
                code: _error is EdError ? (_error! as EdError).code : null,
                fallbackMessage: cpErrorText(context, _error!),
              ),
              const SizedBox(height: 12),
            ],
            if (login == null && _error == null) Center(child: CircularProgressIndicator(semanticsLabel: l.loading)),
            if (login != null) ...[
              Text(l.cpLoginStep1),
              const SizedBox(height: 8),
              Row(
                children: [
                  Expanded(
                    child: SelectableText(url!, style: const TextStyle(fontFamily: 'monospace')),
                  ),
                  IconButton(
                    tooltip: l.copy,
                    icon: const Icon(Icons.copy),
                    onPressed: () => Clipboard.setData(ClipboardData(text: url)),
                  ),
                ],
              ),
              const SizedBox(height: 12),
              Text(l.cpLoginStep2),
              const SizedBox(height: 8),
              Semantics(
                label: l.cpLoginCodeLabel,
                child: SelectableText(
                  login.userCode,
                  style: Theme.of(context).textTheme.headlineMedium
                      ?.copyWith(fontFamily: 'monospace', letterSpacing: 4),
                ),
              ),
              const SizedBox(height: 12),
              Row(
                children: [
                  const SizedBox.square(dimension: 16, child: CircularProgressIndicator(strokeWidth: 2)),
                  const SizedBox(width: 12),
                  Expanded(child: Text(l.cpLoginWaiting)),
                ],
              ),
            ],
          ],
        ),
      ),
      actions: [
        if (_error != null) TextButton(onPressed: _start, child: Text(l.retry)),
        TextButton(onPressed: _cancel, child: Text(l.cancel)),
      ],
    );
  }
}

/// Favoritos corporativos (tela 1): hosts e endpoints liberados pelo Control Plane.
class CorporateHostsSection extends StatefulWidget {
  const CorporateHostsSection({super.key});

  @override
  State<CorporateHostsSection> createState() => _CorporateHostsSectionState();
}

class _CorporateHostsSectionState extends State<CorporateHostsSection> {
  List<CpHost>? _hosts;
  Object? _error;
  bool _loading = false;
  bool _connecting = false;
  bool? _loggedIn;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    // Entrar ou sair (aqui ou em Configurações) muda o estado do CP; a lista acompanha sozinha.
    final loggedIn = AppScope.of(context).cpStatus.loggedIn;
    if (loggedIn != _loggedIn) {
      _loggedIn = loggedIn;
      unawaited(_load());
    }
  }

  Future<void> _load() async {
    final services = AppScope.read(context);
    setState(() => _loading = true);
    try {
      final hosts = await services.core.cpHosts();
      if (mounted) {
        setState(() {
          _hosts = hosts;
          _error = null;
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _hosts = null;
          _error = e;
        });
      }
      // O IdP recusou o login guardado: Configurações deixa de mostrar "Sair".
      if (e is EdError && e.kind == 'login_required') {
        await services.refreshCpStatus();
      }
    } finally {
      if (mounted) {
        setState(() => _loading = false);
      }
    }
  }

  Future<void> _login() => CpLoginDialog.show(context);

  Future<void> _connect(CpHost host, CpEndpoint endpoint) async {
    // A autorização no CP pode levar até 20 s: outro clique nesse meio pediria outra sessão ao CP e abriria
    // outra conexão com o mesmo host.
    if (_connecting) {
      return;
    }
    final services = AppScope.read(context);
    final modes = [for (final m in endpoint.allowedModes) SessionMode.fromWire(m)];
    SessionMode? mode;
    // Com a sessão no ar, Conectar volta para ela: não há modo a escolher.
    if (modes.length > 1 && services.activeCorporate(host, endpoint) == null) {
      mode = await chooseMode(context, modes);
      if (mode == null || !mounted) {
        return;
      }
    }
    setState(() => _connecting = true);
    try {
      final controller = await services.connectCorporate(host, endpoint, desktop: deviceDesktop(context), mode: mode);
      if (mounted) {
        setState(() => _connecting = false);
        await Navigator.of(context).push(MaterialPageRoute(builder: (_) => ConnectScreen(controller: controller)));
      }
    } catch (e) {
      if (!mounted) {
        return;
      }
      setState(() => _connecting = false);
      if (e is EdError && e.kind == 'login_required') {
        await services.refreshCpStatus();
        if (mounted) {
          await _login();
        }
        return;
      }
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(cpErrorText(context, e))));
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final needsLogin = _error is EdError && (_error! as EdError).kind == 'login_required';
    return Padding(
      padding: const EdgeInsets.fromLTRB(16, 0, 16, 8),
      child: Card(
        child: Padding(
          padding: const EdgeInsets.all(12),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Row(
                children: [
                  const Icon(Icons.business_outlined),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Semantics(
                      header: true,
                      child: Text(l.cpHostsTitle, style: Theme.of(context).textTheme.titleMedium),
                    ),
                  ),
                  IconButton(tooltip: l.refresh, icon: const Icon(Icons.refresh), onPressed: _loading ? null : _load),
                ],
              ),
              if ((_loading && _hosts == null) || _connecting) const LinearProgressIndicator(),
              if (needsLogin)
                ListTile(
                  leading: const Icon(Icons.login),
                  title: Text(l.cpLoginNeeded),
                  trailing: FilledButton(onPressed: _login, child: Text(l.cpLoginAction)),
                )
              else if (_error != null)
                Text(cpErrorText(context, _error!), style: TextStyle(color: Theme.of(context).colorScheme.error)),
              if (_hosts != null && _hosts!.isEmpty) Text(l.cpNoHosts),
              for (final host in _hosts ?? const <CpHost>[]) ...[
                // Liberado sem endpoint ativo (modo indisponível no host, endpoint desligado): aparece com o
                // aviso, em vez de sumir da lista.
                if (host.endpoints.isEmpty)
                  ListTile(
                    leading: _presence(context, host),
                    title: Text(host.hostname ?? host.id),
                    subtitle: Text(l.cpHostUnavailable),
                  ),
                for (final endpoint in host.endpoints)
                  ListTile(
                    leading: _presence(context, host),
                    title: Text('${host.hostname ?? host.id} · ${endpoint.localId}'),
                    subtitle: Text(
                      '${endpoint.address}:${endpoint.port} · ${endpoint.allowedModes.map(l.modeName).join(', ')}',
                    ),
                    trailing: FilledButton.icon(
                      onPressed: host.online && !_connecting ? () => _connect(host, endpoint) : null,
                      icon: const Icon(Icons.play_arrow),
                      label: Text(l.connect),
                    ),
                  ),
              ],
            ],
          ),
        ),
      ),
    );
  }

  Widget _presence(BuildContext context, CpHost host) {
    final l = AppLocalizations.of(context);
    return Icon(
      host.online ? Icons.circle : Icons.circle_outlined,
      size: 14,
      color: host.online ? Colors.green.shade700 : Theme.of(context).colorScheme.outline,
      semanticLabel: host.online ? l.online : l.offline,
    );
  }
}

/// Registro no Control Plane e sessão de login (tela 8).
class ControlPlaneSettings extends StatefulWidget {
  const ControlPlaneSettings({super.key});

  @override
  State<ControlPlaneSettings> createState() => _ControlPlaneSettingsState();
}

class _ControlPlaneSettingsState extends State<ControlPlaneSettings> {
  final _url = TextEditingController(text: 'https://');
  final _token = TextEditingController();
  final _name = TextEditingController();
  bool _busy = false;
  Object? _error;

  @override
  void dispose() {
    _url.dispose();
    _token
      ..clear()
      ..dispose();
    _name.dispose();
    super.dispose();
  }

  Future<void> _enroll() async {
    final services = AppScope.read(context);
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await services.core.cpEnroll(_url.text.trim(), _token.text.trim(), _name.text.trim());
      _token.clear();
      await services.refreshCpStatus();
    } catch (e) {
      if (mounted) {
        setState(() => _error = e);
      }
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  Future<void> _logout() async {
    final l = AppLocalizations.of(context);
    final services = AppScope.read(context);
    final messenger = ScaffoldMessenger.of(context);
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await services.core.cpLogout();
      messenger.showSnackBar(SnackBar(content: Text(l.cpLoggedOut)));
    } catch (e) {
      if (mounted) {
        setState(() => _error = e);
      }
    } finally {
      // Com ou sem erro, o botão passa a refletir o que ficou no cofre.
      await services.refreshCpStatus();
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final status = AppScope.of(context).cpStatus;
    if (status.enrolled) {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          ListTile(
            leading: const Icon(Icons.verified_outlined),
            title: Text(l.cpEnrolledAt(status.baseUrl ?? '')),
            subtitle: SelectableText(l.cpDeviceId(status.deviceId ?? '')),
          ),
          ListTile(
            leading: Icon(status.loggedIn ? Icons.account_circle_outlined : Icons.no_accounts_outlined),
            title: Text(status.loggedIn ? l.cpLoggedIn : l.cpLoginNeeded),
          ),
          Align(
            alignment: AlignmentDirectional.centerStart,
            child: status.loggedIn
                ? OutlinedButton.icon(
                    onPressed: _busy ? null : _logout,
                    icon: const Icon(Icons.logout),
                    label: Text(l.cpLogout),
                  )
                : FilledButton.icon(
                    onPressed: () => CpLoginDialog.show(context),
                    icon: const Icon(Icons.login),
                    label: Text(l.cpLoginAction),
                  ),
          ),
          if (_error != null) Text(cpErrorText(context, _error!)),
        ],
      );
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(l.cpEnrollIntro),
        const SizedBox(height: 12),
        TextField(
          controller: _url,
          keyboardType: TextInputType.url,
          decoration: InputDecoration(labelText: l.cpUrl, helperText: l.cpUrlHelp),
        ),
        const SizedBox(height: 12),
        TextField(
          controller: _token,
          obscureText: true,
          enableSuggestions: false,
          autocorrect: false,
          decoration: InputDecoration(labelText: l.cpToken, helperText: l.cpTokenHelp),
        ),
        const SizedBox(height: 12),
        TextField(
          controller: _name,
          maxLength: 64,
          decoration: InputDecoration(labelText: l.cpDeviceName, helperText: l.cpDeviceNameHelp),
        ),
        if (_error != null) ...[
          const SizedBox(height: 8),
          ReasonCard(
            code: _error is EdError ? (_error! as EdError).code : null,
            fallbackMessage: cpErrorText(context, _error!),
          ),
        ],
        Align(
          alignment: Alignment.centerRight,
          child: FilledButton.icon(
            onPressed: _busy ? null : _enroll,
            icon: const Icon(Icons.how_to_reg_outlined),
            label: Text(l.cpEnroll),
          ),
        ),
      ],
    );
  }
}
