import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:xterm/xterm.dart';

import '../../l10n/app_localizations.dart';
import '../app/services.dart';
import '../core/events.dart';
import '../core/models.dart';
import '../core/ssh_service.dart';
import 'widgets/common.dart';

/// Terminal SSH e SFTP com credenciais e política independentes do RDP.
/// A chave do host é decidida no núcleo: troca é recusa (ED-SSH-001) e chave desconhecida só é
/// perguntada quando a política permite confiar no primeiro acesso (senão, ED-SSH-002).
class SshScreen extends StatefulWidget {
  const SshScreen({super.key, this.service});

  final SshService? service;

  @override
  State<SshScreen> createState() => _SshScreenState();
}

class _TerminalSink implements Sink<String> {
  _TerminalSink(this.terminal);

  final Terminal terminal;

  @override
  void add(String data) => terminal.write(data);

  @override
  void close() {}
}

class _SshScreenState extends State<SshScreen> {
  SshService? _service;
  StreamSubscription<SshEvent>? _subscription;
  List<SshProfileData> _profiles = const [];
  SshProfileData? _selected;
  int? _terminalId;
  bool _connected = false;
  Terminal? _terminal;
  ByteConversionSink? _decoder;
  EdError? _error;
  String? _notice;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (_service == null) {
      _service = widget.service ?? AppScope.read(context).ssh;
      _subscription = _service?.events.listen(_onEvent);
      unawaited(_reload());
    }
  }

  @override
  void dispose() {
    unawaited(_subscription?.cancel());
    final id = _terminalId;
    if (id != null) {
      unawaited(_service?.close(id));
    }
    super.dispose();
  }

  Future<void> _guard(Future<void> Function() action) async {
    try {
      await action();
    } on EdError catch (e) {
      if (mounted) {
        setState(() => _error = e);
      }
    }
  }

  Future<void> _reload() => _guard(() async {
    final profiles = await _service!.listProfiles();
    if (mounted) {
      setState(() {
        _profiles = profiles;
        _selected = profiles.where((p) => p.id == _selected?.id).firstOrNull ?? profiles.firstOrNull;
      });
    }
  });

  void _onEvent(SshEvent event) {
    if (!mounted) {
      return;
    }
    switch (event) {
      case SshHostKeyRequested():
        unawaited(_askHostKey(event));
      case SshPasswordRequested():
        unawaited(_askPassword(event));
      case SshTerminalEvent(:final terminalId) when terminalId != _terminalId:
        return;
      case SshConnected():
        setState(() => _connected = true);
      case SshOutput(:final data):
        _decoder?.add(data);
      case SshExited(:final status):
        setState(() => _notice = AppLocalizations.of(context).sshExited('${status ?? '-'}'));
      case SshClosed(:final code, :final message):
        setState(() {
          _connected = false;
          _terminalId = null;
          if (code != null) {
            _error = EdError(message ?? '', code: code);
          }
        });
      case SshHostKeyRejected(:final code, :final algorithm, :final fingerprint):
        setState(() => _error = EdError('$algorithm $fingerprint', code: code));
      case SshHostKeyPinned(:final fingerprint):
        setState(() => _notice = AppLocalizations.of(context).sshHostKeyPinned(fingerprint));
      case SshWarning(:final code, :final message):
        setState(() => _error = EdError(message, code: code));
      default:
        return;
    }
  }

  Future<void> _askHostKey(SshHostKeyRequested request) async {
    final l = AppLocalizations.of(context);
    final accept = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (context) => AlertDialog(
        icon: const Icon(Icons.gpp_maybe_outlined, size: 40),
        title: Text(l.sshHostKeyTitle),
        content: SizedBox(
          width: 520,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(l.sshHostKeyBody('${request.host}:${request.port}')),
              const SizedBox(height: 12),
              Text(request.algorithm, style: Theme.of(context).textTheme.labelLarge),
              FingerprintText(request.fingerprint),
              const SizedBox(height: 12),
              Text(l.sshHostKeyCompare, style: const TextStyle(fontWeight: FontWeight.w600)),
            ],
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context, false), child: Text(l.doNotTrust)),
          FilledButton(onPressed: () => Navigator.pop(context, true), child: Text(l.trustAndPin)),
        ],
      ),
    );
    await _guard(() => _service!.answerHostKey(request.promptId, accept ?? false));
  }

  Future<void> _askPassword(SshPasswordRequested request) async {
    final result = await showDialog<(String, bool)>(
      context: context,
      barrierDismissible: false,
      builder: (_) => _PasswordDialog(request: request),
    );
    await _guard(() => _service!.answerPassword(request.promptId, result?.$1, remember: result?.$2 ?? false));
  }

  Future<void> _connect() => _guard(() async {
    final profile = _selected;
    if (profile == null) {
      return;
    }
    final terminal = Terminal(maxLines: 10000);
    setState(() {
      _error = null;
      _notice = null;
      _terminal = terminal;
      _decoder = const Utf8Decoder(allowMalformed: true).startChunkedConversion(_TerminalSink(terminal));
    });
    final id = await _service!.connect(profile.id, cols: terminal.viewWidth, rows: terminal.viewHeight);
    terminal.onOutput = (data) => _service!.write(id, utf8.encode(data));
    terminal.onResize = (cols, rows, _, _) => _service!.resize(id, cols, rows);
    setState(() => _terminalId = id);
  });

  Future<void> _disconnect() async {
    final id = _terminalId;
    if (id != null) {
      await _guard(() => _service!.close(id));
    }
  }

  Future<void> _editProfile([SshProfileData? profile]) async {
    final doc = await showDialog<Map<String, dynamic>>(
      context: context,
      builder: (_) => _ProfileDialog(service: _service!, profile: profile),
    );
    if (doc != null) {
      await _guard(() async {
        await _service!.saveProfile(doc);
        await _reload();
      });
    }
  }

  Future<void> _credentials(SshProfileData profile) async {
    await showDialog<void>(
      context: context,
      builder: (_) => _CredentialsDialog(service: _service!, profile: profile),
    );
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final service = _service;
    // No celular, lado a lado, a lista de perfis deixava poucas colunas ao terminal: ela ocupa a tela até haver
    // sessão e, com a sessão, vira menu lateral. À direita, porque o menu à esquerda toma o lugar do voltar na barra.
    final compact = isMobilePlatform || MediaQuery.sizeOf(context).width < 720;
    final session = _terminalId != null;
    final menu = service != null && compact && session;
    return Scaffold(
      appBar: AppBar(
        title: Text(l.sshTitle),
        actions: [
          if (session)
            IconButton(tooltip: l.disconnect, icon: const Icon(Icons.power_settings_new), onPressed: _disconnect),
          if (menu) const EndDrawerButton(),
        ],
      ),
      endDrawer: menu ? Drawer(child: SafeArea(child: _profilesPanel(l))) : null,
      body: switch (service) {
        null => Center(child: Text(l.sshUnavailableBody)),
        _ when !compact => Row(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            SizedBox(width: 320, child: _profilesPanel(l)),
            const VerticalDivider(width: 1),
            Expanded(child: _terminalPanel(l)),
          ],
        ),
        _ when session => _terminalPanel(l),
        _ => _profilesPanel(l, messages: true),
      },
    );
  }

  /// Falha e aviso da última sessão; sem terminal na tela, aparecem sobre a lista de perfis.
  List<Widget> _messages(AppLocalizations l) => [
    if (_error case final error?)
      Padding(
        padding: const EdgeInsets.all(8),
        child: ReasonCard(
          code: error.code,
          fallbackMessage: error.message,
          detail: error.message,
          actions: [TextButton(onPressed: () => setState(() => _error = null), child: Text(l.close))],
        ),
      ),
    if (_notice case final notice?) Padding(padding: const EdgeInsets.all(8), child: Text(notice)),
  ];

  Widget _profilesPanel(AppLocalizations l, {bool messages = false}) => ListView(
    padding: const EdgeInsets.all(12),
    children: [
      if (messages) ..._messages(l),
      Text(l.sshCredentialsNote, style: Theme.of(context).textTheme.bodySmall),
      const SizedBox(height: 8),
      for (final p in _profiles)
        Card(
          child: ListTile(
            selected: p.id == _selected?.id,
            title: Text(p.name),
            subtitle: Text('${p.username}@${p.host}:${p.port}'),
            onTap: () => setState(() => _selected = p),
            trailing: PopupMenuButton<String>(
              tooltip: l.moreActions,
              onSelected: (v) => switch (v) {
                'edit' => _editProfile(p),
                'credentials' => _credentials(p),
                'delete' => _guard(() async {
                  await _service!.deleteProfile(p.id);
                  await _reload();
                }),
                _ => null,
              },
              itemBuilder: (_) => [
                PopupMenuItem(value: 'edit', child: Text(l.edit)),
                PopupMenuItem(value: 'credentials', child: Text(l.sshCredentials)),
                PopupMenuItem(value: 'delete', child: Text(l.delete)),
              ],
            ),
          ),
        ),
      const SizedBox(height: 8),
      OutlinedButton.icon(onPressed: () => _editProfile(), icon: const Icon(Icons.add), label: Text(l.sshNewProfile)),
      const SizedBox(height: 8),
      FilledButton.icon(
        onPressed: _selected == null || _terminalId != null ? null : _connect,
        icon: const Icon(Icons.terminal),
        label: Text(l.connect),
      ),
    ],
  );

  Widget _terminalPanel(AppLocalizations l) {
    final terminal = _terminal;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        ..._messages(l),
        Expanded(
          child: terminal == null
              ? Center(child: Text(l.sshPickProfile))
              : Semantics(
                  label: l.sshTerminalLabel,
                  child: TerminalView(terminal, autofocus: true, readOnly: !_connected),
                ),
        ),
        if (_connected && _terminalId != null) _SftpPanel(service: _service!, terminalId: _terminalId!),
      ],
    );
  }
}

class _PasswordDialog extends StatefulWidget {
  const _PasswordDialog({required this.request});

  final SshPasswordRequested request;

  @override
  State<_PasswordDialog> createState() => _PasswordDialogState();
}

class _PasswordDialogState extends State<_PasswordDialog> {
  final _password = TextEditingController();
  bool _remember = false;

  @override
  void dispose() {
    _password
      ..clear()
      ..dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    return AlertDialog(
      title: Text(l.sshPasswordTitle(widget.request.profileName)),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (widget.request.reason == 'rejected') Text(l.sshPasswordRejected),
          if (widget.request.reason == 'vault_unavailable') const ReasonCard(code: 'ED-VLT-001'),
          TextField(
            controller: _password,
            autofocus: true,
            obscureText: true,
            enableSuggestions: false,
            autocorrect: false,
            decoration: InputDecoration(labelText: l.password),
            onSubmitted: (_) => Navigator.pop(context, (_password.text, _remember)),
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
      actions: [
        TextButton(onPressed: () => Navigator.pop(context), child: Text(l.cancel)),
        FilledButton(
          onPressed: () => Navigator.pop(context, (_password.text, _remember)),
          child: Text(l.continueAction),
        ),
      ],
    );
  }
}

class _ProfileDialog extends StatefulWidget {
  const _ProfileDialog({required this.service, this.profile});

  final SshService service;
  final SshProfileData? profile;

  @override
  State<_ProfileDialog> createState() => _ProfileDialogState();
}

class _ProfileDialogState extends State<_ProfileDialog> {
  late final _name = TextEditingController(text: widget.profile?.name ?? '');
  late final _host = TextEditingController(text: widget.profile?.host ?? '');
  late final _port = TextEditingController(text: '${widget.profile?.port ?? 22}');
  late final _user = TextEditingController(text: widget.profile?.username ?? '');
  late String _auth = widget.profile?.auth ?? 'password';

  @override
  void dispose() {
    for (final c in [_name, _host, _port, _user]) {
      c.dispose();
    }
    super.dispose();
  }

  Future<void> _save() async {
    final base =
        widget.profile?.json ??
        await widget.service.newProfile(_name.text.trim(), _host.text.trim(), _user.text.trim(), _auth);
    final doc = Map<String, dynamic>.from(base)
      ..['name'] = _name.text.trim()
      ..['host'] = _host.text.trim()
      ..['port'] = int.tryParse(_port.text.trim()) ?? 22
      ..['username'] = _user.text.trim()
      ..['auth'] = _auth;
    if (mounted) {
      Navigator.pop(context, doc);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    return AlertDialog(
      title: Text(widget.profile == null ? l.sshNewProfile : l.edit),
      content: SizedBox(
        width: 440,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            TextField(
              controller: _name,
              decoration: InputDecoration(labelText: l.profileName),
            ),
            const SizedBox(height: 8),
            Row(
              children: [
                Expanded(
                  flex: 3,
                  child: TextField(
                    controller: _host,
                    decoration: InputDecoration(labelText: l.hostAddress),
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: TextField(
                    controller: _port,
                    decoration: InputDecoration(labelText: l.port),
                    inputFormatters: [FilteringTextInputFormatter.digitsOnly],
                  ),
                ),
              ],
            ),
            const SizedBox(height: 8),
            TextField(
              controller: _user,
              decoration: InputDecoration(labelText: l.sshUser),
            ),
            const SizedBox(height: 8),
            SegmentedButton<String>(
              segments: [
                ButtonSegment(value: 'password', label: Text(l.password)),
                ButtonSegment(value: 'private_key', label: Text(l.sshPrivateKey)),
              ],
              selected: {_auth},
              onSelectionChanged: (s) => setState(() => _auth = s.first),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context), child: Text(l.cancel)),
        FilledButton(onPressed: _save, child: Text(l.save)),
      ],
    );
  }
}

/// Senha ou chave privada no cofre do sistema (namespace `ssh`); a chave privada nunca sai de lá.
class _CredentialsDialog extends StatefulWidget {
  const _CredentialsDialog({required this.service, required this.profile});

  final SshService service;
  final SshProfileData profile;

  @override
  State<_CredentialsDialog> createState() => _CredentialsDialogState();
}

class _CredentialsDialogState extends State<_CredentialsDialog> {
  final _secret = TextEditingController();
  final _passphrase = TextEditingController();
  String? _publicKey;
  EdError? _error;

  @override
  void dispose() {
    _secret
      ..clear()
      ..dispose();
    _passphrase
      ..clear()
      ..dispose();
    super.dispose();
  }

  Future<void> _run(Future<void> Function() action) async {
    try {
      await action();
    } on EdError catch (e) {
      // O cofre do sistema pode demorar (pedido de desbloqueio) e o diálogo ser fechado antes da resposta.
      if (mounted) {
        setState(() => _error = e);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final byKey = widget.profile.auth == 'private_key';
    return AlertDialog(
      title: Text(l.sshCredentials),
      content: SizedBox(
        width: 520,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              TextField(
                controller: _secret,
                obscureText: !byKey,
                minLines: byKey ? 4 : 1,
                maxLines: byKey ? 8 : 1,
                enableSuggestions: false,
                autocorrect: false,
                decoration: InputDecoration(labelText: byKey ? l.sshPrivateKeyPem : l.password),
              ),
              if (byKey) ...[
                const SizedBox(height: 8),
                TextField(
                  controller: _passphrase,
                  obscureText: true,
                  decoration: InputDecoration(labelText: l.sshPassphrase),
                ),
              ],
              if (_publicKey != null) ...[
                const SizedBox(height: 12),
                Text(l.sshPublicKey, style: Theme.of(context).textTheme.labelLarge),
                SelectableText(_publicKey!, style: const TextStyle(fontFamily: 'monospace', fontSize: 12)),
                Align(
                  alignment: Alignment.centerLeft,
                  child: TextButton.icon(
                    onPressed: () => Clipboard.setData(ClipboardData(text: _publicKey!)),
                    icon: const Icon(Icons.copy),
                    label: Text(l.copy),
                  ),
                ),
              ],
              if (_error != null) ReasonCard(code: _error!.code, fallbackMessage: _error!.message),
            ],
          ),
        ),
      ),
      actions: [
        if (byKey)
          TextButton(
            onPressed: () => _run(() async {
              final key = await widget.service.generateKey(widget.profile.id);
              if (mounted) {
                setState(() => _publicKey = key);
              }
            }),
            child: Text(l.sshGenerateKey),
          ),
        TextButton(onPressed: () => Navigator.pop(context), child: Text(l.close)),
        FilledButton(
          onPressed: () => _run(() async {
            if (byKey) {
              final passphrase = _passphrase.text.isEmpty ? null : _passphrase.text;
              final key = await widget.service.importKey(widget.profile.id, _secret.text, passphrase);
              if (mounted) {
                setState(() => _publicKey = key);
              }
            } else {
              await widget.service.storePassword(widget.profile.id, _secret.text);
              if (context.mounted) {
                Navigator.pop(context);
              }
            }
          }),
          child: Text(byKey ? l.sshImportKey : l.save),
        ),
      ],
    );
  }
}

/// SFTP mínimo: listar, baixar e enviar, com a política aplicada no núcleo (ED-SSH-005..008).
class _SftpPanel extends StatefulWidget {
  const _SftpPanel({required this.service, required this.terminalId});

  final SshService service;
  final int terminalId;

  @override
  State<_SftpPanel> createState() => _SftpPanelState();
}

class _SftpPanelState extends State<_SftpPanel> {
  final _path = TextEditingController(text: '.');
  final _local = TextEditingController();
  List<SftpEntry>? _entries;
  EdError? _error;
  String? _result;
  bool _busy = false;
  bool _open = false;

  @override
  void dispose() {
    _path.dispose();
    _local.dispose();
    super.dispose();
  }

  String _join(String dir, String name) => dir.endsWith('/') ? '$dir$name' : '$dir/$name';

  Future<void> _run(Future<void> Function() action) async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await action();
    } on EdError catch (e) {
      // A sessão pode cair durante a transferência e levar o painel junto.
      if (mounted) {
        setState(() => _error = e);
      }
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  Future<void> _list() => _run(() async {
    final entries = await widget.service.sftpList(widget.terminalId, _path.text.trim());
    if (mounted) {
      setState(() => _entries = entries);
    }
  });

  Future<void> _download(SftpEntry entry) => _run(() async {
    final l = AppLocalizations.of(context);
    final home = Platform.environment['HOME'] ?? '.';
    final local = _local.text.trim().isEmpty ? '$home/Downloads/${entry.name}' : _local.text.trim();
    final report = await widget.service.sftpDownload(widget.terminalId, _join(_path.text.trim(), entry.name), local);
    if (mounted) {
      setState(() => _result = l.sftpDone(report.bytes, report.sha256));
    }
  });

  Future<void> _upload() => _run(() async {
    final l = AppLocalizations.of(context);
    final local = _local.text.trim();
    final name = local.split(Platform.pathSeparator).last;
    final report = await widget.service.sftpUpload(widget.terminalId, local, _join(_path.text.trim(), name));
    if (!mounted) {
      return;
    }
    setState(() => _result = l.sftpDone(report.bytes, report.sha256));
    await _list();
  });

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    return Material(
      elevation: 2,
      child: ExpansionTile(
        initiallyExpanded: _open,
        onExpansionChanged: (v) => setState(() => _open = v),
        title: Text(l.sftpTitle),
        childrenPadding: const EdgeInsets.all(8),
        children: [
          Row(
            children: [
              Expanded(
                child: TextField(
                  controller: _path,
                  decoration: InputDecoration(labelText: l.sftpRemotePath),
                ),
              ),
              const SizedBox(width: 8),
              FilledButton(onPressed: _busy ? null : _list, child: Text(l.sftpList)),
            ],
          ),
          const SizedBox(height: 8),
          Row(
            children: [
              Expanded(
                child: TextField(
                  controller: _local,
                  decoration: InputDecoration(labelText: l.sftpLocalPath, helperText: l.sftpLocalPathHelp),
                ),
              ),
              const SizedBox(width: 8),
              OutlinedButton.icon(
                onPressed: _busy ? null : _upload,
                icon: const Icon(Icons.upload_file),
                label: Text(l.sftpUpload),
              ),
            ],
          ),
          if (_error != null) ReasonCard(code: _error!.code, fallbackMessage: _error!.message),
          if (_result != null) Text(_result!),
          SizedBox(
            height: 180,
            child: ListView(
              children: [
                for (final e in _entries ?? const <SftpEntry>[])
                  ListTile(
                    dense: true,
                    leading: Icon(e.isDir ? Icons.folder_outlined : Icons.insert_drive_file_outlined),
                    title: Text(e.name),
                    subtitle: e.size == null ? null : Text('${e.size} B'),
                    onTap: e.isDir
                        ? () {
                            _path.text = _join(_path.text.trim(), e.name);
                            unawaited(_list());
                          }
                        : null,
                    trailing: e.isDir
                        ? null
                        : IconButton(
                            tooltip: l.sftpDownload,
                            icon: const Icon(Icons.download),
                            onPressed: _busy ? null : () => _download(e),
                          ),
                  ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
