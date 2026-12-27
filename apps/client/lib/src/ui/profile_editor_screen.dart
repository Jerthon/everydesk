import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';
import '../app/services.dart';
import '../core/models.dart';
import 'widgets/common.dart';

enum HostKind { linuxAgent, other }

/// Cadastro e edição de conexão. Edita o JSON versionado do core; a
/// validação final é sempre do core (`save_profile_json`), a daqui só antecipa erros comuns.
class ProfileEditorScreen extends StatefulWidget {
  const ProfileEditorScreen({super.key, this.profileId});

  final String? profileId;

  @override
  State<ProfileEditorScreen> createState() => _ProfileEditorScreenState();
}

class _ProfileEditorScreenState extends State<ProfileEditorScreen> {
  final _form = GlobalKey<FormState>();
  Map<String, dynamic>? _doc;
  Object? _loadError;
  bool _saving = false;
  String? _saveError;

  final _name = TextEditingController();
  final _host = TextEditingController();
  final _port = TextEditingController();
  final _account = TextEditingController();
  final _gwHost = TextEditingController();
  final _gwPort = TextEditingController();
  final _gwAccount = TextEditingController();
  final _width = TextEditingController();
  final _height = TextEditingController();

  HostKind _hostKind = HostKind.linuxAgent;
  // Os modos que o endpoint oferece, o padrão primeiro, na ordem do core; com mais de um, o app pergunta ao
  // conectar (T-255).
  List<SessionMode> _modes = [SessionMode.privateExisting];
  bool _separateAck = false;
  bool _useGateway = false;
  String _gwTransport = 'auto';
  bool _gwReuse = false;
  bool _systemLogin = false;
  String _route = 'never';
  String _network = 'auto';
  String _audioOut = 'local';
  bool _mic = false;
  bool _camera = false;
  String? _cameraDevice;
  CameraList? _cameras;
  bool _clipIn = true;
  bool _clipOut = true;
  bool _dynamic = true;
  // Fora da tela: o cliente ainda desenha a sessão numa janela só (T-110). O valor guardado passa intacto.
  bool _multimon = false;
  int _scale = 100;
  Map<String, dynamic> _certPolicy = {'kind': 'system_ca'};
  String? _accountHint;

  bool get _isNew => widget.profileId == null;

  @override
  void initState() {
    super.initState();
    unawaited(_load());
    unawaited(_loadCameras());
  }

  @override
  void dispose() {
    for (final c in [_name, _host, _port, _account, _gwHost, _gwPort, _gwAccount, _width, _height]) {
      c.dispose();
    }
    super.dispose();
  }

  Future<void> _load() async {
    final core = AppScope.read(context).core;
    try {
      final doc = _isNew ? await core.newProfile('', 'host') : await core.getProfile(widget.profileId!);
      if (!mounted) {
        return;
      }
      setState(() => _fill(doc));
    } catch (e) {
      if (mounted) {
        setState(() => _loadError = e);
      }
    }
  }

  Future<void> _loadCameras() async {
    final core = AppScope.read(context).core;
    CameraList cameras;
    try {
      cameras = await core.listCameras();
    } catch (_) {
      // Sem a lista ainda dá para pedir a primeira câmera disponível.
      cameras = const CameraList(supported: true);
    }
    if (mounted) {
      setState(() => _cameras = cameras);
    }
  }

  void _fill(Map<String, dynamic> doc) {
    _doc = doc;
    final target = doc['target'] as Map<String, dynamic>;
    _name.text = _isNew ? '' : doc['name'] as String? ?? '';
    _host.text = _isNew ? '' : target['host'] as String? ?? '';
    _port.text = '${target['port'] ?? 3389}';
    final mode = SessionMode.fromWire(target['mode'] as String?);
    if (_isNew) {
      // Host Linux com agente é o caso principal e o padrão é a sessão existente privada.
      _hostKind = HostKind.linuxAgent;
      _modes = [SessionMode.privateExisting];
    } else {
      _hostKind = mode == SessionMode.auto ? HostKind.other : HostKind.linuxAgent;
      _modes = mode == SessionMode.auto
          ? [SessionMode.privateExisting]
          : [mode, for (final m in target['extra_modes'] as List? ?? const []) SessionMode.fromWire(m as String)];
      _separateAck = _modes.any((m) => m.isSeparateSession);
    }
    _account.text = (doc['host_account'] as Map<String, dynamic>?)?['entered'] as String? ?? '';
    final gateway = doc['gateway'] as Map<String, dynamic>?;
    _useGateway = gateway != null;
    _gwHost.text = gateway?['host'] as String? ?? '';
    _gwPort.text = '${gateway?['port'] ?? 443}';
    _gwTransport = gateway?['transport'] as String? ?? 'auto';
    _gwAccount.text = (gateway?['account'] as Map<String, dynamic>?)?['entered'] as String? ?? '';
    _gwReuse = doc['gateway_reuse_host_credentials'] as bool? ?? false;
    _systemLogin = doc['system_login'] as bool? ?? false;
    _route = doc['route'] as String? ?? 'never';
    _network = doc['network_profile'] as String? ?? 'auto';
    final audio = doc['audio'] as Map<String, dynamic>;
    _audioOut = audio['output'] as String? ?? 'local';
    _mic = audio['microphone'] as bool? ?? false;
    final camera = doc['camera'] as Map<String, dynamic>?;
    _camera = camera?['enabled'] as bool? ?? false;
    _cameraDevice = camera?['device'] as String?;
    final clip = doc['clipboard'] as Map<String, dynamic>;
    _clipOut = clip['client_to_host'] as bool? ?? true;
    _clipIn = clip['host_to_client'] as bool? ?? true;
    final display = doc['display'] as Map<String, dynamic>;
    _dynamic = display['dynamic_resolution'] as bool? ?? true;
    _multimon = display['multimonitor'] as bool? ?? false;
    _scale = display['scale_percent'] as int? ?? 100;
    _width.text = display['width'] == null ? '' : '${display['width']}';
    _height.text = display['height'] == null ? '' : '${display['height']}';
    _certPolicy = Map<String, dynamic>.from(doc['cert_policy'] as Map<String, dynamic>? ?? {'kind': 'system_ca'});
  }

  Future<Map<String, dynamic>?> _identity(String text) async {
    final trimmed = text.trim();
    if (trimmed.isEmpty) {
      return null;
    }
    final info = await AppScope.read(context).core.parseIdentity(trimmed);
    return {'entered': info.entered, 'kind': info.kind};
  }

  Future<void> _checkAccount() async {
    final l = AppLocalizations.of(context);
    final text = _account.text.trim();
    if (text.isEmpty) {
      setState(() => _accountHint = null);
      return;
    }
    try {
      final info = await AppScope.read(context).core.parseIdentity(text);
      if (mounted) {
        setState(
          () => _accountHint = info.rdpDomain == null
              ? l.identityUserOnly(info.rdpUsername)
              : l.identityDomainUser(info.rdpDomain!, info.rdpUsername),
        );
      }
    } catch (e) {
      if (mounted) {
        setState(() => _accountHint = errorText(context, e));
      }
    }
  }

  Future<void> _save() async {
    final l = AppLocalizations.of(context);
    if (!(_form.currentState?.validate() ?? false)) {
      return;
    }
    final linux = _hostKind == HostKind.linuxAgent;
    if (linux && _modes.any((m) => m.isSeparateSession) && !_separateAck) {
      setState(() => _saveError = l.separateAckRequired);
      return;
    }
    setState(() {
      _saving = true;
      _saveError = null;
    });
    final core = AppScope.read(context).core;
    try {
      final doc = Map<String, dynamic>.from(_doc!);
      doc['name'] = _name.text.trim();
      doc['target'] = {
        'host': _host.text.trim(),
        'port': int.parse(_port.text.trim()),
        'mode': (linux ? _modes.first : SessionMode.auto).wire,
        if (linux && _modes.length > 1) 'extra_modes': [for (final m in _modes.skip(1)) m.wire],
      };
      doc['host_account'] = await _identity(_account.text);
      doc['system_login'] = _systemLogin;
      if (_useGateway) {
        doc['gateway'] = {
          'host': _gwHost.text.trim(),
          'port': int.parse(_gwPort.text.trim()),
          'transport': _gwTransport,
          'account': _gwReuse ? null : await _identity(_gwAccount.text),
        };
        doc['gateway_reuse_host_credentials'] = _gwReuse;
        doc['route'] = _route == 'never' ? 'gateway_always' : _route;
      } else {
        doc['gateway'] = null;
        doc['gateway_reuse_host_credentials'] = false;
        doc['route'] = 'never';
      }
      doc['network_profile'] = _network;
      doc['audio'] = {...(doc['audio'] as Map<String, dynamic>), 'output': _audioOut, 'microphone': _mic};
      doc['camera'] = {'enabled': _camera, 'device': _cameraDevice};
      doc['clipboard'] = {'client_to_host': _clipOut, 'host_to_client': _clipIn};
      doc['display'] = {
        'width': _dynamic || _width.text.trim().isEmpty ? null : int.parse(_width.text.trim()),
        'height': _dynamic || _height.text.trim().isEmpty ? null : int.parse(_height.text.trim()),
        'scale_percent': _scale,
        'multimonitor': _multimon,
        'dynamic_resolution': _dynamic,
      };
      doc['cert_policy'] = _certPolicy;
      await core.saveProfile(doc);
      if (mounted) {
        Navigator.of(context).pop(true);
      }
    } catch (e) {
      if (mounted) {
        setState(() => _saveError = errorText(context, e));
      }
    } finally {
      if (mounted) {
        setState(() => _saving = false);
      }
    }
  }

  Future<void> _pinManually() async {
    final l = AppLocalizations.of(context);
    final controller = TextEditingController();
    final value = await showDialog<String>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(l.pinManualTitle),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Text(l.pinManualBody),
            const SizedBox(height: 12),
            TextField(
              controller: controller,
              autofocus: true,
              decoration: InputDecoration(labelText: l.fingerprintSha256),
              style: const TextStyle(fontFamily: 'monospace'),
            ),
          ],
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context), child: Text(l.cancel)),
          FilledButton(onPressed: () => Navigator.pop(context, controller.text), child: Text(l.pin)),
        ],
      ),
    );
    controller.dispose();
    final hex = value?.replaceAll(RegExp('[^0-9a-fA-F]'), '').toLowerCase() ?? '';
    if (hex.isEmpty) {
      return;
    }
    if (hex.length != 64) {
      setState(() => _saveError = l.fingerprintInvalid);
      return;
    }
    setState(() => _certPolicy = {'kind': 'pinned', 'sha256': hex});
  }

  Future<void> _forget(String namespace) async {
    final l = AppLocalizations.of(context);
    try {
      await AppScope.read(context).core.forgetCredentials(widget.profileId!, namespace);
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(l.credentialsForgotten)));
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(errorText(context, e))));
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    return Scaffold(
      appBar: AppBar(
        title: Text(_isNew ? l.newConnection : l.editConnection),
        actions: [
          Padding(
            padding: const EdgeInsets.only(right: 12),
            child: FilledButton.icon(
              onPressed: _doc == null || _saving ? null : _save,
              icon: _saving
                  ? const SizedBox.square(dimension: 16, child: CircularProgressIndicator(strokeWidth: 2))
                  : const Icon(Icons.save_outlined),
              label: Text(l.save),
            ),
          ),
        ],
      ),
      body: _loadError != null
          ? Padding(
              padding: const EdgeInsets.all(16),
              child: ReasonCard(code: null, detail: _loadError.toString()),
            )
          : _doc == null
          ? Center(child: CircularProgressIndicator(semanticsLabel: l.loading))
          : CallbackShortcuts(
              bindings: {const SingleActivator(LogicalKeyboardKey.keyS, control: true): _save},
              child: Form(
                key: _form,
                child: FocusTraversalGroup(child: _formBody(l)),
              ),
            ),
    );
  }

  Widget _section(String title, List<Widget> children) => Padding(
    padding: const EdgeInsets.only(bottom: 24),
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Semantics(header: true, child: Text(title, style: Theme.of(context).textTheme.titleMedium)),
        const SizedBox(height: 12),
        ...children,
      ],
    ),
  );

  String? _required(String? v, AppLocalizations l) => (v == null || v.trim().isEmpty) ? l.fieldRequired : null;

  String? _portValidator(String? v, AppLocalizations l) {
    final n = int.tryParse(v?.trim() ?? '');
    return (n == null || n < 1 || n > 65535) ? l.portInvalid : null;
  }

  Widget _formBody(AppLocalizations l) {
    const gap = SizedBox(height: 12);
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 760),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                _section(l.sectionDestination, [
                  TextFormField(
                    controller: _name,
                    decoration: InputDecoration(labelText: l.profileName),
                    validator: (v) => _required(v, l),
                    textInputAction: TextInputAction.next,
                  ),
                  gap,
                  Row(
                    children: [
                      Expanded(
                        flex: 3,
                        child: TextFormField(
                          controller: _host,
                          decoration: InputDecoration(labelText: l.hostAddress, helperText: l.hostAddressHelp),
                          validator: (v) => _required(v, l),
                          keyboardType: TextInputType.url,
                        ),
                      ),
                      const SizedBox(width: 12),
                      Expanded(
                        child: TextFormField(
                          controller: _port,
                          decoration: InputDecoration(labelText: l.port),
                          validator: (v) => _portValidator(v, l),
                          keyboardType: TextInputType.number,
                          inputFormatters: [FilteringTextInputFormatter.digitsOnly],
                        ),
                      ),
                    ],
                  ),
                  gap,
                  Text(l.hostKind),
                  const SizedBox(height: 8),
                  SegmentedButton<HostKind>(
                    segments: [
                      ButtonSegment(
                        value: HostKind.linuxAgent,
                        label: Text(l.hostKindLinux),
                        icon: const Icon(Icons.shield_outlined),
                      ),
                      ButtonSegment(
                        value: HostKind.other,
                        label: Text(l.hostKindOther),
                        icon: const Icon(Icons.desktop_windows_outlined),
                      ),
                    ],
                    selected: {_hostKind},
                    onSelectionChanged: (s) => setState(() => _hostKind = s.first),
                  ),
                  if (_hostKind == HostKind.linuxAgent) ...[
                    gap,
                    InputDecorator(
                      decoration: InputDecoration(
                        labelText: l.sessionModes,
                        helperText: l.sessionModesHelp,
                        helperMaxLines: 3,
                      ),
                      child: Wrap(
                        spacing: 8,
                        runSpacing: 4,
                        children: [
                          for (final m in [
                            SessionMode.privateExisting,
                            SessionMode.sharedAssistance,
                            SessionMode.remoteLogin,
                            SessionMode.virtualHeadless,
                          ])
                            FilterChip(
                              label: Text(l.modeName(m.wire)),
                              selected: _modes.contains(m),
                              // O perfil sempre fica com um modo ao menos.
                              onSelected: (on) => setState(() {
                                if (on) {
                                  _modes = [..._modes, m]..sort((a, b) => a.index.compareTo(b.index));
                                } else if (_modes.length > 1) {
                                  _modes = [..._modes]..remove(m);
                                }
                                _separateAck = false;
                              }),
                            ),
                        ],
                      ),
                    ),
                    for (final m in _modes)
                      if (m != SessionMode.privateExisting) ...[gap, ModeWarning(mode: m)],
                    if (_modes.any((m) => m.isSeparateSession))
                      CheckboxListTile(
                        value: _separateAck,
                        onChanged: (v) => setState(() => _separateAck = v ?? false),
                        title: Text(l.separateAck),
                        controlAffinity: ListTileControlAffinity.leading,
                      ),
                  ],
                ]),
                _section(l.sectionIdentity, [
                  Focus(
                    onFocusChange: (focused) {
                      if (!focused) {
                        unawaited(_checkAccount());
                      }
                    },
                    child: TextFormField(
                      controller: _account,
                      decoration: InputDecoration(
                        labelText: l.hostAccount,
                        helperText: _accountHint ?? l.hostAccountHelp,
                      ),
                    ),
                  ),
                  SwitchListTile(
                    contentPadding: EdgeInsets.zero,
                    value: _systemLogin,
                    onChanged: (v) => setState(() => _systemLogin = v),
                    title: Text(l.systemLogin),
                    subtitle: Text(l.systemLoginHelp),
                  ),
                  gap,
                  Text(l.passwordInVaultNote, style: Theme.of(context).textTheme.bodySmall),
                  if (!_isNew)
                    Align(
                      alignment: Alignment.centerLeft,
                      child: TextButton.icon(
                        onPressed: () => _forget('host'),
                        icon: const Icon(Icons.key_off_outlined),
                        label: Text(l.forgetHostPassword),
                      ),
                    ),
                ]),
                _section(l.sectionGateway, [
                  SwitchListTile(
                    value: _useGateway,
                    onChanged: (v) => setState(() => _useGateway = v),
                    title: Text(l.useGateway),
                    subtitle: Text(l.useGatewayHelp),
                  ),
                  if (_useGateway) ...[
                    Row(
                      children: [
                        Expanded(
                          flex: 3,
                          child: TextFormField(
                            controller: _gwHost,
                            decoration: InputDecoration(labelText: l.gatewayHost),
                            validator: (v) => _useGateway ? _required(v, l) : null,
                          ),
                        ),
                        const SizedBox(width: 12),
                        Expanded(
                          child: TextFormField(
                            controller: _gwPort,
                            decoration: InputDecoration(labelText: l.port),
                            validator: (v) => _useGateway ? _portValidator(v, l) : null,
                            inputFormatters: [FilteringTextInputFormatter.digitsOnly],
                          ),
                        ),
                      ],
                    ),
                    gap,
                    DropdownButtonFormField<String>(
                      isExpanded: true,
                      initialValue: _gwTransport,
                      decoration: InputDecoration(labelText: l.gatewayTransport),
                      items: [
                        for (final t in ['auto', 'http', 'websocket'])
                          DropdownMenuItem(value: t, child: Text(l.gatewayTransportName(t))),
                      ],
                      onChanged: (v) => setState(() => _gwTransport = v ?? 'auto'),
                    ),
                    gap,
                    DropdownButtonFormField<String>(
                      isExpanded: true,
                      initialValue: _route == 'never' ? 'gateway_always' : _route,
                      decoration: InputDecoration(labelText: l.routePreference),
                      items: [
                        for (final r in ['gateway_always', 'external_only'])
                          DropdownMenuItem(value: r, child: Text(l.routeName(r))),
                      ],
                      onChanged: (v) => setState(() => _route = v ?? 'gateway_always'),
                    ),
                    SwitchListTile(
                      value: _gwReuse,
                      onChanged: (v) => setState(() => _gwReuse = v),
                      title: Text(l.gatewayReuse),
                      subtitle: Text(l.gatewayReuseHelp),
                    ),
                    if (!_gwReuse)
                      TextFormField(
                        controller: _gwAccount,
                        decoration: InputDecoration(labelText: l.gatewayAccount, helperText: l.gatewayAccountHelp),
                      ),
                    if (!_isNew)
                      Align(
                        alignment: Alignment.centerLeft,
                        child: TextButton.icon(
                          onPressed: () => _forget('gateway'),
                          icon: const Icon(Icons.key_off_outlined),
                          label: Text(l.forgetGatewayPassword),
                        ),
                      ),
                  ],
                ]),
                _section(l.sectionCertificate, [
                  ListTile(
                    leading: const Icon(Icons.verified_user_outlined),
                    title: Text(l.certPolicyName(_certPolicy['kind'] as String? ?? 'system_ca')),
                    subtitle: _certPolicy['kind'] == 'pinned'
                        ? FingerprintText(_certPolicy['sha256'] as String? ?? '')
                        : Text(l.certPolicyHelp),
                  ),
                  Wrap(
                    spacing: 8,
                    children: [
                      OutlinedButton.icon(
                        onPressed: _pinManually,
                        icon: const Icon(Icons.push_pin_outlined),
                        label: Text(l.pinManualTitle),
                      ),
                      if (_certPolicy['kind'] == 'pinned')
                        TextButton(
                          onPressed: () => setState(() => _certPolicy = {'kind': 'system_ca'}),
                          child: Text(l.unpin),
                        ),
                    ],
                  ),
                ]),
                _section(l.sectionQuality, [
                  DropdownButtonFormField<String>(
                    isExpanded: true,
                    initialValue: _network,
                    decoration: InputDecoration(labelText: l.networkProfile),
                    items: [
                      for (final n in ['auto', 'crisp_text', 'data_saver', 'smooth_video', 'low_latency'])
                        DropdownMenuItem(value: n, child: Text(l.networkProfileName(n))),
                    ],
                    onChanged: (v) => setState(() => _network = v ?? 'auto'),
                  ),
                  SwitchListTile(
                    value: _dynamic,
                    onChanged: (v) => setState(() => _dynamic = v),
                    title: Text(l.dynamicResolution),
                  ),
                  if (!_dynamic)
                    Row(
                      children: [
                        Expanded(
                          child: TextFormField(
                            controller: _width,
                            decoration: InputDecoration(labelText: l.width),
                            inputFormatters: [FilteringTextInputFormatter.digitsOnly],
                          ),
                        ),
                        const SizedBox(width: 12),
                        Expanded(
                          child: TextFormField(
                            controller: _height,
                            decoration: InputDecoration(labelText: l.height),
                            inputFormatters: [FilteringTextInputFormatter.digitsOnly],
                          ),
                        ),
                      ],
                    ),
                  ListTile(
                    title: Text(l.scale),
                    trailing: DropdownButton<int>(
                      value: _scale,
                      items: [
                        for (final s in [100, 125, 150, 175, 200, 250, 300])
                          DropdownMenuItem(value: s, child: Text('$s%')),
                      ],
                      onChanged: (v) => setState(() => _scale = v ?? 100),
                    ),
                  ),
                ]),
                _section(l.sectionAudio, [
                  DropdownButtonFormField<String>(
                    isExpanded: true,
                    initialValue: _audioOut,
                    decoration: InputDecoration(labelText: l.audioOutput),
                    items: [
                      for (final o in ['local', 'remote', 'off'])
                        DropdownMenuItem(value: o, child: Text(l.audioOutputName(o))),
                    ],
                    onChanged: (v) => setState(() => _audioOut = v ?? 'local'),
                  ),
                  SwitchListTile(
                    value: _mic,
                    onChanged: (v) => setState(() => _mic = v),
                    title: Text(l.microphone),
                    subtitle: Text(l.microphoneHelp),
                  ),
                  ..._cameraTiles(l),
                ]),
                _section(l.sectionClipboard, [
                  SwitchListTile(
                    value: _clipOut,
                    onChanged: (v) => setState(() => _clipOut = v),
                    title: Text(l.clipboardToHost),
                  ),
                  SwitchListTile(
                    value: _clipIn,
                    onChanged: (v) => setState(() => _clipIn = v),
                    title: Text(l.clipboardFromHost),
                  ),
                  Text(l.clipboardPolicyNote, style: Theme.of(context).textTheme.bodySmall),
                ]),
                if (_saveError != null) ReasonCard(code: null, fallbackMessage: _saveError),
              ],
            ),
          ),
        ),
      ],
    );
  }

  List<Widget> _cameraTiles(AppLocalizations l) {
    final cameras = _cameras;
    final supported = cameras?.supported ?? true;
    final known = cameras?.cameras ?? const <CameraInfo>[];
    final missing = _cameraDevice != null && !known.any((c) => c.id == _cameraDevice);
    return [
      SwitchListTile(
        key: const Key('profile-camera'),
        value: _camera && supported,
        onChanged: supported ? (v) => setState(() => _camera = v) : null,
        title: Text(l.camera),
        subtitle: Text(supported ? l.cameraHelp : l.cameraUnsupported),
      ),
      // Só depois da lista: o valor salvo precisa estar entre as opções.
      if (_camera && supported && cameras != null)
        DropdownButtonFormField<String>(
          key: const Key('profile-camera-device'),
          isExpanded: true,
          initialValue: _cameraDevice ?? '',
          decoration: InputDecoration(labelText: l.cameraDevice),
          items: [
            DropdownMenuItem(value: '', child: Text(l.cameraAutomatic)),
            for (final c in known)
              DropdownMenuItem(
                value: c.id,
                child: Text(c.name, overflow: TextOverflow.ellipsis),
              ),
            if (missing) DropdownMenuItem(value: _cameraDevice, child: Text(l.cameraMissing)),
          ],
          onChanged: (v) => setState(() => _cameraDevice = v == null || v.isEmpty ? null : v),
        ),
    ];
  }
}
