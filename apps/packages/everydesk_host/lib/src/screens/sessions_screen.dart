import 'dart:async';
import 'dart:io';

import 'package:flutter/foundation.dart' show listEquals;
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../../l10n/host_localizations.dart';
import '../host_state.dart';
import '../widgets.dart';
import 'status_screen.dart';

/// O endpoint que "Novo endpoint" criou. A senha da conta não vai ao agente com o endpoint: vai depois ao
/// `everydeskctl`, que a confere pelo PAM e entrega só o hash.
typedef ProvisionedEndpoint = ({Map<String, dynamic> spec, Map<String, dynamic> result, String accountPassword});

/// Tela 2 do Agent Host: sessão atual, novo login e headless (endpoints e modos).
class SessionsScreen extends StatelessWidget {
  const SessionsScreen({super.key});

  Future<void> _provision(BuildContext context) async {
    final state = HostScope.read(context);
    final created = await showDialog<ProvisionedEndpoint>(
      context: context,
      builder: (_) => HostScope(state: state, child: const ProvisionDialog()),
    );
    if (created == null || !context.mounted) {
      return;
    }
    final (:spec, :result, :accountPassword) = created;
    try {
      await state.refresh();
      final storedBefore = state.accountPassword?.stored == true;
      // O agente só aceita o hash de conta que já tem endpoint do servidor próprio: a senha vai depois.
      final passwordError = accountPassword.isEmpty ? null : await state.confirmAccountPassword(accountPassword);
      if (context.mounted) {
        await showOneTimeSecret(
          context,
          fingerprint: result['certificate_sha256'] as String?,
          password: result['transport_password'] as String?,
          systemLogin: spec['system_login'] == true,
          accountPassword: spec['backend'] == 'everydesk'
              ? HostScope(
                  state: state,
                  child: _CreatedAccountPassword(
                    confirmed: accountPassword.isNotEmpty && passwordError == null,
                    storedBefore: storedBefore,
                    error: passwordError,
                  ),
                )
              : null,
        );
      }
    } catch (e) {
      if (context.mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(agentErrorText(context, e))));
      }
    }
  }

  Future<void> _run(BuildContext context, Future<void> Function() action) async {
    try {
      await action();
      if (context.mounted) {
        await HostScope.read(context).refresh();
      }
    } catch (e) {
      if (context.mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(agentErrorText(context, e))));
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = HostLocalizations.of(context);
    final state = HostScope.of(context);
    // Habilitado sem servidor na porta, como o encoberto por outro endpoint do mesmo servidor (ED-PORT-006).
    final listening = {
      for (final d in ((state.diagnosis?['endpoints'] as List?) ?? const []).cast<Map<String, dynamic>>())
        '${d['id']}': d['listening'] == true,
    };
    bool down(Map<String, dynamic> e) => e['enabled'] == true && listening['${e['id']}'] == false;
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        SectionCard(
          title: l.sessionsTitle,
          children: [
            if (state.sessions.isEmpty) Text(l.noSessions),
            for (final s in state.sessions.cast<Map<String, dynamic>>()) _SessionTile(session: s),
          ],
        ),
        SectionCard(
          title: l.endpointsTitle,
          trailing: FilledButton.icon(
            onPressed: () => _provision(context),
            icon: const Icon(Icons.add),
            label: Text(l.newEndpoint),
          ),
          children: [
            Text(l.endpointsHelp, style: Theme.of(context).textTheme.bodySmall),
            for (final e in state.endpoints.cast<Map<String, dynamic>>())
              ListTile(
                leading: down(e) ? Icon(Icons.sensors_off, color: Theme.of(context).colorScheme.error) : null,
                title: Text('${e['id']} · ${endpointModes(l, e)}'),
                subtitle: Text(
                  [
                    '${l.backendName('${e['backend']}')} · ${e['bind']}:${e['port']}',
                    if (down(e)) l.notListening,
                  ].join(' · '),
                ),
                trailing: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Switch(
                      value: e['enabled'] == true,
                      onChanged: (v) => _run(context, () => state.api.setEndpointEnabled('${e['id']}', v)),
                    ),
                    IconButton(
                      tooltip: l.remove,
                      icon: const Icon(Icons.delete_outline),
                      onPressed: () async {
                        final ok = await confirmAction(
                          context,
                          title: l.removeEndpointTitle,
                          body: l.removeEndpointBody('${e['id']}'),
                          action: l.remove,
                        );
                        if (ok && context.mounted) {
                          await _run(context, () => state.api.removeEndpoint('${e['id']}'));
                        }
                      },
                    ),
                  ],
                ),
              ),
          ],
        ),
        const _DeviceCard(),
      ],
    );
  }
}

BadgeTone _privacyTone(String privacy) => switch (privacy) {
  'PRIVATE_ACTIVE' || 'LOCKED_DISCONNECTED' => BadgeTone.positive,
  'SHARED_EXPLICIT' || 'PREPARING' || 'LOCAL_RECLAIM' => BadgeTone.warning,
  'ERROR_FAIL_CLOSED' => BadgeTone.danger,
  _ => BadgeTone.neutral,
};

BadgeTone _handoffTone(String handoff) => switch (handoff) {
  'PRIVATE_REMOTE_ACTIVE' => BadgeTone.info,
  'SHARED_ASSISTANCE' || 'PREPARE_HANDOFF' || 'LOCAL_RECLAIM' => BadgeTone.warning,
  'FAIL_CLOSED' => BadgeTone.danger,
  'LOCAL_ACTIVE' => BadgeTone.positive,
  _ => BadgeTone.neutral,
};

IconData _privacyIcon(String privacy) => switch (privacy) {
  'PRIVATE_ACTIVE' || 'LOCKED_DISCONNECTED' => Icons.lock_outline,
  'SHARED_EXPLICIT' => Icons.visibility_outlined,
  'ERROR_FAIL_CLOSED' => Icons.gpp_bad_outlined,
  _ => Icons.desktop_windows_outlined,
};

class _SessionTile extends StatelessWidget {
  const _SessionTile({required this.session});

  final Map<String, dynamic> session;

  @override
  Widget build(BuildContext context) {
    final l = HostLocalizations.of(context);
    final state = HostScope.of(context);
    final privacy = '${session['privacy']}';
    final handoff = handoffKey('${session['handoff']}');
    final owner = state.principalNames['u:${session['uid']}'];
    final details = [
      if (session['endpoint'] != null) l.sessionEndpoint('${session['endpoint']}'),
      if (session['reason'] != null) '${session['reason']}',
    ];
    return ListTile(
      contentPadding: EdgeInsets.zero,
      leading: Icon(_privacyIcon(privacy)),
      title: Text([l.sessionLabel('${session['session_id']}'), ?owner].join(' · ')),
      subtitle: Padding(
        padding: const EdgeInsets.only(top: 6),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: [
                StatusBadge(l.handoffState(handoff), tone: _handoffTone(handoff)),
                StatusBadge(l.privacyStateName(privacy), tone: _privacyTone(privacy), icon: _privacyIcon(privacy)),
              ],
            ),
            if (details.isNotEmpty) ...[const SizedBox(height: 4), Text(details.join(' · '))],
          ],
        ),
      ),
    );
  }
}

/// Registro deste computador no Control Plane, onde a organização gerencia dispositivos e políticas.
class _DeviceCard extends StatefulWidget {
  const _DeviceCard();

  @override
  State<_DeviceCard> createState() => _DeviceCardState();
}

class _DeviceCardState extends State<_DeviceCard> {
  final _cpUrl = TextEditingController(text: 'https://');
  final _cpToken = TextEditingController();
  String? _message;

  @override
  void dispose() {
    _cpUrl.dispose();
    _cpToken
      ..clear()
      ..dispose();
    super.dispose();
  }

  Future<void> _enroll() async {
    final l = HostLocalizations.of(context);
    final state = HostScope.read(context);
    try {
      await state.api.enroll(_cpUrl.text.trim(), _cpToken.text.trim());
      _cpToken.clear();
      await state.refresh();
      if (mounted) {
        setState(() => _message = l.enrolled);
      }
    } catch (e) {
      if (mounted) {
        setState(() => _message = agentErrorText(context, e));
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = HostLocalizations.of(context);
    final cp = HostScope.of(context).controlPlane ?? const {};
    return SectionCard(
      title: l.devicesTitle,
      children: [
        if (cp['enrolled'] == true)
          ListTile(
            contentPadding: EdgeInsets.zero,
            leading: Icon(cp['device_revoked'] == true ? Icons.gpp_bad_outlined : Icons.verified_outlined),
            title: Text(l.cpEnrolledAt('${cp['url'] ?? ''}')),
            subtitle: Text(
              [
                l.cpDeviceId('${cp['device_id'] ?? ''}'),
                if (cp['last_heartbeat_ok'] != null) l.cpLastHeartbeat('${cp['last_heartbeat_ok']}'),
                if (cp['policy_version'] != null) l.cpPolicyVersion('${cp['policy_version']}'),
                if (cp['device_revoked'] == true) l.cpRevoked,
                if (cp['last_error'] != null) '${cp['last_error']}',
              ].join('\n'),
            ),
          )
        else ...[
          Text(l.cpEnrollHostIntro),
          const SizedBox(height: 8),
          TextField(
            controller: _cpUrl,
            decoration: InputDecoration(labelText: l.cpUrl),
          ),
          const SizedBox(height: 8),
          TextField(
            controller: _cpToken,
            obscureText: true,
            enableSuggestions: false,
            autocorrect: false,
            decoration: InputDecoration(labelText: l.cpToken, helperText: l.cpTokenHelp),
          ),
          Align(
            alignment: Alignment.centerRight,
            child: FilledButton.icon(
              onPressed: _enroll,
              icon: const Icon(Icons.how_to_reg_outlined),
              label: Text(l.cpEnroll),
            ),
          ),
        ],
        if (_message != null) Text(_message!),
      ],
    );
  }
}

/// Senha da conta no diálogo do endpoint criado: confirmada junto com a criação, já guardada antes,
/// ou pedida ali mesmo.
class _CreatedAccountPassword extends StatelessWidget {
  const _CreatedAccountPassword({required this.confirmed, required this.storedBefore, this.error});

  final bool confirmed;
  final bool storedBefore;
  final String? error;

  @override
  Widget build(BuildContext context) {
    final l = HostLocalizations.of(context);
    if (confirmed) {
      return Text(l.accountPasswordConfirmed);
    }
    if (error == null && storedBefore) {
      return Text(l.accountPasswordStored);
    }
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (!storedBefore) ...[
          Text(l.accountPasswordMissing, style: Theme.of(context).textTheme.labelLarge),
          const SizedBox(height: 8),
        ],
        AccountPasswordForm(initialError: error),
      ],
    );
  }
}

/// Provisionamento de endpoint (ADR-022): um IP:porta, um backend e um modo; fora de
/// PRIVATE_EXISTING exige confirmação explícita de que é outra sessão ou que a tela fica visível. O diálogo
/// cria o endpoint e só fecha com ele criado: o que o agente recusar aparece aqui, com o que foi preenchido.
class ProvisionDialog extends StatefulWidget {
  const ProvisionDialog({super.key});

  @override
  State<ProvisionDialog> createState() => _ProvisionDialogState();
}

class _ProvisionDialogState extends State<ProvisionDialog> {
  late final TextEditingController _id;
  final _bind = TextEditingController(text: '*');
  late final TextEditingController _port;
  final _accountPassword = TextEditingController();
  String? _backend;
  // Na ordem do core: o primeiro é o padrão do endpoint, e com PRIVATE_EXISTING ele vem primeiro.
  List<String> _modes = ['PRIVATE_EXISTING'];
  bool _optIn = false;
  bool _systemLogin = false;
  int? _uid;
  bool _busy = false;
  Object? _error;

  @override
  void initState() {
    super.initState();
    // Sugere o que ainda está livre: "privado" e a 3389 costumam já ser de um endpoint.
    final endpoints = HostScope.read(context).endpoints.cast<Map<String, dynamic>>();
    final ids = {for (final e in endpoints) '${e['id']}'};
    final ports = {for (final e in endpoints) e['port']};
    var id = 'privado';
    for (var n = 2; ids.contains(id); n++) {
      id = 'privado-$n';
    }
    var port = 3389;
    while (ports.contains(port)) {
      port++;
    }
    _id = TextEditingController(text: id);
    _port = TextEditingController(text: '$port');
    unawaited(_loadUid());
  }

  Future<void> _loadUid() async {
    try {
      final result = await Process.run('id', ['-u']);
      if (mounted) {
        setState(() => _uid = int.tryParse('${result.stdout}'.trim()));
      }
    } on ProcessException {
      // Sem `id`, o endpoint fica sem dono e o agente decide pelo modo.
    }
  }

  @override
  void dispose() {
    _id.dispose();
    _bind.dispose();
    _port.dispose();
    _accountPassword.dispose();
    super.dispose();
  }

  Future<void> _create(Map<String, dynamic> spec, String accountPassword) async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final result = await HostScope.read(context).api.provisionEndpoint(spec);
      if (mounted) {
        Navigator.pop<ProvisionedEndpoint>(context, (spec: spec, result: result, accountPassword: accountPassword));
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _error = e;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = HostLocalizations.of(context);
    final state = HostScope.of(context);
    final backends = state.backends.cast<Map<String, dynamic>>();
    final backend = backends.where((b) => b['backend'] == _backend).firstOrNull ?? backends.firstOrNull;
    final modes = ((backend?['modes'] as Map?) ?? const {}).keys.map((k) => '$k').toList()
      ..sort((a, b) => _modeOrder(a).compareTo(_modeOrder(b)));
    // Só o KRdp tem a opção de entrar pela conta do sistema; xrdp, Windows e o servidor próprio já usam a
    // conta, o GRD não tem o recurso.
    final offersSystemLogin = backend?['backend'] == 'krdp';
    // Só o servidor próprio atende mais de um modo no mesmo endpoint; o cliente escolhe ao conectar (T-255).
    final ownServer = backend?['backend'] == 'everydesk';
    _modes = [
      for (final m in _modes)
        if (modes.contains(m)) m,
    ];
    if (!ownServer && _modes.length > 1) {
      _modes = [_modes.first];
    }
    if (_modes.isEmpty && modes.isNotEmpty) {
      _modes = [modes.first];
    }
    final needsOptIn = _modes.any((m) => m != 'PRIVATE_EXISTING');
    // As regras do agente que dá para conferir aqui, enquanto se digita; as outras voltam como erro do agente.
    final endpoints = state.endpoints.cast<Map<String, dynamic>>();
    final id = _id.text;
    final idError = id.isEmpty
        ? l.endpointIdRequired
        : endpoints.any((e) => e['id'] == id)
        ? l.endpointIdTaken
        : null;
    final bind = _bind.text.trim();
    final bindIp = InternetAddress.tryParse(bind);
    final bindError = bind.isEmpty || bind == '*' || (bindIp != null && bindIp.rawAddress.any((b) => b != 0))
        ? null
        : l.bindInvalid;
    final port = int.tryParse(_port.text) ?? 0;
    final taken = endpoints.where((e) => e['port'] == port && _bindsOverlap('${e['bind']}', bind)).firstOrNull;
    final portError = port < 1 || port > 65535
        ? l.portInvalid
        : taken != null
        ? l.portTaken('${taken['id']}')
        : null;
    final valid = backend != null && _modes.isNotEmpty && (!needsOptIn || _optIn);
    final fieldsOk = idError == null && bindError == null && portError == null;
    return PopScope(
      // Fechar no meio da criação perderia a senha que o agente mostra uma vez.
      canPop: !_busy,
      child: AlertDialog(
        title: Text(l.newEndpoint),
        content: SizedBox(
          width: 520,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Flexible(
                child: SingleChildScrollView(
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      TextField(
                        key: const Key('endpoint-id'),
                        controller: _id,
                        maxLength: 64,
                        autocorrect: false,
                        enableSuggestions: false,
                        inputFormatters: [_EndpointIdFormatter()],
                        onChanged: (_) => setState(() {}),
                        decoration: InputDecoration(
                          labelText: l.endpointId,
                          helperText: l.endpointIdHelp,
                          errorText: idError,
                        ),
                      ),
                      const SizedBox(height: 12),
                      DropdownButtonFormField<String>(
                        isExpanded: true,
                        initialValue: backend?['backend'] as String?,
                        decoration: InputDecoration(labelText: l.backend),
                        items: [
                          for (final b in backends)
                            DropdownMenuItem(
                              value: b['backend'] as String,
                              child: Text('${l.backendName('${b['backend']}')} ${b['version'] ?? ''}'),
                            ),
                        ],
                        // O modo pode mudar junto com o backend, e a confirmação vale só para o modo em que foi dada.
                        onChanged: (v) => setState(() {
                          _backend = v;
                          _optIn = false;
                        }),
                      ),
                      const SizedBox(height: 12),
                      if (ownServer)
                        InputDecorator(
                          decoration: InputDecoration(
                            labelText: l.sessionModes,
                            helperText: l.sessionModesHelp,
                            helperMaxLines: 3,
                          ),
                          child: Wrap(
                            spacing: 8,
                            children: [
                              for (final m in modes)
                                FilterChip(
                                  label: Text(l.modeName(m)),
                                  selected: _modes.contains(m),
                                  // O endpoint sempre fica com um modo ao menos.
                                  onSelected: (on) => setState(() {
                                    if (on) {
                                      _modes = [..._modes, m]..sort((a, b) => _modeOrder(a).compareTo(_modeOrder(b)));
                                    } else if (_modes.length > 1) {
                                      _modes = [..._modes]..remove(m);
                                    }
                                    _optIn = false;
                                  }),
                                ),
                            ],
                          ),
                        )
                      else
                        DropdownButtonFormField<String>(
                          isExpanded: true,
                          initialValue: _modes.firstOrNull,
                          decoration: InputDecoration(labelText: l.sessionMode),
                          items: [for (final m in modes) DropdownMenuItem(value: m, child: Text(l.modeName(m)))],
                          onChanged: (v) => setState(() {
                            _modes = [v ?? 'PRIVATE_EXISTING'];
                            _optIn = false;
                          }),
                        ),
                      const SizedBox(height: 12),
                      Row(
                        children: [
                          Expanded(
                            flex: 2,
                            child: TextField(
                              key: const Key('endpoint-bind'),
                              controller: _bind,
                              onChanged: (_) => setState(() {}),
                              decoration: InputDecoration(
                                labelText: l.bindAddress,
                                helperText: l.bindAddressHelp,
                                errorText: bindError,
                                errorMaxLines: 2,
                              ),
                            ),
                          ),
                          const SizedBox(width: 12),
                          Expanded(
                            child: TextField(
                              key: const Key('endpoint-port'),
                              controller: _port,
                              onChanged: (_) => setState(() {}),
                              decoration: InputDecoration(labelText: l.port, errorText: portError, errorMaxLines: 2),
                              inputFormatters: [
                                FilteringTextInputFormatter.digitsOnly,
                                LengthLimitingTextInputFormatter(5),
                              ],
                            ),
                          ),
                        ],
                      ),
                      if (needsOptIn) ...[
                        const SizedBox(height: 12),
                        for (final warning in {
                          for (final m in _modes)
                            if (m == 'SHARED_ASSISTANCE')
                              l.warningSharedVisible
                            else if (m != 'PRIVATE_EXISTING')
                              l.warningSeparateSession,
                        })
                          Text(
                            warning,
                            style: TextStyle(
                              color: Theme.of(context).colorScheme.tertiary,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                        CheckboxListTile(
                          contentPadding: EdgeInsets.zero,
                          value: _optIn,
                          onChanged: (v) => setState(() => _optIn = v ?? false),
                          title: Text(l.explicitOptIn),
                          controlAffinity: ListTileControlAffinity.leading,
                        ),
                      ],
                      if (ownServer) ...[
                        const SizedBox(height: 12),
                        Text(l.everydeskLoginHelp),
                        const SizedBox(height: 8),
                        TextField(
                          controller: _accountPassword,
                          obscureText: true,
                          autocorrect: false,
                          enableSuggestions: false,
                          decoration: InputDecoration(
                            labelText: l.accountPasswordField,
                            helperText: state.accountPassword?.stored == true
                                ? l.provisionAccountPasswordStoredHelp
                                : l.provisionAccountPasswordHelp,
                            helperMaxLines: 3,
                          ),
                        ),
                      ],
                      if (offersSystemLogin)
                        CheckboxListTile(
                          contentPadding: EdgeInsets.zero,
                          value: _systemLogin,
                          onChanged: (v) => setState(() => _systemLogin = v ?? false),
                          title: Text(l.systemLogin),
                          subtitle: Text(l.systemLoginHelp),
                          controlAffinity: ListTileControlAffinity.leading,
                        ),
                    ],
                  ),
                ),
              ),
              if (_error case final error?) ...[const SizedBox(height: 12), ErrorBanner(error)],
            ],
          ),
        ),
        actions: [
          TextButton(onPressed: _busy ? null : () => Navigator.pop(context), child: Text(l.cancel)),
          FilledButton(
            onPressed: _busy || !valid || !fieldsOk
                ? null
                : () => _create({
                    'id': id,
                    'bind': bind.isEmpty ? '*' : bind,
                    'port': port,
                    'backend': backend['backend'],
                    'mode': _modes.first,
                    if (_modes.length > 1) 'extra_modes': _modes.sublist(1),
                    'owner_uid': _uid,
                    'explicit_opt_in': needsOptIn && _optIn,
                    'enabled': true,
                    'system_login': offersSystemLogin && _systemLogin,
                  }, ownServer ? _accountPassword.text : ''),
            child: Text(l.create),
          ),
        ],
      ),
    );
  }
}

/// Mesma regra do core: `*` cruza com qualquer IP, e dois IPs só se forem o mesmo.
bool _bindsOverlap(String a, String b) {
  if (a.isEmpty || a == '*' || b.isEmpty || b == '*') {
    return true;
  }
  final (ipA, ipB) = (InternetAddress.tryParse(a), InternetAddress.tryParse(b));
  return ipA != null && ipB != null ? listEquals(ipA.rawAddress, ipB.rawAddress) : a == b;
}

/// As regras do id no core (a-z, 0-9, '-' e '_') valendo enquanto se digita: a maiúscula vira minúscula, o
/// acento sai, o espaço vira '-' e o resto não entra.
class _EndpointIdFormatter extends TextInputFormatter {
  static const _plain = {
    'á': 'a', 'à': 'a', 'â': 'a', 'ã': 'a', 'ä': 'a', 'é': 'e', 'è': 'e', 'ê': 'e', 'ë': 'e', 'í': 'i', //
    'ì': 'i', 'î': 'i', 'ï': 'i', 'ó': 'o', 'ò': 'o', 'ô': 'o', 'õ': 'o', 'ö': 'o', 'ú': 'u', 'ù': 'u', 'û': 'u',
    'ü': 'u', 'ç': 'c', 'ñ': 'n', ' ': '-',
  };
  static final _allowed = RegExp(r'^[a-z0-9_-]$');

  @override
  TextEditingValue formatEditUpdate(TextEditingValue oldValue, TextEditingValue newValue) {
    // A composição do método de entrada (acento por tecla morta) termina antes de virar id.
    if (!newValue.composing.isCollapsed) {
      return newValue;
    }
    final text = newValue.text;
    final cursor = newValue.selection.extentOffset.clamp(0, text.length);
    final out = StringBuffer();
    var newCursor = 0;
    for (var i = 0; i < text.length; i++) {
      if (i == cursor) {
        newCursor = out.length;
      }
      final char = text[i].toLowerCase();
      final plain = _plain[char] ?? char;
      if (_allowed.hasMatch(plain)) {
        out.write(plain);
      }
    }
    if (cursor >= text.length) {
      newCursor = out.length;
    }
    return TextEditingValue(
      text: '$out',
      selection: TextSelection.collapsed(offset: newCursor),
    );
  }
}

/// Mesma ordem do `SessionMode` do core, que põe o padrão do endpoint primeiro.
int _modeOrder(String mode) {
  const order = ['PRIVATE_EXISTING', 'SHARED_ASSISTANCE', 'REMOTE_LOGIN', 'VIRTUAL_HEADLESS', 'SHADOW'];
  final index = order.indexOf(mode);
  return index < 0 ? order.length : index;
}
