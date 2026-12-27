import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:intl/intl.dart';
import 'package:material_ui/material_ui.dart';

import '../../l10n/host_localizations.dart';
import '../host_state.dart';
import '../widgets.dart';

/// Tela 5 do Agent Host: som, microfone e câmera do servidor próprio, que a conta liga e desliga para si
/// (T-242, T-243), e o que cada servidor oferece nesta versão. O teto continua sendo a política do agente.
class MediaScreen extends StatelessWidget {
  const MediaScreen({super.key});

  @override
  Widget build(BuildContext context) {
    final l = HostLocalizations.of(context);
    final state = HostScope.of(context);
    final media = state.media;
    final policy = (media?['policy'] as Map<String, dynamic>?) ?? const {};
    final account = (media?['account'] as Map<String, dynamic>?) ?? const {};

    Widget toggle({
      required String key,
      required IconData icon,
      required String title,
      required String help,
      required Future<void> Function(bool value) set,
    }) {
      final allowed = policy[key] == true;
      return SwitchListTile(
        secondary: Icon(icon),
        title: Text(title),
        subtitle: Text(allowed ? help : l.mediaBlockedByPolicy),
        value: allowed && account[key] != false,
        onChanged: media == null || !allowed || state.loading
            ? null
            : (value) async {
                try {
                  await set(value);
                } on Exception catch (e) {
                  if (context.mounted) {
                    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(agentErrorText(context, e))));
                  }
                }
              },
      );
    }

    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        SectionCard(
          title: l.remoteMediaTitle,
          children: [
            Text(l.remoteMediaHelp, style: Theme.of(context).textTheme.bodySmall),
            if (media == null && state.error == null) Text(l.mediaNeedsAgent),
            toggle(
              key: 'audio_out',
              icon: Icons.volume_up_outlined,
              title: l.mediaAudioOut,
              help: l.mediaAudioOutHelp,
              set: (value) => state.setMedia(audioOut: value),
            ),
            toggle(
              key: 'microphone_in',
              icon: Icons.mic_none_outlined,
              title: l.mediaMicrophoneIn,
              help: l.mediaMicrophoneInHelp,
              set: (value) => state.setMedia(microphoneIn: value),
            ),
            toggle(
              key: 'camera_in',
              icon: Icons.videocam_outlined,
              title: l.mediaCamera,
              help: l.mediaCameraHelp,
              set: (value) => state.setMedia(cameraIn: value),
            ),
            ListTile(leading: const Icon(Icons.lock_outline), title: Text(l.hostCaptureNever)),
          ],
        ),
        SectionCard(
          title: l.mediaTitle,
          children: [
            Text(l.mediaHelp, style: Theme.of(context).textTheme.bodySmall),
            for (final backend in state.backends.cast<Map<String, dynamic>>()) ...[
              const SizedBox(height: 8),
              Text(l.backendName('${backend['backend']}'), style: Theme.of(context).textTheme.titleSmall),
              Wrap(
                spacing: 6,
                runSpacing: 6,
                children: [
                  for (final entry in ((backend['features'] as Map?) ?? const {}).entries)
                    CapabilityChip(l.featureName('${entry.key}'), entry.value as Map<String, dynamic>?),
                ],
              ),
            ],
          ],
        ),
      ],
    );
  }
}

/// Tela 6 do Agent Host: energia na tomada com controles explícitos (T-239) e o monitor virtual. Tudo
/// passa pelo `everydeskctl power`, como o próprio usuário: nada aqui pede administrador.
class PowerScreen extends StatefulWidget {
  const PowerScreen({super.key});

  @override
  State<PowerScreen> createState() => _PowerScreenState();
}

class _PowerScreenState extends State<PowerScreen> {
  Map<String, dynamic>? _settings;
  String? _error;
  bool _busy = false;

  static const _idleChoices = [0, 15, 30, 60, 120];

  @override
  void initState() {
    super.initState();
    unawaited(_load());
  }

  Future<void> _load() async {
    final (code, text) = await HostScope.read(context).ctl.run(['--json', 'power', 'settings']);
    if (!mounted) {
      return;
    }
    setState(() {
      try {
        _settings = code == 0 ? jsonDecode(text) as Map<String, dynamic> : null;
        _error = code == 0 ? null : text.trim();
      } on FormatException {
        _error = text.trim();
      }
    });
  }

  Future<void> _run(List<String> args) async {
    final l = HostLocalizations.of(context);
    final messenger = ScaffoldMessenger.of(context);
    setState(() => _busy = true);
    final (code, text) = await HostScope.read(context).ctl.run(['power', ...args]);
    if (!mounted) {
      return;
    }
    setState(() => _busy = false);
    final message = text.trim();
    if (code != 0 || message.isNotEmpty) {
      messenger.showSnackBar(SnackBar(content: Text(message.isEmpty ? l.powerFailed : message)));
    }
    await _load();
  }

  String _minutes(HostLocalizations l, int minutes) =>
      minutes == 0 ? l.powerNever : (minutes % 60 == 0 ? l.powerHours(minutes ~/ 60) : l.powerMinutes(minutes));

  /// O recomendado para acesso remoto: não suspender, tampa só bloqueia e Wake-on-LAN ligado.
  bool _differsFromRecommended(Map<String, dynamic> s) =>
      (s['idle_supported'] == true && s['idle_minutes'] != 0) ||
      (s['lid_supported'] == true && s['lid'] != 'lock' && s['lid'] != 'nothing') ||
      ((s['wake_on_lan'] as List?) ?? const []).any((w) => (w as Map)['enabled'] != true);

  @override
  Widget build(BuildContext context) {
    final l = HostLocalizations.of(context);
    final theme = Theme.of(context);
    final state = HostScope.of(context);
    final s = _settings;
    final idle = s?['idle_minutes'] as int?;
    final lid = s?['lid'] as String?;
    final wol = ((s?['wake_on_lan'] as List?) ?? const []).cast<Map<String, dynamic>>();
    final logind = s?['logind_idle_action'] as String?;
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        SectionCard(
          title: l.powerTitle,
          children: [
            Text(l.powerHelp, style: theme.textTheme.bodySmall),
            if (s == null && _error == null) const LinearProgressIndicator(),
            if (s != null) ...[
              ListTile(
                leading: const Icon(Icons.bedtime_outlined),
                title: Text(l.powerIdleLabel),
                subtitle: Text(
                  s['idle_supported'] != true
                      ? l.powerIdleUnsupported
                      : idle == 0
                      ? l.powerIdleNeverHelp
                      : l.powerIdleWarning,
                ),
                trailing: s['idle_supported'] != true
                    ? null
                    : DropdownButton<int?>(
                        value: idle,
                        onChanged: _busy ? null : (v) => v == null ? null : unawaited(_run(['idle', '$v'])),
                        items: [
                          if (idle == null) DropdownMenuItem(value: null, child: Text(l.powerSystemDefault)),
                          for (final m in {..._idleChoices, ?idle}.toList()..sort())
                            DropdownMenuItem(value: m, child: Text(_minutes(l, m))),
                        ],
                      ),
              ),
              if (s['has_lid'] == true)
                ListTile(
                  leading: const Icon(Icons.laptop_outlined),
                  title: Text(l.powerLidLabel),
                  subtitle: s['lid_supported'] == true ? null : Text(l.powerLidAdmin),
                  trailing: s['lid_supported'] != true
                      ? null
                      : DropdownButton<String?>(
                          value: lid,
                          onChanged: _busy ? null : (v) => v == null ? null : unawaited(_run(['lid', v])),
                          items: [
                            if (lid == null) DropdownMenuItem(value: null, child: Text(l.powerSystemDefault)),
                            for (final choice in ['nothing', 'lock', 'suspend'])
                              DropdownMenuItem(value: choice, child: Text(l.powerLidChoice(choice))),
                          ],
                        ),
                ),
              const Divider(),
              Text(l.wakeOnLanTitle, style: theme.textTheme.titleSmall),
              Text(l.wakeOnLanHelp, style: theme.textTheme.bodySmall),
              if (wol.isEmpty) ListTile(leading: const Icon(Icons.lan_outlined), title: Text(l.wakeOnLanNone)),
              for (final w in wol)
                SwitchListTile(
                  secondary: const Icon(Icons.lan_outlined),
                  title: Text('${w['connection']}'),
                  value: w['enabled'] == true,
                  onChanged: _busy
                      ? null
                      : (on) => unawaited(_run(['wake-on-lan', '${w['uuid']}', if (on) 'on' else 'off'])),
                ),
              if (logind != null) ...[
                const Divider(),
                ListTile(
                  leading: const Icon(Icons.admin_panel_settings_outlined),
                  title: Text(l.logindSuspends(logind)),
                  subtitle: SelectableText(l.logindAdminHelp),
                ),
              ],
              if (_differsFromRecommended(s))
                Align(
                  alignment: Alignment.centerRight,
                  child: FilledButton.tonal(
                    onPressed: _busy ? null : () => unawaited(_run(['fix', '--yes'])),
                    child: Text(l.powerRecommended),
                  ),
                ),
            ],
            if (_error != null) SelectableText(_error!, style: const TextStyle(fontFamily: 'monospace', fontSize: 12)),
          ],
        ),
        SectionCard(
          title: l.virtualMonitorTitle,
          children: [
            for (final backend in state.backends.cast<Map<String, dynamic>>())
              ListTile(
                leading: const Icon(Icons.monitor_outlined),
                title: Text('${backend['backend']}'),
                subtitle: Text(
                  backend['curtain_mechanism'] == null ? l.noCurtain : l.curtain('${backend['curtain_mechanism']}'),
                ),
              ),
          ],
        ),
      ],
    );
  }
}

/// Porta aceita conexão neste computador, sem expor nada à rede. O endpoint pode escutar só num
/// IP (o da VPN, por exemplo) e recusar o loopback: os endereços das interfaces também não saem
/// da máquina.
Future<bool> localPortOpen(int port, {Future<List<InternetAddress>> Function()? addresses}) async {
  final candidates = [InternetAddress.loopbackIPv4, ...await (addresses ?? _interfaceAddresses)()];
  for (final address in candidates) {
    try {
      final socket = await Socket.connect(address, port, timeout: const Duration(seconds: 2));
      socket.destroy();
      return true;
    } on SocketException {
      continue;
    }
  }
  return false;
}

Future<List<InternetAddress>> _interfaceAddresses() async {
  try {
    return [for (final i in await NetworkInterface.list()) ...i.addresses];
  } on SocketException {
    return const [];
  }
}

/// Tela 7 do Agent Host: teste de conectividade (escuta, firewall, VPN e porta local).
class ConnectivityScreen extends StatefulWidget {
  const ConnectivityScreen({super.key});

  @override
  State<ConnectivityScreen> createState() => _ConnectivityScreenState();
}

class _ConnectivityScreenState extends State<ConnectivityScreen> {
  Map<int, bool>? _results;

  Future<void> _test(List<Map<String, dynamic>> endpoints) async {
    final results = <int, bool>{};
    for (final e in endpoints) {
      final port = e['port'] as int? ?? 0;
      results[port] = await localPortOpen(port);
    }
    if (mounted) {
      setState(() => _results = results);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = HostLocalizations.of(context);
    final state = HostScope.of(context);
    final diagnosis = state.diagnosis ?? const {};
    final endpoints = ((diagnosis['endpoints'] as List?) ?? const []).cast<Map<String, dynamic>>();
    final vpn = diagnosis['vpn'] as Map<String, dynamic>?;
    final unmanaged = (diagnosis['unmanaged_listeners'] as List?) ?? const [];
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        SectionCard(
          title: l.connectivityTitle,
          trailing: FilledButton.icon(
            onPressed: () => _test(endpoints.where((e) => e['enabled'] == true).toList()),
            icon: const Icon(Icons.network_check),
            label: Text(l.testPorts),
          ),
          children: [
            for (final e in endpoints)
              ListTile(
                leading: Icon(switch (_results?[e['port']]) {
                  true => Icons.check_circle,
                  false => Icons.cancel,
                  null => Icons.radio_button_unchecked,
                }),
                title: Text('${e['id']} · :${e['port']}'),
                subtitle: Text(e['listening'] == true ? l.listening : l.notListening),
              ),
            if (unmanaged.isNotEmpty) Text(l.unmanagedListeners(unmanaged.join(', '))),
          ],
        ),
        if (vpn != null)
          SectionCard(
            title: l.vpnTitle,
            children: [
              for (final i in ((vpn['interfaces'] as List?) ?? const []).cast<Map<String, dynamic>>())
                ListTile(
                  leading: Icon(i['up'] == true ? Icons.vpn_lock : Icons.vpn_lock_outlined),
                  title: Text('${i['name']} (${i['kind']})'),
                  subtitle: Text(i['up'] == true ? l.vpnUp : l.vpnDown),
                ),
              if (((vpn['networks_outside_vpn'] as List?) ?? const []).isNotEmpty)
                ReasonText('ED-VPN-001', detail: (vpn['networks_outside_vpn'] as List).join(', ')),
            ],
          ),
      ],
    );
  }
}

/// Tela 8 do Agent Host: registro de auditoria do agente. A versão e a matriz ficam no Status.
class AuditScreen extends StatefulWidget {
  const AuditScreen({super.key});

  @override
  State<AuditScreen> createState() => _AuditScreenState();
}

class _AuditScreenState extends State<AuditScreen> {
  List<dynamic>? _audit;
  bool _all = false;
  String? _message;
  int _loadSeq = 0;

  @override
  void initState() {
    super.initState();
    unawaited(_load());
  }

  Future<void> _load() async {
    final api = HostScope.read(context).api;
    // Ler de todos espera a senha do administrador no polkit: se o filtro mudar nesse meio, a resposta que
    // chega depois não vale mais.
    final seq = ++_loadSeq;
    try {
      final audit = await api.readAudit(all: _all, limit: 200);
      if (mounted && seq == _loadSeq) {
        setState(() {
          _audit = audit;
          _message = null;
        });
      }
    } catch (e) {
      if (mounted && seq == _loadSeq) {
        setState(() {
          _audit = const [];
          _message = agentErrorText(context, e);
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = HostLocalizations.of(context);
    final locale = Localizations.localeOf(context).toLanguageTag();
    final format = DateFormat.yMd(locale).add_Hms();
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        SectionCard(
          title: l.auditTitle,
          trailing: FilterChip(
            label: Text(l.auditAll),
            selected: _all,
            onSelected: (v) {
              setState(() => _all = v);
              unawaited(_load());
            },
          ),
          children: [
            Text(l.auditHelp, style: Theme.of(context).textTheme.bodySmall),
            if (_message != null) Text(_message!, style: TextStyle(color: Theme.of(context).colorScheme.error)),
            if (_audit == null) const LinearProgressIndicator(),
            if (_audit?.isEmpty ?? false) Text(l.auditEmpty),
            for (final event in (_audit ?? const []).cast<Map<String, dynamic>>())
              ListTile(
                dense: true,
                leading: Icon(
                  event['severity'] == 'warning' || event['severity'] == 'critical'
                      ? Icons.warning_amber_outlined
                      : Icons.info_outline,
                ),
                title: Text('${event['event']} · ${event['component']}'),
                subtitle: Text(
                  [
                    switch (DateTime.tryParse('${event['ts']}')) {
                      final DateTime ts => format.format(ts.toLocal()),
                      null => '${event['ts']}',
                    },
                    if (event['code'] != null) '${event['code']}',
                  ].join(' · '),
                ),
              ),
          ],
        ),
      ],
    );
  }
}
