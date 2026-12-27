import 'dart:async';

import 'package:intl/intl.dart';
import 'package:material_ui/material_ui.dart';

import '../../l10n/host_localizations.dart';
import '../host_state.dart';
import '../systemd.dart';
import '../widgets.dart';

/// Tela 1 do Agent Host: serviço, endpoints, porta, certificado e capacidades.
class StatusScreen extends StatelessWidget {
  const StatusScreen({super.key});

  @override
  Widget build(BuildContext context) {
    final l = HostLocalizations.of(context);
    final state = HostScope.of(context);
    final diagnosis = state.diagnosis;
    final endpoints = (diagnosis?['endpoints'] as List?) ?? const [];
    final remediation = (diagnosis?['remediation'] as List?) ?? const [];
    final firewall = diagnosis?['firewall'] as Map<String, dynamic>?;
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        if (state.error != null) ErrorBanner(state.error!),
        SectionCard(
          title: l.serviceTitle,
          children: [
            const _UnitRow(unit: ServiceUnit.agent),
            if (state.showsServerUnit) ...[const Divider(), const _UnitRow(unit: ServiceUnit.server)],
            if (diagnosis?['matrix_error'] case final String matrixError) Text(l.matrixUnavailable(matrixError)),
          ],
        ),
        if (state.accountPassword case (wanted: true, :final stored)) AccountPasswordCard(stored: stored),
        SectionCard(
          title: l.backendsTitle,
          children: [
            if (state.backends.isEmpty) Text(l.noBackends),
            for (final backend in state.backends.cast<Map<String, dynamic>>())
              Padding(
                padding: const EdgeInsets.only(bottom: 12),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      '${l.backendName('${backend['backend']}')} ${backend['version'] ?? ''}'.trim(),
                      style: Theme.of(context).textTheme.titleSmall,
                    ),
                    if (backend['curtain_mechanism'] case final String curtain) Text(l.curtain(curtain)),
                    Wrap(
                      spacing: 6,
                      runSpacing: 6,
                      children: [
                        for (final entry in ((backend['modes'] as Map?) ?? const {}).entries)
                          CapabilityChip(l.modeName('${entry.key}'), entry.value as Map<String, dynamic>?),
                      ],
                    ),
                  ],
                ),
              ),
          ],
        ),
        SectionCard(
          title: l.endpointsTitle,
          children: [
            if (endpoints.isEmpty) Text(l.noEndpoints),
            for (final e in endpoints.cast<Map<String, dynamic>>())
              ListTile(
                leading: Icon(e['listening'] == true ? Icons.sensors : Icons.sensors_off),
                title: Text('${e['id']} · ${endpointModes(l, e)}'),
                subtitle: Text(
                  [
                    '${l.backendName('${e['backend']}')} :${e['port']}',
                    e['enabled'] == true ? l.enabled : l.disabled,
                    e['listening'] == true ? l.listening : l.notListening,
                    if ((e['exposure'] as Map?)?['publicly_exposed'] == true) l.publiclyExposed,
                  ].join(' · '),
                ),
                trailing: e['capability_problem'] == null ? null : Text('${e['capability_problem']}'),
              ),
          ],
        ),
        if (firewall != null)
          SectionCard(
            title: l.firewallTitle,
            children: [
              Text(
                firewall['managed'] == true ? l.firewallManaged(firewall['rules'] as int? ?? 0) : l.firewallUnmanaged,
              ),
              for (final conflict in (firewall['conflicts'] as List?) ?? const [])
                ReasonText('ED-PORT-004', detail: '$conflict'),
              for (final note in (firewall['notes'] as List?) ?? const []) Text('$note'),
            ],
          ),
        if (remediation.isNotEmpty)
          SectionCard(
            title: l.remediationTitle,
            children: [
              for (final r in remediation.cast<Map<String, dynamic>>())
                Padding(
                  padding: const EdgeInsets.only(bottom: 8),
                  child: ReasonText(r['code'] as String?, detail: r['detail'] as String? ?? r['message'] as String?),
                ),
            ],
          ),
        const _VersionCard(),
      ],
    );
  }
}

/// Versão instalada e matriz de compatibilidade. O programa se atualiza pelo gerenciador de pacotes; a
/// matriz só tem o que fazer aqui quando a organização configura um canal (`matrix_channel_url`).
class _VersionCard extends StatefulWidget {
  const _VersionCard();

  @override
  State<_VersionCard> createState() => _VersionCardState();
}

class _VersionCardState extends State<_VersionCard> {
  bool _busy = false;
  String? _message;

  Future<void> _run(Future<Map<String, dynamic>> Function() action) async {
    final l = HostLocalizations.of(context);
    final state = HostScope.read(context);
    setState(() => _busy = true);
    try {
      final outcome = await action();
      if (mounted) {
        setState(
          () => _message = l.matrixOutcome(
            '${outcome['outcome'] ?? 'rolled_back'}',
            '${outcome['serial'] ?? outcome['to'] ?? ''}',
          ),
        );
      }
      await state.refresh();
    } catch (e) {
      if (mounted) {
        setState(() => _message = agentErrorText(context, e));
      }
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = HostLocalizations.of(context);
    final state = HostScope.of(context);
    final matrix = state.matrix ?? const {};
    final channel = (matrix['channel'] as Map?)?.cast<String, dynamic>() ?? const {};
    final serial = '${matrix['active_serial'] ?? 0}';
    final entries = matrix['entries'] as int? ?? 0;
    final hasChannel = matrix['channel_url'] != null;
    return SectionCard(
      title: l.versionTitle,
      children: [
        ListTile(
          contentPadding: EdgeInsets.zero,
          leading: const Icon(Icons.info_outline),
          title: Text(l.installedVersion(state.packageVersion ?? l.versionUnknown)),
          subtitle: Text(l.updatesViaSystem),
        ),
        ListTile(
          contentPadding: EdgeInsets.zero,
          leading: const Icon(Icons.fact_check_outlined),
          title: Text(switch ('${matrix['origin']}') {
            'channel' => l.matrixFromChannel(serial, entries),
            'package' => l.matrixFromPackage(serial, entries),
            _ => l.matrixNone,
          }),
          subtitle: Text(l.matrixHelp),
        ),
        if (hasChannel)
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              FilledButton.icon(
                onPressed: _busy ? null : () => _run(state.api.updateMatrix),
                icon: const Icon(Icons.sync),
                label: Text(l.updateMatrix),
              ),
              if (channel['previous_serial'] != null)
                OutlinedButton.icon(
                  onPressed: _busy ? null : () => _run(state.api.rollbackMatrix),
                  icon: const Icon(Icons.restore),
                  label: Text(l.rollbackMatrix),
                ),
            ],
          ),
        if (hasChannel && channel['last_error'] != null) Text(l.matrixChannelError('${channel['last_error']}')),
        if (_message != null) Text(_message!),
      ],
    );
  }
}

/// Servidor próprio (SPEC §6.18). Fica visível mesmo com o hash guardado, porque a troca de senha
/// pelas configurações do sistema não passa pelo PAM e deixa o hash velho.
class AccountPasswordCard extends StatelessWidget {
  const AccountPasswordCard({super.key, required this.stored});

  final bool stored;

  @override
  Widget build(BuildContext context) {
    final l = HostLocalizations.of(context);
    return SectionCard(
      title: l.accountPasswordTitle,
      children: [
        ListTile(
          leading: Icon(
            stored ? Icons.check_circle : Icons.info_outline,
            color: stored ? Colors.green.shade700 : Theme.of(context).colorScheme.primary,
          ),
          title: Text(stored ? l.accountPasswordStored : l.accountPasswordMissing),
          subtitle: Text(l.accountPasswordHelp),
        ),
        const AccountPasswordForm(),
      ],
    );
  }
}

/// Recusa do PAM em texto da interface; outro erro do `everydeskctl` vai como veio.
String accountPasswordErrorText(HostLocalizations l, String error) =>
    error.contains('ED-AUTH-001') ? l.accountPasswordRefused : error;

/// A senha vai ao `everydeskctl`, que a confere pelo PAM e entrega ao agente só o hash. Também no
/// diálogo do endpoint criado, para ninguém precisar ir à tela Status.
class AccountPasswordForm extends StatefulWidget {
  const AccountPasswordForm({super.key, this.initialError});

  /// Saída de erro de uma tentativa anterior, como a feita junto com a criação do endpoint.
  final String? initialError;

  @override
  State<AccountPasswordForm> createState() => _AccountPasswordFormState();
}

class _AccountPasswordFormState extends State<AccountPasswordForm> {
  final _password = TextEditingController();
  bool _busy = false;
  bool _confirmed = false;
  late String? _error = widget.initialError;

  @override
  void dispose() {
    _password.dispose();
    super.dispose();
  }

  Future<void> _confirm() async {
    final state = HostScope.read(context);
    setState(() {
      _busy = true;
      _error = null;
      _confirmed = false;
    });
    final error = await state.confirmAccountPassword(_password.text);
    if (!mounted) {
      return;
    }
    _password.clear();
    setState(() {
      _busy = false;
      _confirmed = error == null;
      _error = error;
    });
  }

  @override
  Widget build(BuildContext context) {
    final l = HostLocalizations.of(context);
    final theme = Theme.of(context);
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        TextField(
          controller: _password,
          obscureText: true,
          enabled: !_busy,
          autocorrect: false,
          enableSuggestions: false,
          decoration: InputDecoration(labelText: l.accountPasswordField),
          onChanged: (_) => setState(() {}),
          onSubmitted: (_) => _password.text.isEmpty ? null : unawaited(_confirm()),
        ),
        const SizedBox(height: 8),
        Align(
          alignment: Alignment.centerLeft,
          child: FilledButton(
            onPressed: _busy || _password.text.isEmpty ? null : () => unawaited(_confirm()),
            child: Text(l.accountPasswordConfirm),
          ),
        ),
        if (_error case final error?)
          Text(accountPasswordErrorText(l, error), style: TextStyle(color: theme.colorScheme.error)),
        if (_confirmed) Text(l.accountPasswordConfirmed),
      ],
    );
  }
}

/// Uma unit do EveryDesk no systemd, com o estado e as ações possíveis nele.
class _UnitRow extends StatefulWidget {
  const _UnitRow({required this.unit});

  final ServiceUnit unit;

  @override
  State<_UnitRow> createState() => _UnitRowState();
}

class _UnitRowState extends State<_UnitRow> {
  bool _busy = false;

  Future<void> _act(ServiceAction action) async {
    final l = HostLocalizations.of(context);
    final state = HostScope.read(context);
    if (action == ServiceAction.stop) {
      final ok = await confirmAction(
        context,
        title: l.serviceStopTitle(widget.unit.name),
        body: l.serviceStopBody(widget.unit.name),
        action: l.serviceAction('stop'),
      );
      if (!ok || !mounted) {
        return;
      }
    }
    setState(() => _busy = true);
    try {
      await state.controlService(widget.unit, action);
    } on ServiceError catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text(e.denied ? l.errorAccessDenied : l.serviceFailed(e.message))));
      }
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = HostLocalizations.of(context);
    final state = HostScope.of(context);
    final unit = state.units[widget.unit];
    final active = unit?.active ?? 'unknown';
    final tone = switch (active) {
      'active' || 'reloading' => BadgeTone.positive,
      'activating' || 'deactivating' => BadgeTone.warning,
      'failed' => BadgeTone.danger,
      _ => BadgeTone.neutral,
    };
    final since = unit?.since;
    final format = DateFormat.yMd(Localizations.localeOf(context).toLanguageTag()).add_Hm();
    final running = unit?.running ?? false;
    final canControl = unit != null && unit.exists && !_busy && !unit.changing;
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(widget.unit.system ? Icons.dns_outlined : Icons.cast_outlined),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(l.serviceName(widget.unit.name), style: Theme.of(context).textTheme.titleSmall),
                    Text(
                      [
                        widget.unit.unitName,
                        if (running && since != null) l.serviceSince(format.format(since)),
                      ].join(' · '),
                      style: Theme.of(context).textTheme.bodySmall,
                    ),
                  ],
                ),
              ),
              if (_busy)
                const Padding(
                  padding: EdgeInsets.only(right: 8),
                  child: SizedBox.square(dimension: 16, child: CircularProgressIndicator(strokeWidth: 2)),
                ),
              StatusBadge(l.serviceState(unit == null ? 'unknown' : (unit.exists ? active : 'missing')), tone: tone),
            ],
          ),
          const SizedBox(height: 8),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              if (running) ...[
                OutlinedButton.icon(
                  onPressed: canControl ? () => _act(ServiceAction.restart) : null,
                  icon: const Icon(Icons.restart_alt),
                  label: Text(l.serviceAction('restart')),
                ),
                OutlinedButton.icon(
                  onPressed: canControl ? () => _act(ServiceAction.stop) : null,
                  icon: const Icon(Icons.stop_circle_outlined),
                  label: Text(l.serviceAction('stop')),
                ),
              ] else
                FilledButton.icon(
                  onPressed: canControl ? () => _act(ServiceAction.start) : null,
                  icon: const Icon(Icons.play_arrow),
                  label: Text(l.serviceAction('start')),
                ),
            ],
          ),
          if (widget.unit.system && !running && unit != null && unit.exists)
            Padding(
              padding: const EdgeInsets.only(top: 6),
              child: Text(l.agentStoppedHelp, style: Theme.of(context).textTheme.bodySmall),
            ),
        ],
      ),
    );
  }
}
