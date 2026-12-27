import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../../l10n/host_localizations.dart';
import '../host_state.dart';
import '../widgets.dart';

const acknowledgementVersion = '1';
const _days = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'];

/// Grava o acesso não assistido. Com ele habilitado, o texto de aceite é exibido de novo e só
/// segue com a confirmação: o agente carimba quem aceitou, quando e o SHA-256 do texto mostrado.
Future<void> saveUnattended(BuildContext context) async {
  final l = HostLocalizations.of(context);
  final state = HostScope.read(context);
  final enabled = state.unattended['enabled'] as bool? ?? false;
  String? text;
  if (enabled) {
    text = l.acknowledgementText;
    final accepted = await showDialog<bool>(
      context: context,
      builder: (context) => _AcknowledgementDialog(text: text!),
    );
    if (accepted != true) {
      return;
    }
  }
  try {
    await state.saveUnattended(acknowledgementText: text, version: acknowledgementVersion);
    if (context.mounted) {
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(l.saved)));
    }
  } catch (e) {
    if (context.mounted) {
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(agentErrorText(context, e))));
    }
  }
}

class _AcknowledgementDialog extends StatefulWidget {
  const _AcknowledgementDialog({required this.text});

  final String text;

  @override
  State<_AcknowledgementDialog> createState() => _AcknowledgementDialogState();
}

class _AcknowledgementDialogState extends State<_AcknowledgementDialog> {
  bool _accepted = false;

  @override
  Widget build(BuildContext context) {
    final l = HostLocalizations.of(context);
    return AlertDialog(
      title: Text(l.acknowledgementTitle),
      content: SizedBox(
        width: 520,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Text(widget.text),
            CheckboxListTile(
              contentPadding: EdgeInsets.zero,
              value: _accepted,
              onChanged: (v) => setState(() => _accepted = v ?? false),
              title: Text(l.acknowledgementAccept),
              controlAffinity: ListTileControlAffinity.leading,
            ),
          ],
        ),
      ),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context, false), child: Text(l.cancel)),
        FilledButton(onPressed: _accepted ? () => Navigator.pop(context, true) : null, child: Text(l.confirm)),
      ],
    );
  }
}

/// Tela 3 do Agent Host: autorizações de acesso assistido (compartilhar a própria sessão) e não
/// assistido (redes de origem e janelas de horário).
class AccessScreen extends StatefulWidget {
  const AccessScreen({super.key});

  @override
  State<AccessScreen> createState() => _AccessScreenState();
}

class _AccessScreenState extends State<AccessScreen> {
  late final _networks = TextEditingController(text: _networksText(HostScope.read(context).unattended));
  String _scope = 'view_only';
  int _minutes = 30;

  static String _networksText(Map<String, dynamic> cfg) => ((cfg['source_networks'] as List?) ?? const []).join('\n');

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    // A configuração lida depois de a tela abrir chega ao campo; a edição pendente fica como está.
    final state = HostScope.of(context);
    final text = _networksText(state.unattended);
    if (!state.unattendedEdited && _networks.text != text) {
      _networks.text = text;
    }
  }

  @override
  void dispose() {
    _networks.dispose();
    super.dispose();
  }

  Future<void> _setEnabled(HostState state, bool on) async {
    if (!on) {
      state.editUnattended((d) => d['enabled'] = false);
      return;
    }
    final l = HostLocalizations.of(context);
    final added = await state.enableUnattended();
    if (added != null && mounted) {
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(l.currentUserAdded(added))));
    }
  }

  void _applyNetworks(HostState state) {
    final networks = _networks.text.split(RegExp(r'[\s,]+')).where((s) => s.isNotEmpty).toList();
    state.editUnattended((d) => d['source_networks'] = networks);
  }

  Future<void> _share(HostState state, {required bool revoke}) async {
    final l = HostLocalizations.of(context);
    final session = state.ownSessionId;
    if (session == null) {
      return;
    }
    try {
      if (revoke) {
        await state.api.revokePhysicalShare(session);
      } else {
        await state.api.requestPhysicalShare(session, _scope, _minutes * 60);
      }
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(revoke ? l.shareRevoked : l.shareGranted)));
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(agentErrorText(context, e))));
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = HostLocalizations.of(context);
    final state = HostScope.of(context);
    final cfg = state.unattended;
    final windows = ((cfg['time_windows'] as List?) ?? const []).cast<Map<String, dynamic>>();
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        SectionCard(
          title: l.unattendedTitle,
          children: [
            if (!state.unattendedReadable) Text(l.unattendedNotReadable, style: Theme.of(context).textTheme.bodySmall),
            SwitchListTile(
              contentPadding: EdgeInsets.zero,
              value: cfg['enabled'] as bool? ?? false,
              onChanged: (v) => _setEnabled(state, v),
              title: Text(l.unattendedEnabled),
              subtitle: Text(l.unattendedEnabledHelp),
            ),
            const SizedBox(height: 8),
            const _Principals(),
            const Divider(height: 32),
            TextField(
              controller: _networks,
              minLines: 2,
              maxLines: 6,
              decoration: InputDecoration(labelText: l.sourceNetworks, helperText: l.sourceNetworksHelp),
              onChanged: (_) => _applyNetworks(state),
            ),
            const SizedBox(height: 12),
            Text(l.timeWindows, style: Theme.of(context).textTheme.titleSmall),
            for (var i = 0; i < windows.length; i++) _WindowEditor(index: i, window: windows[i]),
            Align(
              alignment: Alignment.centerLeft,
              child: TextButton.icon(
                onPressed: () => state.editUnattended(
                  (d) => (d['time_windows'] as List).add({
                    'days': ['mon', 'tue', 'wed', 'thu', 'fri'],
                    'start': '08:00',
                    'end': '18:00',
                  }),
                ),
                icon: const Icon(Icons.add),
                label: Text(l.addWindow),
              ),
            ),
            Align(
              alignment: Alignment.centerRight,
              child: FilledButton.icon(
                onPressed: state.unattendedReadable ? () => saveUnattended(context) : null,
                icon: const Icon(Icons.save_outlined),
                label: Text(l.save),
              ),
            ),
          ],
        ),
        SectionCard(
          title: l.assistedTitle,
          children: [
            Text(l.assistedHelp),
            const SizedBox(height: 8),
            if (state.ownSessionId == null)
              Text(l.noOwnSession)
            else ...[
              SegmentedButton<String>(
                segments: [
                  ButtonSegment(value: 'view_only', label: Text(l.shareViewOnly)),
                  ButtonSegment(value: 'control', label: Text(l.shareControl)),
                ],
                selected: {_scope},
                onSelectionChanged: (s) => setState(() => _scope = s.first),
              ),
              const SizedBox(height: 8),
              DropdownButtonFormField<int>(
                isExpanded: true,
                initialValue: _minutes,
                decoration: InputDecoration(labelText: l.shareDuration),
                items: [
                  for (final m in [15, 30, 60, 120]) DropdownMenuItem(value: m, child: Text(l.minutes(m))),
                ],
                onChanged: (m) => setState(() => _minutes = m ?? 30),
              ),
              const SizedBox(height: 8),
              Wrap(
                spacing: 8,
                children: [
                  FilledButton.icon(
                    onPressed: () => _share(state, revoke: false),
                    icon: const Icon(Icons.screen_share_outlined),
                    label: Text(l.shareMySession),
                  ),
                  OutlinedButton.icon(
                    onPressed: () => _share(state, revoke: true),
                    icon: const Icon(Icons.stop_screen_share_outlined),
                    label: Text(l.revokeShare),
                  ),
                ],
              ),
            ],
          ],
        ),
      ],
    );
  }
}

class _WindowEditor extends StatelessWidget {
  const _WindowEditor({required this.index, required this.window});

  final int index;
  final Map<String, dynamic> window;

  @override
  Widget build(BuildContext context) {
    final l = HostLocalizations.of(context);
    final state = HostScope.read(context);
    final days = ((window['days'] as List?) ?? const []).cast<String>();
    void update(void Function(Map<String, dynamic> w) change) =>
        state.editUnattended((d) => change((d['time_windows'] as List)[index] as Map<String, dynamic>));
    return Card(
      margin: const EdgeInsets.symmetric(vertical: 6),
      child: Padding(
        padding: const EdgeInsets.all(8),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Wrap(
              spacing: 4,
              children: [
                for (final day in _days)
                  FilterChip(
                    label: Text(l.weekday(day)),
                    selected: days.contains(day),
                    onSelected: (on) => update((w) {
                      final list = ((w['days'] as List?) ?? []).cast<String>().toList();
                      on ? list.add(day) : list.remove(day);
                      w['days'] = _days.where(list.contains).toList();
                    }),
                  ),
              ],
            ),
            Row(
              children: [
                Expanded(
                  child: _TimeField(
                    label: l.windowStart,
                    value: '${window['start'] ?? '08:00'}',
                    onChanged: (v) => update((w) => w['start'] = v.trim()),
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: _TimeField(
                    label: l.windowEnd,
                    value: '${window['end'] ?? '18:00'}',
                    onChanged: (v) => update((w) => w['end'] = v.trim()),
                  ),
                ),
                IconButton(
                  tooltip: l.remove,
                  icon: const Icon(Icons.delete_outline),
                  onPressed: () => state.editUnattended((d) => (d['time_windows'] as List).removeAt(index)),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

/// Sem chave estável por janela, o Flutter reaproveita o campo de uma janela para a seguinte quando outra é
/// removida ou a configuração é relida; com `initialValue`, o horário antigo ficaria na tela.
class _TimeField extends StatefulWidget {
  const _TimeField({required this.label, required this.value, required this.onChanged});

  final String label;
  final String value;
  final ValueChanged<String> onChanged;

  @override
  State<_TimeField> createState() => _TimeFieldState();
}

class _TimeFieldState extends State<_TimeField> {
  late final _controller = TextEditingController(text: widget.value);

  @override
  void didUpdateWidget(_TimeField oldWidget) {
    super.didUpdateWidget(oldWidget);
    // A própria digitação volta igual (sem os espaços das pontas) e não mexe no cursor.
    if (_controller.text.trim() != widget.value) {
      _controller.text = widget.value;
    }
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => TextField(
    controller: _controller,
    decoration: InputDecoration(labelText: widget.label),
    onChanged: widget.onChanged,
  );
}

/// Titulares do acesso não assistido, com nome e número, numa lista com rolagem e busca: com contas de
/// domínio a lista cresce, e achar quem remover precisa ser fácil.
class _Principals extends StatefulWidget {
  const _Principals();

  @override
  State<_Principals> createState() => _PrincipalsState();
}

class _PrincipalsState extends State<_Principals> {
  final _search = TextEditingController();
  final _input = TextEditingController();
  final _inputFocus = FocusNode();
  bool _group = false;
  String? _message;
  List<String> _users = const [];
  List<String> _groups = const [];

  @override
  void initState() {
    super.initState();
    unawaited(_loadSuggestions());
  }

  Future<void> _loadSuggestions() async {
    final ctl = HostScope.read(context).ctl;
    final users = await ctl.listPrincipals('passwd');
    final groups = await ctl.listPrincipals('group');
    if (mounted) {
      setState(() {
        _users = users;
        _groups = groups;
      });
    }
  }

  @override
  void dispose() {
    _search.dispose();
    _input.dispose();
    _inputFocus.dispose();
    super.dispose();
  }

  Future<void> _add() async {
    final l = HostLocalizations.of(context);
    final state = HostScope.read(context);
    final text = _input.text.trim();
    if (text.isEmpty) {
      return;
    }
    final group = _group;
    final id = await state.ctl.resolveId(group ? 'group' : 'passwd', text);
    if (!mounted) {
      return;
    }
    final current = ((state.unattended[group ? 'allowed_gids' : 'allowed_uids'] as List?) ?? const []).cast<int>();
    setState(() {
      if (id == null) {
        _message = l.principalNotFound(text);
      } else if (current.contains(id)) {
        _message = l.principalAlready(text);
      } else {
        state.addPrincipal(group: group, id: id, name: int.tryParse(text) == null ? text : null);
        _input.clear();
        _message = null;
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final l = HostLocalizations.of(context);
    final theme = Theme.of(context);
    final state = HostScope.of(context);
    final uids = ((state.unattended['allowed_uids'] as List?) ?? const []).cast<int>();
    final gids = ((state.unattended['allowed_gids'] as List?) ?? const []).cast<int>();
    final entries = [
      for (final uid in uids) (group: false, id: uid, name: state.principalNames['u:$uid']),
      for (final gid in gids) (group: true, id: gid, name: state.principalNames['g:$gid']),
    ];
    final query = _search.text.trim().toLowerCase();
    final shown = query.isEmpty
        ? entries
        : entries.where((e) => '${e.name ?? ''} ${e.id}'.toLowerCase().contains(query)).toList();
    final suggestions = _group ? _groups : _users;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(l.principalsTitle, style: theme.textTheme.titleSmall),
        Text(l.principalsHelp, style: theme.textTheme.bodySmall),
        const SizedBox(height: 8),
        TextField(
          controller: _search,
          decoration: InputDecoration(
            isDense: true,
            prefixIcon: const Icon(Icons.search),
            labelText: l.principalsSearch,
            suffixIcon: query.isEmpty
                ? null
                : IconButton(
                    tooltip: l.clearSearch,
                    icon: const Icon(Icons.clear),
                    onPressed: () => setState(_search.clear),
                  ),
          ),
          onChanged: (_) => setState(() {}),
        ),
        const SizedBox(height: 8),
        DecoratedBox(
          decoration: BoxDecoration(
            border: Border.all(color: theme.colorScheme.outlineVariant),
            borderRadius: BorderRadius.circular(12),
          ),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxHeight: 280),
            child: shown.isEmpty
                ? Padding(
                    padding: const EdgeInsets.all(16),
                    child: Text(entries.isEmpty ? l.principalsEmpty : l.principalsNoMatch(_search.text.trim())),
                  )
                : Scrollbar(
                    child: ListView.separated(
                      shrinkWrap: true,
                      primary: false,
                      itemCount: shown.length,
                      separatorBuilder: (_, _) => const Divider(height: 1),
                      itemBuilder: (context, i) {
                        final e = shown[i];
                        final label = e.name ?? (e.group ? l.groupId(e.id) : l.userId(e.id));
                        final you = !e.group && e.id == state.currentUser?.uid;
                        return ListTile(
                          dense: true,
                          leading: CircleAvatar(
                            radius: 16,
                            child: Icon(e.group ? Icons.group_outlined : Icons.person_outline, size: 18),
                          ),
                          title: Text(you ? '$label (${l.principalYou})' : label),
                          subtitle: Text(e.group ? l.principalGid(e.id) : l.principalUid(e.id)),
                          trailing: IconButton(
                            tooltip: l.principalRemove(label),
                            icon: const Icon(Icons.delete_outline),
                            onPressed: () => state.removePrincipal(group: e.group, id: e.id),
                          ),
                        );
                      },
                    ),
                  ),
          ),
        ),
        Padding(
          padding: const EdgeInsets.only(top: 4),
          child: Text(l.principalsCount(uids.length, gids.length), style: theme.textTheme.bodySmall),
        ),
        const SizedBox(height: 12),
        Wrap(
          spacing: 12,
          runSpacing: 8,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            SegmentedButton<bool>(
              segments: [
                ButtonSegment(value: false, icon: const Icon(Icons.person_outline), label: Text(l.principalUser)),
                ButtonSegment(value: true, icon: const Icon(Icons.group_outlined), label: Text(l.principalGroup)),
              ],
              selected: {_group},
              onSelectionChanged: (s) => setState(() => _group = s.first),
            ),
            SizedBox(
              width: 280,
              child: Autocomplete<String>(
                textEditingController: _input,
                focusNode: _inputFocus,
                optionsBuilder: (value) {
                  final text = value.text.trim().toLowerCase();
                  return text.isEmpty ? const <String>[] : suggestions.where((n) => n.toLowerCase().contains(text));
                },
                fieldViewBuilder: (context, controller, focus, onSubmitted) => TextField(
                  controller: controller,
                  focusNode: focus,
                  decoration: InputDecoration(isDense: true, labelText: l.principalNameOrId),
                  onSubmitted: (_) {
                    onSubmitted();
                    unawaited(_add());
                  },
                ),
              ),
            ),
            FilledButton.tonalIcon(
              onPressed: () => unawaited(_add()),
              icon: const Icon(Icons.add),
              label: Text(l.principalAdd),
            ),
          ],
        ),
        if (_message != null)
          Padding(
            padding: const EdgeInsets.only(top: 4),
            child: Text(_message!, style: TextStyle(color: theme.colorScheme.error)),
          ),
      ],
    );
  }
}
