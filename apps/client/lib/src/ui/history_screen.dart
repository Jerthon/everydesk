import 'dart:async';

import 'package:intl/intl.dart';
import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';
import '../app/services.dart';
import '../core/models.dart';
import 'widgets/common.dart';

/// Histórico pessoal, guardado só neste dispositivo por até 90 dias.
class HistoryScreen extends StatefulWidget {
  const HistoryScreen({super.key});

  @override
  State<HistoryScreen> createState() => _HistoryScreenState();
}

class _HistoryScreenState extends State<HistoryScreen> {
  List<HistoryRecord>? _records;
  Map<String, String> _names = const {};
  Object? _error;

  @override
  void initState() {
    super.initState();
    unawaited(_load());
  }

  Future<void> _load() async {
    final core = AppScope.read(context).core;
    try {
      final records = await core.history(limit: 500);
      final profiles = await core.listProfiles();
      if (mounted) {
        setState(() {
          _records = records;
          _names = {for (final p in profiles) p.id: p.name};
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() => _error = e);
      }
    }
  }

  Future<void> _clear() async {
    final l = AppLocalizations.of(context);
    final core = AppScope.read(context).core;
    final ok = await confirm(context, title: l.clearHistoryTitle, body: l.clearHistoryBody, action: l.clearHistory);
    if (ok) {
      await core.clearHistory();
      await _load();
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final format = DateFormat.yMd(Localizations.localeOf(context).toLanguageTag()).add_Hms();
    return Scaffold(
      appBar: AppBar(
        title: Text(l.historyTitle),
        actions: [
          IconButton(
            tooltip: l.clearHistory,
            icon: const Icon(Icons.delete_sweep_outlined),
            onPressed: (_records?.isEmpty ?? true) ? null : _clear,
          ),
        ],
      ),
      body: _error != null
          ? Padding(
              padding: const EdgeInsets.all(16),
              child: ReasonCard(code: null, detail: _error.toString()),
            )
          : _records == null
          ? Center(child: CircularProgressIndicator(semanticsLabel: l.loading))
          : _records!.isEmpty
          ? Center(child: Text(l.historyEmpty))
          : ListView(
              padding: const EdgeInsets.all(16),
              children: [
                Text(l.historyRetentionNote, style: Theme.of(context).textTheme.bodySmall),
                const SizedBox(height: 8),
                for (final r in _records!)
                  ListTile(
                    leading: Icon(_icon(r.event)),
                    title: Text(l.historyEvent(r.event)),
                    subtitle: Text(
                      [
                        _names[r.profileId] ?? l.profileRemoved,
                        if (r.ts != null) format.format(r.ts!),
                        if (r.code != null) r.code!,
                      ].join(' · '),
                    ),
                  ),
              ],
            ),
    );
  }

  IconData _icon(String event) => switch (event) {
    'session_established' => Icons.login,
    'session_ended' => Icons.logout,
    'stage_failed' || 'reconnect_gave_up' => Icons.error_outline,
    'certificate_pinned' => Icons.push_pin_outlined,
    'certificate_rejected' => Icons.gpp_bad_outlined,
    'vault_unavailable' => Icons.key_off_outlined,
    _ => Icons.play_arrow_outlined,
  };
}
