import 'dart:async';

import 'package:flutter/services.dart';
import 'package:intl/intl.dart';
import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';
import '../app/services.dart';
import '../core/core_api.dart';
import '../core/models.dart';
import 'connect_screen.dart';
import 'control_plane.dart';
import 'history_screen.dart';
import 'mobile_session_screen.dart';
import 'profile_editor_screen.dart';
import 'settings_screen.dart';
import 'ssh_screen.dart';
import 'widgets/common.dart';
import 'widgets/language.dart';

/// Início e favoritos.
class HomeScreen extends StatefulWidget {
  const HomeScreen({super.key});

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _NewProfileIntent extends Intent {
  const _NewProfileIntent();
}

class _SearchIntent extends Intent {
  const _SearchIntent();
}

class _HomeScreenState extends State<HomeScreen> {
  List<ProfileSummary> _profiles = const [];

  /// No celular: os últimos perfis com sessão aberta, do mais recente.
  List<(ProfileSummary, DateTime?)> _recent = const [];

  /// No celular: a aba dos últimos acessos, a primeira quando há algum; a outra lista os computadores salvos.
  bool _showRecent = true;
  Object? _loadError;
  bool _loading = true;
  String _filter = '';
  final _searchFocus = FocusNode(debugLabel: 'busca');

  @override
  void initState() {
    super.initState();
    unawaited(_reload());
  }

  @override
  void dispose() {
    _searchFocus.dispose();
    super.dispose();
  }

  Future<void> _reload() async {
    final services = AppScope.read(context);
    try {
      final profiles = await services.core.listProfiles();
      profiles.sort((a, b) => a.name.toLowerCase().compareTo(b.name.toLowerCase()));
      final recent = isMobilePlatform ? await _recentProfiles(services.core, profiles) : _recent;
      if (!mounted) {
        return;
      }
      setState(() {
        _profiles = profiles;
        _recent = recent;
        _loadError = null;
        _loading = false;
      });
    } catch (e) {
      if (mounted) {
        setState(() {
          _loadError = e;
          _loading = false;
        });
      }
    }
  }

  /// Do histórico deste aparelho, que só guarda o id do perfil: perfil apagado sai da lista.
  static Future<List<(ProfileSummary, DateTime?)>> _recentProfiles(CoreApi core, List<ProfileSummary> profiles) async {
    final List<HistoryRecord> records;
    try {
      records = await core.history(limit: 500);
    } catch (_) {
      // Sem o histórico a tela segue só com os computadores salvos.
      return const [];
    }
    final epoch = DateTime.fromMillisecondsSinceEpoch(0);
    records.sort((a, b) => (b.ts ?? epoch).compareTo(a.ts ?? epoch));
    final byId = {for (final p in profiles) p.id: p};
    final seen = <String>{};
    final recent = <(ProfileSummary, DateTime?)>[];
    for (final record in records) {
      if (record.event != 'session_established' || !seen.add(record.profileId)) {
        continue;
      }
      if (byId[record.profileId] case final profile?) {
        recent.add((profile, record.ts));
      }
      if (recent.length == 5) {
        break;
      }
    }
    return recent;
  }

  Future<void> _edit([ProfileSummary? profile]) async {
    final saved = await Navigator.of(context)
        .push<bool>(MaterialPageRoute(builder: (_) => ProfileEditorScreen(profileId: profile?.id)));
    if (saved ?? false) {
      await _reload();
    }
  }

  Future<void> _connect(ProfileSummary profile) async {
    final services = AppScope.read(context);
    final l = AppLocalizations.of(context);
    SessionMode? mode;
    // Com a sessão no ar, Conectar volta para ela: não há modo a escolher.
    if (profile.sessionModes.length > 1 && !(services.latestFor(profile.id)?.isActive ?? false)) {
      mode = await chooseMode(context, profile.sessionModes);
      if (mode == null || !mounted) {
        return;
      }
    }
    try {
      final controller = await services.connect(profile, desktop: deviceDesktop(context), mode: mode);
      if (!mounted) {
        return;
      }
      final Widget screen = controller.phase == ConnectionPhase.connected
          ? sessionScreenFor(controller)
          : ConnectScreen(controller: controller);
      await Navigator.of(context).push(MaterialPageRoute(builder: (_) => screen));
      if (isMobilePlatform && mounted) {
        await _reload();
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text('${l.connectFailed}: ${errorText(context, e)}')));
      }
    }
  }

  Future<void> _delete(ProfileSummary profile) async {
    final l = AppLocalizations.of(context);
    final services = AppScope.read(context);
    final ok = await confirm(
      context,
      title: l.deleteProfileTitle,
      body: l.deleteProfileBody(profile.name),
      action: l.delete,
    );
    if (!ok) {
      return;
    }
    try {
      await services.core.deleteProfile(profile.id);
      await _reload();
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(errorText(context, e))));
      }
    }
  }

  Future<void> _export(ProfileSummary profile) async {
    final l = AppLocalizations.of(context);
    final services = AppScope.read(context);
    final json = await services.core.exportProfile(profile.id);
    await Clipboard.setData(ClipboardData(text: json));
    if (mounted) {
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(l.profileExported)));
    }
  }

  Future<void> _import() async {
    final l = AppLocalizations.of(context);
    final services = AppScope.read(context);
    final data = await Clipboard.getData(Clipboard.kTextPlain);
    final text = data?.text?.trim() ?? '';
    if (text.isEmpty) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(l.importEmptyClipboard)));
      }
      return;
    }
    try {
      await services.core.importProfile(text);
      await _reload();
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(l.profileImported)));
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text('${l.importFailed}: ${errorText(context, e)}')));
      }
    }
  }

  void _open(Widget screen) => Navigator.of(context).push(MaterialPageRoute(builder: (_) => screen));

  /// Na barra estreita do celular só cabem o histórico e as configurações; o resto vai para o menu.
  List<Widget> _mobileActions(AppLocalizations l) => [
    IconButton(tooltip: l.historyTitle, icon: const Icon(Icons.history), onPressed: () => _open(const HistoryScreen())),
    IconButton(
      tooltip: l.settingsTitle,
      icon: const Icon(Icons.settings_outlined),
      onPressed: () => _open(const SettingsScreen()),
    ),
    PopupMenuButton<String>(
      tooltip: l.moreActions,
      onSelected: (value) => switch (value) {
        'import' => _import(),
        'ssh' => _open(const SshScreen()),
        _ => null,
      },
      itemBuilder: (_) => [
        PopupMenuItem(value: 'import', child: Text(l.importProfile)),
        PopupMenuItem(value: 'ssh', child: Text(l.sshTitle)),
      ],
    ),
  ];

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final visible = _profiles
        .where((p) => _filter.isEmpty || '${p.name} ${p.host}'.toLowerCase().contains(_filter.toLowerCase()))
        .toList();
    return Shortcuts(
      shortcuts: const {
        SingleActivator(LogicalKeyboardKey.keyN, control: true): _NewProfileIntent(),
        SingleActivator(LogicalKeyboardKey.keyF, control: true): _SearchIntent(),
      },
      child: Actions(
        actions: {
          _NewProfileIntent: CallbackAction<_NewProfileIntent>(onInvoke: (_) => _edit()),
          _SearchIntent: CallbackAction<_SearchIntent>(onInvoke: (_) => _searchFocus.requestFocus()),
        },
        child: Focus(
          autofocus: true,
          child: Scaffold(
            appBar: AppBar(
              title: const BrandLogo(height: 36),
              actions: isMobilePlatform
                  ? _mobileActions(l)
                  : [
                      IconButton(
                        tooltip: l.importProfile,
                        icon: const Icon(Icons.content_paste_go),
                        onPressed: _import,
                      ),
                      IconButton(
                        tooltip: l.sshTitle,
                        icon: const Icon(Icons.terminal),
                        onPressed: () => _open(const SshScreen()),
                      ),
                      IconButton(
                        tooltip: l.historyTitle,
                        icon: const Icon(Icons.history),
                        onPressed: () => _open(const HistoryScreen()),
                      ),
                      const LanguageButton(),
                      IconButton(
                        tooltip: l.settingsTitle,
                        icon: const Icon(Icons.settings_outlined),
                        onPressed: () => _open(const SettingsScreen()),
                      ),
                    ],
            ),
            floatingActionButton: FloatingActionButton.extended(
              onPressed: () => _edit(),
              icon: const Icon(Icons.add),
              label: Text(l.newConnection),
              tooltip: '${l.newConnection} (Ctrl+N)',
            ),
            body: SafeArea(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Padding(
                    padding: const EdgeInsets.fromLTRB(16, 16, 16, 8),
                    child: TextField(
                      focusNode: _searchFocus,
                      decoration: InputDecoration(
                        prefixIcon: const Icon(Icons.search),
                        labelText: l.searchConnections,
                        hintText: isMobilePlatform ? null : 'Ctrl+F',
                      ),
                      onChanged: (value) => setState(() => _filter = value),
                    ),
                  ),
                  Expanded(child: _body(l, visible)),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _body(AppLocalizations l, List<ProfileSummary> visible) {
    if (_loading) {
      return Center(child: CircularProgressIndicator(semanticsLabel: l.loading));
    }
    if (_loadError != null) {
      return ListView(
        padding: const EdgeInsets.all(16),
        children: [
          ReasonCard(
            code: _loadError is EdError ? (_loadError! as EdError).code : null,
            fallbackMessage: l.profilesLoadFailed,
            detail: _loadError.toString(),
            actions: [OutlinedButton(onPressed: _reload, child: Text(l.retry))],
          ),
        ],
      );
    }
    final services = AppScope.of(context);
    final corporate = services.cpStatus.enrolled;
    if (_profiles.isEmpty) {
      return ListView(
        padding: const EdgeInsets.only(top: 8),
        children: [
          if (corporate) const CorporateHostsSection(),
          Padding(
            padding: const EdgeInsets.all(32),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                Image.asset('assets/brand/mark.png', height: 96, excludeFromSemantics: true),
                const SizedBox(height: 16),
                Text(l.emptyProfilesTitle, style: Theme.of(context).textTheme.titleLarge, textAlign: TextAlign.center),
                const SizedBox(height: 8),
                Text(l.emptyProfilesBody, textAlign: TextAlign.center),
              ],
            ),
          ),
        ],
      );
    }
    if (isMobilePlatform) {
      return _mobileList(l, visible, corporate);
    }
    final offset = corporate ? 1 : 0;
    return ListView.builder(
      padding: const EdgeInsets.fromLTRB(0, 8, 0, 96),
      itemCount: visible.length + offset,
      itemBuilder: (context, index) {
        if (index < offset) {
          return const CorporateHostsSection();
        }
        final profile = visible[index - offset];
        return Padding(
          padding: const EdgeInsets.symmetric(horizontal: 16),
          child: _ProfileTile(
            profile: profile,
            connection: services.latestFor(profile.id),
            onConnect: () => _connect(profile),
            onEdit: () => _edit(profile),
            onDelete: () => _delete(profile),
            onExport: () => _export(profile),
          ),
        );
      },
    );
  }

  /// Celular: últimos acessos e computadores salvos em abas, em cartões estreitos. Empilhadas, as duas listas
  /// repetiam os mesmos computadores e empurravam os salvos para longe.
  Widget _mobileList(AppLocalizations l, List<ProfileSummary> visible, bool corporate) {
    final services = AppScope.of(context);
    final format = DateFormat.yMd(Localizations.localeOf(context).toLanguageTag()).add_Hm();
    Widget tile(ProfileSummary profile, {DateTime? lastAccess}) => Padding(
      padding: const EdgeInsets.symmetric(horizontal: 12),
      child: _ProfileTile(
        profile: profile,
        connection: services.latestFor(profile.id),
        compact: true,
        lastAccess: lastAccess == null ? null : l.lastAccessAt(format.format(lastAccess)),
        onConnect: () => _connect(profile),
        onEdit: () => _edit(profile),
        onDelete: () => _delete(profile),
        onExport: () => _export(profile),
      ),
    );
    final recent = _filter.isEmpty ? _recent : const <(ProfileSummary, DateTime?)>[];
    final showRecent = recent.isNotEmpty && _showRecent;
    return ListView(
      padding: const EdgeInsets.only(bottom: 96),
      children: [
        if (corporate) const CorporateHostsSection(),
        if (recent.isNotEmpty)
          Padding(
            padding: const EdgeInsets.fromLTRB(12, 8, 12, 4),
            child: SegmentedButton<bool>(
              segments: [
                ButtonSegment(value: true, label: Text(l.recentAccesses)),
                ButtonSegment(value: false, label: Text(l.savedHosts)),
              ],
              selected: {showRecent},
              showSelectedIcon: false,
              onSelectionChanged: (selection) => setState(() => _showRecent = selection.first),
            ),
          ),
        if (showRecent)
          for (final (profile, at) in recent) tile(profile, lastAccess: at)
        else
          for (final profile in visible) tile(profile),
      ],
    );
  }
}

/// Estado da última conexão do perfil; numa falha, o código e o motivo ficam na dica.
class _ConnectionStatus extends StatelessWidget {
  const _ConnectionStatus({required this.controller});

  final ConnectionController controller;

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;
    final c = controller;
    final Widget icon = switch (c.phase) {
      ConnectionPhase.connecting || ConnectionPhase.reconnecting => const SizedBox.square(
        dimension: 14,
        child: CircularProgressIndicator(strokeWidth: 2),
      ),
      ConnectionPhase.connected => Icon(Icons.circle, size: 12, color: Colors.green.shade600),
      ConnectionPhase.failed => Icon(Icons.error_outline, size: 16, color: scheme.error),
      ConnectionPhase.closed => Icon(Icons.circle_outlined, size: 12, color: scheme.outline),
    };
    final status = Row(
      mainAxisSize: MainAxisSize.min,
      children: [icon, const SizedBox(width: 6), Text(l.connectionPhase(c.phase.name))],
    );
    final failure = c.failure;
    if (c.phase != ConnectionPhase.failed || failure == null) {
      return status;
    }
    final entry = AppScope.of(context).catalog
        .lookup(failure.code, languageCode: Localizations.localeOf(context).languageCode);
    return Tooltip(message: '${failure.code}: ${entry?.message ?? failure.message}', child: status);
  }
}

class _ProfileTile extends StatelessWidget {
  const _ProfileTile({
    required this.profile,
    required this.connection,
    required this.onConnect,
    required this.onEdit,
    required this.onDelete,
    required this.onExport,
    this.compact = false,
    this.lastAccess,
  });

  final ProfileSummary profile;
  final ConnectionController? connection;

  /// Celular: sem o botão com texto, que não cabe; tocar no cartão conecta.
  final bool compact;
  final String? lastAccess;
  final VoidCallback onConnect;
  final VoidCallback onEdit;
  final VoidCallback onDelete;
  final VoidCallback onExport;

  @override
  Widget build(BuildContext context) {
    final c = connection;
    // A fase muda sem a lista de conexões mudar: o cartão escuta a própria conexão.
    return c == null ? _card(context) : ListenableBuilder(listenable: c, builder: (context, _) => _card(context));
  }

  Widget _card(BuildContext context) {
    final l = AppLocalizations.of(context);
    final open = connection?.isActive ?? false;
    return Card(
      child: ListTile(
        contentPadding: EdgeInsets.symmetric(horizontal: compact ? 12 : 16, vertical: compact ? 4 : 8),
        leading: Icon(Icons.computer_outlined, size: compact ? 28 : 32),
        title: Text(profile.name),
        subtitle: Wrap(
          crossAxisAlignment: WrapCrossAlignment.center,
          spacing: 8,
          runSpacing: 4,
          children: [
            Text('${profile.host}:${profile.port}'),
            for (final mode in profile.sessionModes) ModeBadge(mode: mode),
            if (profile.hasGateway)
              Tooltip(message: l.viaGateway, child: const Icon(Icons.vpn_lock_outlined, size: 18)),
            if (profile.certificatePinned)
              Tooltip(message: l.certificatePinned, child: const Icon(Icons.verified_user_outlined, size: 18)),
            if (connection case final c?) _ConnectionStatus(controller: c),
            if (lastAccess case final text?) Text(text, style: Theme.of(context).textTheme.bodySmall),
          ],
        ),
        onTap: onConnect,
        trailing: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            if (compact)
              IconButton.filled(
                tooltip: open ? l.openSession : l.connect,
                // A cor de ícone que o ListTile impõe ao trailing venceria a do botão cheio: cinza sobre azul.
                color: Theme.of(context).colorScheme.onPrimary,
                onPressed: onConnect,
                icon: Icon(open ? Icons.open_in_new : Icons.play_arrow),
              )
            else
              FilledButton.icon(
                onPressed: onConnect,
                icon: Icon(open ? Icons.open_in_new : Icons.play_arrow),
                label: Text(open ? l.openSession : l.connect),
              ),
            PopupMenuButton<String>(
              tooltip: l.moreActions,
              onSelected: (value) => switch (value) {
                'edit' => onEdit(),
                'export' => onExport(),
                'delete' => onDelete(),
                _ => null,
              },
              itemBuilder: (_) => [
                PopupMenuItem(value: 'edit', child: Text(l.edit)),
                PopupMenuItem(value: 'export', child: Text(l.exportProfile)),
                PopupMenuItem(value: 'delete', child: Text(l.delete)),
              ],
            ),
          ],
        ),
      ),
    );
  }
}
