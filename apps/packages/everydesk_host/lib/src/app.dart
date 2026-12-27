import 'dart:async';

import 'package:cupertino_ui/cupertino_ui.dart' show GlobalCupertinoLocalizations;
import 'package:flutter/services.dart';
import 'package:flutter_localizations/flutter_localizations.dart' show GlobalWidgetsLocalizations;
import 'package:material_ui/material_ui.dart';

import '../l10n/host_localizations.dart';
import 'host_state.dart';
import 'screens/access_screen.dart';
import 'screens/sessions_screen.dart';
import 'screens/status_screen.dart';
import 'screens/system_screens.dart';
import 'theme.dart';
import 'widgets.dart';

/// Os delegates do gen-l10n apontam para as localizações antigas do pacote flutter, que os
/// widgets do material_ui não enxergam.
const List<LocalizationsDelegate<Object?>> hostLocalizationsDelegates = [
  HostLocalizations.delegate,
  GlobalMaterialLocalizations.delegate,
  GlobalCupertinoLocalizations.delegate,
  GlobalWidgetsLocalizations.delegate,
];

class HostApp extends StatelessWidget {
  const HostApp({super.key, required this.state, this.locale});

  final HostState state;
  final Locale? locale;

  @override
  Widget build(BuildContext context) => HostScope(
    state: state,
    child: MaterialApp(
      onGenerateTitle: (context) => HostLocalizations.of(context).appTitle,
      debugShowCheckedModeBanner: false,
      theme: lightTheme(),
      darkTheme: darkTheme(),
      highContrastTheme: highContrastTheme(dark: false),
      highContrastDarkTheme: highContrastTheme(dark: true),
      locale: locale,
      localizationsDelegates: hostLocalizationsDelegates,
      supportedLocales: HostLocalizations.supportedLocales,
      home: const HostHome(),
    ),
  );
}

class HostHome extends StatefulWidget {
  const HostHome({super.key, this.actions = const []});

  /// Ações do app que embute estas telas (o idioma, no EveryDesk), antes do recarregar.
  final List<Widget> actions;

  @override
  State<HostHome> createState() => _HostHomeState();
}

class _HostHomeState extends State<HostHome> {
  int _index = 0;

  @override
  void initState() {
    super.initState();
    // Depois do primeiro quadro: `refresh` notifica ouvintes e não pode rodar durante o build.
    WidgetsBinding.instance.addPostFrameCallback((_) => unawaited(HostScope.read(context).refresh()));
  }

  @override
  Widget build(BuildContext context) {
    final l = HostLocalizations.of(context);
    final state = HostScope.of(context);
    final destinations = <(IconData, String, Widget)>[
      (Icons.dashboard_outlined, l.navStatus, const StatusScreen()),
      (Icons.desktop_windows_outlined, l.navSessions, const SessionsScreen()),
      (Icons.verified_user_outlined, l.navAccess, const AccessScreen()),
      (Icons.perm_camera_mic_outlined, l.navMedia, const MediaScreen()),
      (Icons.power_settings_new, l.navPower, const PowerScreen()),
      (Icons.network_check, l.navConnectivity, const ConnectivityScreen()),
      (Icons.receipt_long_outlined, l.navAudit, const AuditScreen()),
    ];
    return CallbackShortcuts(
      bindings: {
        const SingleActivator(LogicalKeyboardKey.keyR, control: true): () => unawaited(state.refresh()),
        const SingleActivator(LogicalKeyboardKey.f5): () => unawaited(state.refresh()),
      },
      child: Scaffold(
        appBar: AppBar(
          title: Row(children: [const BrandLogo(), const SizedBox(width: 12), Text(l.appSubtitle)]),
          actions: [
            if (state.loading)
              const Padding(
                padding: EdgeInsets.all(16),
                child: SizedBox.square(dimension: 20, child: CircularProgressIndicator(strokeWidth: 2)),
              ),
            ...widget.actions,
            IconButton(tooltip: '${l.refresh} (Ctrl+R)', icon: const Icon(Icons.refresh), onPressed: state.refresh),
          ],
        ),
        body: Row(
          children: [
            NavigationRail(
              selectedIndex: _index,
              labelType: NavigationRailLabelType.all,
              onDestinationSelected: (i) => setState(() => _index = i),
              destinations: [
                for (final (icon, label, _) in destinations)
                  NavigationRailDestination(icon: Icon(icon), label: Text(label)),
              ],
            ),
            const VerticalDivider(width: 1),
            Expanded(
              child: FocusTraversalGroup(
                child: KeyedSubtree(key: ValueKey(_index), child: destinations[_index].$3),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
