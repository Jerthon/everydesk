import 'dart:async';

import 'package:cupertino_ui/cupertino_ui.dart' show GlobalCupertinoLocalizations;
import 'package:everydesk_host/everydesk_host.dart';
import 'package:flutter_localizations/flutter_localizations.dart' show GlobalWidgetsLocalizations;
import 'package:material_ui/material_ui.dart';

import '../../l10n/app_localizations.dart';

import '../ui/home_screen.dart';
import '../ui/prompt_handler.dart';
import '../ui/widgets/common.dart';
import '../ui/widgets/language.dart';
import 'services.dart';
import 'theme.dart';
import 'tray.dart';

/// Delegates montados à mão: os do gen-l10n apontam para as localizações antigas do pacote
/// flutter, que os widgets do material_ui não enxergam.
const List<LocalizationsDelegate<Object?>> appLocalizationsDelegates = [
  AppLocalizations.delegate,
  HostLocalizations.delegate,
  GlobalMaterialLocalizations.delegate,
  GlobalCupertinoLocalizations.delegate,
  GlobalWidgetsLocalizations.delegate,
];

class EverydeskApp extends StatefulWidget {
  const EverydeskApp({super.key, required this.services, this.host, this.background = false, this.notifier});

  final AppServices services;

  /// Lado "Este computador"; nulo onde não há o agente do EveryDesk (Windows, Android).
  final HostState? host;

  /// Aberto pelo login só na bandeja (`--background`).
  final bool background;

  /// Notificações da bandeja; por padrão, as do desktop pelo D-Bus.
  final DesktopNotifier? notifier;

  @override
  State<EverydeskApp> createState() => _EverydeskAppState();
}

class _EverydeskAppState extends State<EverydeskApp> with WidgetsBindingObserver {
  final _navigatorKey = GlobalKey<NavigatorState>(debugLabel: 'navegador');
  bool _visible = true;

  @override
  void initState() {
    super.initState();
    if (isMobilePlatform) {
      WidgetsBinding.instance.addObserver(this);
      widget.services.sessionOpen.addListener(_keepConnected);
      widget.services.microphoneInSession.addListener(_microphoneChanged);
      widget.services.soundPlaying.addListener(_holdAudioFocus);
      widget.services.bridge.listen(
        onDisconnect: widget.services.disconnectAll,
        onSoundVolume: widget.services.setSoundVolume,
      );
    }
  }

  @override
  void dispose() {
    widget.services.sessionOpen.removeListener(_keepConnected);
    widget.services.microphoneInSession.removeListener(_microphoneChanged);
    widget.services.soundPlaying.removeListener(_holdAudioFocus);
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  void _holdAudioFocus() => unawaited(widget.services.bridge.holdAudioFocus(widget.services.soundPlaying.value));

  void _microphoneChanged() {
    if (widget.services.sessionOpen.value) {
      _keepConnected();
    }
  }

  void _keepConnected() {
    final services = widget.services;
    final l = lookupAppLocalizations(services.locale ?? Locale(systemLanguageCode()));
    unawaited(
      services.bridge.keepConnected(
        services.sessionOpen.value
            ? (
                title: l.sessionOpenNotice,
                text: l.sessionOpenNoticeText,
                disconnect: l.disconnect,
                microphone: services.microphoneInSession.value,
              )
            : null,
      ),
    );
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    // `inactive` é só sem foco (a cortina de notificações, um diálogo do sistema): a tela continua à vista.
    final visible = state == AppLifecycleState.resumed || state == AppLifecycleState.inactive;
    if (visible == _visible) {
      return;
    }
    _visible = visible;
    widget.services.setVisible(visible);
    if (visible && widget.services.sessionOpen.value) {
      // O Android recusa o serviço pedido com o app fora da tela, como numa conexão que abriu durante a saída.
      _keepConnected();
      // Outro aplicativo pode ter ficado com o áudio: com a pessoa de volta à sessão, o som dela volta.
      if (widget.services.soundPlaying.value) {
        _holdAudioFocus();
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final services = widget.services;
    final host = widget.host;
    return AppScope(
      services: services,
      child: ListenableBuilder(
        listenable: services,
        builder: (context, _) {
          final choice = services.prefs.theme;
          final forcedContrast = choice == ThemeChoice.highContrast;
          final app = MaterialApp(
            navigatorKey: _navigatorKey,
            onGenerateTitle: (context) => AppLocalizations.of(context).appTitle,
            debugShowCheckedModeBanner: false,
            theme: forcedContrast ? highContrastTheme(dark: false) : lightTheme(),
            darkTheme: forcedContrast ? highContrastTheme(dark: true) : darkTheme(),
            // Pedido de alto contraste do sistema vale mesmo sem a escolha explícita.
            highContrastTheme: highContrastTheme(dark: false),
            highContrastDarkTheme: highContrastTheme(dark: true),
            themeMode: switch (choice) {
              ThemeChoice.light => ThemeMode.light,
              ThemeChoice.dark => ThemeMode.dark,
              _ => ThemeMode.system,
            },
            locale: services.locale,
            localizationsDelegates: appLocalizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            localeListResolutionCallback: resolveSystemLocale,
            builder: (context, child) {
              final content = PromptHandler(navigatorKey: _navigatorKey, child: child!);
              // A bandeja existe onde existe o agente: ela mostra a privacidade desta sessão.
              return host == null
                  ? content
                  : AppTray(
                      host: host,
                      navigatorKey: _navigatorKey,
                      background: widget.background,
                      notifier: widget.notifier,
                      child: content,
                    );
            },
            home: host == null ? const HomeScreen() : const MainShell(),
          );
          // Acima do MaterialApp para as rotas e diálogos das telas do host também enxergarem o estado.
          return host == null ? app : HostScope(state: host, child: app);
        },
      ),
    );
  }
}

/// Os dois lados do app num lugar só: acessar outros computadores e deixar este ser acessado.
class MainShell extends StatefulWidget {
  const MainShell({super.key});

  @override
  State<MainShell> createState() => _MainShellState();
}

class _MainShellState extends State<MainShell> {
  int _index = 0;

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    return Scaffold(
      body: KeyedSubtree(
        key: ValueKey(_index),
        child: _index == 0 ? const HomeScreen() : const HostHome(actions: [LanguageButton()]),
      ),
      bottomNavigationBar: NavigationBar(
        selectedIndex: _index,
        onDestinationSelected: (i) => setState(() => _index = i),
        destinations: [
          NavigationDestination(icon: const Icon(Icons.cast_connected_outlined), label: l.navAccess),
          NavigationDestination(icon: const Icon(Icons.computer_outlined), label: l.navThisComputer),
        ],
      ),
    );
  }
}

/// Mostrada quando a biblioteca do núcleo não carrega: sem ela não há o que operar com segurança.
class StartupErrorApp extends StatelessWidget {
  const StartupErrorApp({super.key, required this.error});

  final Object? error;

  @override
  Widget build(BuildContext context) => MaterialApp(
    debugShowCheckedModeBanner: false,
    theme: lightTheme(),
    darkTheme: darkTheme(),
    localizationsDelegates: appLocalizationsDelegates,
    supportedLocales: AppLocalizations.supportedLocales,
    home: Builder(
      builder: (context) {
        final l = AppLocalizations.of(context);
        return Scaffold(
          body: Center(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 560),
              child: Padding(
                padding: const EdgeInsets.all(24),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const BrandLogo(height: 64),
                    const SizedBox(height: 24),
                    Text(l.startupErrorTitle, style: Theme.of(context).textTheme.headlineSmall),
                    const SizedBox(height: 12),
                    Text(l.startupErrorBody),
                    const SizedBox(height: 12),
                    SelectableText('$error', style: Theme.of(context).textTheme.bodySmall),
                  ],
                ),
              ),
            ),
          ),
        );
      },
    ),
  );
}
