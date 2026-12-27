/// Telas "Este computador" do app EveryDesk: estado e configuração do Agent Host pela API D-Bus do
/// everydesk-agentd. Toda ação sensível passa pelo polkit do agente.
library;

export 'l10n/host_localizations.dart' show HostLocalizations;
export 'src/agent_api.dart' show AgentApi, AgentError, DbusAgentApi, ShareRequest;
export 'src/notifications.dart' show DbusDesktopNotifier, DesktopNotifier;
export 'src/app.dart' show HostApp, HostHome, hostLocalizationsDelegates;
export 'src/host_state.dart' show CtlRunner, HostScope, HostState, handoffKey;
export 'src/secret_clipboard.dart' show SecretClipboard;
export 'src/systemd.dart'
    show ServiceAction, ServiceControl, ServiceError, ServiceUnit, SystemdServiceControl, UnitState;
