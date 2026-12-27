// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'host_localizations.dart';

// ignore_for_file: type=lint

/// The translations for English (`en`).
class HostLocalizationsEn extends HostLocalizations {
  HostLocalizationsEn([String locale = 'en']) : super(locale);

  @override
  String get appTitle => 'EveryDesk';

  @override
  String get appSubtitle => 'This computer';

  @override
  String get accountPasswordConfirm => 'Confirm password';

  @override
  String get accountPasswordConfirmed => 'Password confirmed.';

  @override
  String get accountPasswordField => 'This account\'s password';

  @override
  String get accountPasswordHelp =>
      'mstsc signs in with this account\'s user name and password. EveryDesk keeps only the password hash, taken from the login and the screen unlock. Confirm it here if you have not typed the password since creating the endpoint, or if you changed it in the system settings.';

  @override
  String get accountPasswordMissing => 'Account password not confirmed yet';

  @override
  String get accountPasswordRefused => 'The system refused the password.';

  @override
  String get accountPasswordStored => 'Account password confirmed';

  @override
  String get accountPasswordTitle => 'Account password for remote access';

  @override
  String get acknowledgementAccept =>
      'I have read and accept; the agent records who accepted, when and the text shown.';

  @override
  String get acknowledgementText =>
      'By enabling unattended access, this computer can be accessed remotely with nobody present, by the users, networks and time windows defined here. During access the physical screen stays protected and locked, and every connection is recorded in the audit log. You can revoke it at any time, and revoking ends ongoing sessions.';

  @override
  String get acknowledgementTitle => 'Unattended access acknowledgement';

  @override
  String get addWindow => 'Add time window';

  @override
  String get agentStoppedHelp =>
      'With the agent stopped, this computer does not accept remote access. Starting asks for the administrator password.';

  @override
  String get apply => 'Apply';

  @override
  String get assistedHelp =>
      'Release the physical screen so someone can follow your remote session. The release is temporary, requires your password (polkit) and can be revoked at any time.';

  @override
  String get assistedTitle => 'Assisted access (share my session)';

  @override
  String get auditAll => 'All users (administrator)';

  @override
  String get auditEmpty => 'No events recorded.';

  @override
  String get auditHelp =>
      'By default you see only your own events; seeing all requires administrator authentication.';

  @override
  String get auditTitle => 'Audit log';

  @override
  String get backend => 'Backend';

  @override
  String backendName(String backend) {
    String _temp0 = intl.Intl.selectLogic(backend, {
      'everydesk': 'EveryDesk',
      'krdp': 'KRdp',
      'grd': 'GNOME Remote Desktop',
      'xrdp': 'xrdp',
      'windows_native': 'Windows',
      'other': '$backend',
    });
    return '$_temp0';
  }

  @override
  String get backendsTitle => 'Backends and modes';

  @override
  String get bindAddress => 'Listening IP';

  @override
  String get bindAddressHelp =>
      '* for all; restrict the source with the firewall';

  @override
  String get bindInvalid =>
      'Use * for all addresses, or an IP address of this computer.';

  @override
  String get cancel => 'Cancel';

  @override
  String capabilityStatus(String status) {
    String _temp0 = intl.Intl.selectLogic(status, {
      'SUPPORTED': 'supported',
      'PARTIAL': 'partial',
      'UNSUPPORTED': 'unsupported',
      'other': '$status',
    });
    return '$_temp0';
  }

  @override
  String get certificateFingerprint => 'Certificate SHA-256 fingerprint';

  @override
  String get clearSearch => 'Clear search';

  @override
  String get confirm => 'Confirm';

  @override
  String get connectivityTitle => 'Connectivity test';

  @override
  String get copy => 'Copy';

  @override
  String cpDeviceId(String id) {
    return 'Device: $id';
  }

  @override
  String get cpEnroll => 'Enroll';

  @override
  String cpEnrolledAt(String url) {
    return 'Enrolled at $url';
  }

  @override
  String get cpEnrollHostIntro =>
      'Enroll this host in the Control Plane with the administrator\'s one-time token. The host key is created here and only the public key goes to the server.';

  @override
  String cpLastHeartbeat(String when) {
    return 'Last contact: $when';
  }

  @override
  String cpPolicyVersion(String version) {
    return 'Policy version $version';
  }

  @override
  String get cpRevoked => 'Device revoked in the Control Plane';

  @override
  String get cpToken => 'One-time token';

  @override
  String get cpTokenHelp => 'Valid for a single enrollment; it is not stored.';

  @override
  String get cpUrl => 'Control Plane address';

  @override
  String get create => 'Create';

  @override
  String currentUserAdded(String name) {
    return 'Your user ($name) was added to the allowed account holders.';
  }

  @override
  String curtain(String mechanism) {
    String _temp0 = intl.Intl.selectLogic(mechanism, {
      'SeatSwitch': 'seat session switch (greeter on the physical screen)',
      'CompositorOutputs': 'physical outputs turned off by the compositor',
      'other': '$mechanism',
    });
    return 'Curtain: $_temp0';
  }

  @override
  String get devicesTitle => 'Device and Control Plane';

  @override
  String get disabled => 'disabled';

  @override
  String get done => 'Done';

  @override
  String get enabled => 'enabled';

  @override
  String get endpointCreated => 'Endpoint created';

  @override
  String get endpointId => 'Identifier';

  @override
  String get endpointIdHelp =>
      'Lowercase letters without accents, digits, - and _.';

  @override
  String get endpointIdRequired => 'Enter an identifier.';

  @override
  String get endpointIdTaken =>
      'An endpoint with this identifier already exists.';

  @override
  String get endpointsHelp =>
      'Each endpoint is one IP and port. An EveryDesk backend endpoint can offer more than one mode, and whoever connects picks one; on other backends, the endpoint has a single mode. Modes other than PRIVATE_EXISTING open another session or leave the physical screen visible.';

  @override
  String get endpointsTitle => 'Endpoints';

  @override
  String get enrolled => 'Host enrolled.';

  @override
  String get errorAccessDenied =>
      'Action not authorized: polkit refused or authentication was cancelled.';

  @override
  String get errorAgentMissing =>
      'The EveryDesk agent is not running. Start it from the Service card, under Status.';

  @override
  String get everydeskCreated =>
      'Whoever connects signs in with this account\'s user name and password.';

  @override
  String get everydeskLoginHelp =>
      'Whoever connects signs in with this account\'s user name and password, with NLA, from mstsc or the EveryDesk app. There is no support password.';

  @override
  String get explicitOptIn =>
      'I confirm this endpoint does not serve the existing session with the screen protected.';

  @override
  String featureName(String feature) {
    String _temp0 = intl.Intl.selectLogic(feature, {
      'AUDIO_OUT': 'Remote audio',
      'AUDIO_IN': 'Client microphone',
      'CLIPBOARD_TEXT': 'Text clipboard',
      'DYNAMIC_RESOLUTION': 'Dynamic resolution',
      'MULTIMONITOR': 'Multiple monitors',
      'SHARED_ASSISTANCE_IN_PLACE': 'Share without reconnecting',
      'SHARED_ASSISTANCE_RECONNECT': 'Share with reconnection',
      'other': '$feature',
    });
    return '$_temp0';
  }

  @override
  String firewallManaged(int rules) {
    return 'Firewall managed by the agent ($rules rules)';
  }

  @override
  String get firewallTitle => 'Firewall';

  @override
  String get firewallUnmanaged =>
      'Firewall not managed by the agent: the source restriction applies only at authorization.';

  @override
  String groupId(int id) {
    return 'Group $id';
  }

  @override
  String handoffState(String state) {
    String _temp0 = intl.Intl.selectLogic(state, {
      'LOCAL_ACTIVE': 'In use at the computer',
      'LOCAL_LOCKED': 'Locked at the computer',
      'PREPARE_HANDOFF': 'Preparing access',
      'PRIVATE_REMOTE_ACTIVE': 'Private remote access',
      'PRIVATE_DISCONNECTED': 'Remote, disconnected',
      'SHARED_ASSISTANCE': 'Shared assistance',
      'LOCAL_RECLAIM': 'Reclaimed at the computer',
      'FAIL_CLOSED': 'Locked for safety',
      'other': '$state',
    });
    return '$_temp0';
  }

  @override
  String get hostCaptureNever =>
      'This computer\'s physical microphone and camera never go to whoever is connected.';

  @override
  String installedVersion(String version) {
    return 'EveryDesk $version';
  }

  @override
  String get listening => 'listening';

  @override
  String get logindAdminHelp =>
      'As administrator: create /etc/systemd/logind.conf.d/50-everydesk.conf with [Login] and IdleAction=ignore, then run systemctl kill -s HUP systemd-logind.';

  @override
  String logindSuspends(String action) {
    return 'The system suspends on inactivity (IdleAction=$action)';
  }

  @override
  String matrixChannelError(String error) {
    return 'The last channel check failed: $error';
  }

  @override
  String matrixEntries(int count) {
    return '$count combinations in the compatibility matrix';
  }

  @override
  String matrixFromChannel(String serial, int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count known combinations',
      one: '1 known combination',
    );
    return 'Compatibility matrix $serial, from the organization channel, with $_temp0';
  }

  @override
  String matrixFromPackage(String serial, int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count known combinations',
      one: '1 known combination',
    );
    return 'Compatibility matrix $serial, from the package, with $_temp0';
  }

  @override
  String get matrixHelp =>
      'The matrix lists what is known to fail in each combination of system and RDP server. It ships with the package; with a channel set up by the organization, it arrives signed through it.';

  @override
  String get matrixNone =>
      'No compatibility matrix: only this computer\'s probes apply';

  @override
  String matrixOutcome(String outcome, String serial) {
    String _temp0 = intl.Intl.selectLogic(outcome, {
      'up_to_date': 'The matrix is already the newest ($serial).',
      'installed': 'Matrix $serial installed.',
      'rolled_back': 'Back to matrix $serial.',
      'other': '$outcome $serial',
    });
    return '$_temp0';
  }

  @override
  String matrixUnavailable(String error) {
    return 'Compatibility matrix unavailable: only this computer\'s probes apply ($error).';
  }

  @override
  String get mediaAudioOut => 'This computer\'s sound';

  @override
  String get mediaAudioOutHelp =>
      'What plays here comes out on the computer of whoever is connected.';

  @override
  String get mediaBlockedByPolicy => 'Blocked by this computer\'s policy.';

  @override
  String get mediaCamera => 'Camera of whoever is connected';

  @override
  String get mediaCameraHelp =>
      'Browsers, OBS and other programs here that use PipeWire cameras see the camera of whoever is connected, when it is also turned on in the app on the other side.';

  @override
  String get mediaHelp =>
      'Features of each server in this version; what the policy forbids never reaches whoever is connected.';

  @override
  String get mediaMicrophoneIn => 'Microphone of whoever is connected';

  @override
  String get mediaMicrophoneInHelp =>
      'Programs here hear the microphone of whoever is connected, if they also turn it on in their app.';

  @override
  String get mediaNeedsAgent =>
      'The running agent does not have these options; restart the service in Status.';

  @override
  String get mediaTitle => 'What each server offers';

  @override
  String minutes(int count) {
    return '$count min';
  }

  @override
  String modeName(String mode) {
    String _temp0 = intl.Intl.selectLogic(mode, {
      'AUTO': 'Automatic',
      'PRIVATE_EXISTING': 'Existing session, private',
      'SHARED_ASSISTANCE': 'Existing session, shared',
      'REMOTE_LOGIN': 'New login (separate session)',
      'VIRTUAL_HEADLESS': 'Virtual session without monitor',
      'SHADOW': 'Observation',
      'other': '$mode',
    });
    return '$_temp0';
  }

  @override
  String get navAccess => 'Authorizations';

  @override
  String get navAudit => 'Logs';

  @override
  String get navConnectivity => 'Connectivity';

  @override
  String get navMedia => 'Media';

  @override
  String get navPower => 'Power';

  @override
  String get navSessions => 'Sessions';

  @override
  String get navStatus => 'Status';

  @override
  String get newEndpoint => 'New endpoint';

  @override
  String get noBackends => 'No RDP backend detected.';

  @override
  String get noCurtain => 'No curtain mechanism: private mode unavailable';

  @override
  String get noEndpoints => 'No endpoint provisioned.';

  @override
  String get noOwnSession =>
      'Own graphical session not identified (XDG_SESSION_ID missing).';

  @override
  String get noSessions => 'No graphical session right now.';

  @override
  String get notListening => 'not listening';

  @override
  String get port => 'Port';

  @override
  String get portInvalid => 'Use a port from 1 to 65535.';

  @override
  String portTaken(String id) {
    return 'Port already used by endpoint $id.';
  }

  @override
  String get powerFailed => 'Could not change the power setting.';

  @override
  String get powerHelp =>
      'To accept remote access, this computer has to be on and awake. These options apply to this account, with the computer plugged in; on battery, the system keeps its own settings.';

  @override
  String powerHours(int hours) {
    String _temp0 = intl.Intl.pluralLogic(
      hours,
      locale: localeName,
      other: 'After $hours hours',
      one: 'After 1 hour',
    );
    return '$_temp0';
  }

  @override
  String get powerIdleLabel => 'Suspend when nobody uses it';

  @override
  String get powerIdleNeverHelp =>
      'The computer stays awake waiting for remote access.';

  @override
  String get powerIdleUnsupported =>
      'EveryDesk does not configure this desktop environment; use the system power settings.';

  @override
  String get powerIdleWarning =>
      'While suspended, the computer does not accept remote access until someone wakes it up.';

  @override
  String get powerLidAdmin =>
      'In this desktop environment the lid action belongs to the system (logind), and only the administrator changes it.';

  @override
  String powerLidChoice(String choice) {
    String _temp0 = intl.Intl.selectLogic(choice, {
      'nothing': 'Do nothing',
      'lock': 'Lock the screen',
      'suspend': 'Suspend',
      'other': '$choice',
    });
    return '$_temp0';
  }

  @override
  String get powerLidLabel => 'When the lid is closed';

  @override
  String powerMinutes(int minutes) {
    return 'After $minutes min';
  }

  @override
  String get powerNever => 'Never';

  @override
  String get powerRecommended =>
      'Use the recommended settings for remote access';

  @override
  String get powerSystemDefault => 'System default';

  @override
  String get powerTitle => 'Power on AC';

  @override
  String get principalAdd => 'Add';

  @override
  String principalAlready(String name) {
    return '$name is already on the list.';
  }

  @override
  String principalGid(int id) {
    return 'GID $id';
  }

  @override
  String get principalGroup => 'Group';

  @override
  String get principalNameOrId => 'Name or number (UID/GID)';

  @override
  String principalNotFound(String name) {
    return 'Account or group not found: $name';
  }

  @override
  String principalRemove(String name) {
    return 'Remove $name';
  }

  @override
  String principalsCount(int users, int groups) {
    String _temp0 = intl.Intl.pluralLogic(
      users,
      locale: localeName,
      other: '$users users',
      one: '1 user',
      zero: 'no users',
    );
    String _temp1 = intl.Intl.pluralLogic(
      groups,
      locale: localeName,
      other: '$groups groups',
      one: '1 group',
      zero: 'no groups',
    );
    return '$_temp0 · $_temp1';
  }

  @override
  String get principalsEmpty =>
      'No user or group allowed. Without one, unattended access cannot be turned on.';

  @override
  String get principalsHelp =>
      'Who can connect with nobody present. Domain accounts and groups are resolved through SSSD.';

  @override
  String principalsNoMatch(String query) {
    return 'No results for \"$query\".';
  }

  @override
  String get principalsSearch => 'Search users or groups';

  @override
  String get principalsTitle => 'Allowed users and groups';

  @override
  String principalUid(int id) {
    return 'UID $id';
  }

  @override
  String get principalUser => 'User';

  @override
  String get principalYou => 'you';

  @override
  String privacyStateName(String state) {
    String _temp0 = intl.Intl.selectLogic(state, {
      'LOCAL_ONLY': 'Local only',
      'PREPARING': 'Preparing protection',
      'PRIVATE_ACTIVE': 'Private: physical screen protected',
      'SHARED_EXPLICIT': 'Shared with the physical screen',
      'LOCKED_DISCONNECTED': 'Disconnected and locked',
      'LOCAL_RECLAIM': 'Local reclaim',
      'UNSUPPORTED': 'Private mode unsupported',
      'ERROR_FAIL_CLOSED': 'Failed closed: session locked',
      'other': '$state',
    });
    return '$_temp0';
  }

  @override
  String get provisionAccountPasswordHelp =>
      'Enter it now so whoever connects can sign in with it right away. Left blank, it is confirmed at the next login or screen unlock.';

  @override
  String get provisionAccountPasswordStoredHelp =>
      'Password already confirmed. Enter it only if you changed it in the system settings.';

  @override
  String get publiclyExposed => 'PUBLICLY exposed';

  @override
  String get refresh => 'Refresh';

  @override
  String get remediation => 'How to fix';

  @override
  String get remediationTitle => 'Issues and fixes';

  @override
  String get remoteMediaHelp =>
      'They apply to this account\'s EveryDesk server from the next connection on. KDE\'s and GNOME\'s Remote Desktop and xrdp follow their own settings.';

  @override
  String get remoteMediaTitle =>
      'Sound, microphone and camera in remote access';

  @override
  String get remove => 'Remove';

  @override
  String removeEndpointBody(String id) {
    return 'Remove endpoint $id? The backend returns to its previous configuration.';
  }

  @override
  String get removeEndpointTitle => 'Remove endpoint';

  @override
  String get revokeShare => 'Revoke sharing';

  @override
  String get rollbackMatrix => 'Roll back the matrix';

  @override
  String get save => 'Save';

  @override
  String get saved => 'Settings saved.';

  @override
  String serviceAction(String action) {
    String _temp0 = intl.Intl.selectLogic(action, {
      'start': 'Start',
      'stop': 'Stop',
      'restart': 'Restart',
      'other': '$action',
    });
    return '$_temp0';
  }

  @override
  String serviceFailed(String message) {
    return 'systemd refused the action: $message';
  }

  @override
  String serviceName(String unit) {
    String _temp0 = intl.Intl.selectLogic(unit, {
      'agent': 'EveryDesk agent',
      'server': 'Remote access server for this session',
      'other': '$unit',
    });
    return '$_temp0';
  }

  @override
  String serviceSince(String when) {
    return 'since $when';
  }

  @override
  String serviceState(String state) {
    String _temp0 = intl.Intl.selectLogic(state, {
      'active': 'Running',
      'reloading': 'Running',
      'activating': 'Starting…',
      'deactivating': 'Stopping…',
      'failed': 'Failed',
      'inactive': 'Stopped',
      'missing': 'Not installed',
      'other': 'Unknown state',
    });
    return '$_temp0';
  }

  @override
  String serviceStopBody(String unit) {
    String _temp0 = intl.Intl.selectLogic(unit, {
      'agent': 'This computer stops accepting remote access, and unattended access stops working until the agent is back. It comes back when the computer restarts or through the Start button. Stopping asks for the administrator password.',
      'other': 'Whoever is connected through this session is dropped, and it stops accepting connections until the server is started again with the Start button or at the next login.',
    });
    return '$_temp0';
  }

  @override
  String serviceStopTitle(String unit) {
    String _temp0 = intl.Intl.selectLogic(unit, {
      'agent': 'Stop the EveryDesk agent?',
      'other': 'Stop the remote access server for this session?',
    });
    return '$_temp0';
  }

  @override
  String get serviceTitle => 'Service';

  @override
  String sessionEndpoint(String id) {
    return 'endpoint $id';
  }

  @override
  String sessionLabel(String id) {
    return 'Session $id';
  }

  @override
  String get sessionMode => 'Session mode';

  @override
  String get sessionModes => 'Session modes';

  @override
  String get sessionModesHelp =>
      'Check one or both. With both, whoever connects with the EveryDesk app picks the mode; other RDP clients get the private one.';

  @override
  String get sessionsTitle => 'Sessions';

  @override
  String get shareControl => 'Control';

  @override
  String get shareDuration => 'Duration';

  @override
  String get shareGranted => 'Sharing released.';

  @override
  String get shareMySession => 'Share my session';

  @override
  String get shareRevoked => 'Sharing revoked.';

  @override
  String get shareViewOnly => 'View only';

  @override
  String get sourceNetworks => 'Source networks (CIDR)';

  @override
  String get sourceNetworksHelp =>
      'One per line; empty accepts only local and VPN networks. The agent applies them in the firewall.';

  @override
  String get systemLogin =>
      'Allow signing in with this computer\'s account password';

  @override
  String get systemLoginCreated =>
      'In the app of whoever will connect, turn on \"Sign in with the computer account password\" in this connection\'s profile and use the account\'s user name and password.';

  @override
  String get systemLoginHelp =>
      'The account holder signs in with the password they already use here. The server then accepts only TLS, without NLA, including for the random support password, which keeps working.';

  @override
  String get testPorts => 'Test local ports';

  @override
  String get timeWindows => 'Time windows';

  @override
  String get transportPassword => 'Transport password (NLA)';

  @override
  String get transportPasswordOnce =>
      'Write it down now: it will not be shown again and it is not your account password.';

  @override
  String get unattendedEnabled => 'Enable unattended access';

  @override
  String get unattendedEnabledHelp =>
      'Without enabling it, the agent refuses any remote access.';

  @override
  String get unattendedNotReadable =>
      'The configuration stored by the agent could not be read. So as not to replace it unseen, the app does not save from here; use `sudo everydeskctl unattended enable`.';

  @override
  String get unattendedTitle => 'Unattended access';

  @override
  String unmanagedListeners(String ports) {
    return 'RDP ports outside the product: $ports';
  }

  @override
  String get updateMatrix => 'Check for a new matrix';

  @override
  String get updatesViaSystem =>
      'EveryDesk is updated by the system package manager (Discover, Software, apt or dnf), along with the other programs.';

  @override
  String userId(int id) {
    return 'User $id';
  }

  @override
  String get versionTitle => 'Version and updates';

  @override
  String get versionUnknown => 'not from a package (development)';

  @override
  String get virtualMonitorTitle => 'Virtual monitor and curtain';

  @override
  String get vpnDown => 'down';

  @override
  String get vpnTitle => 'VPN';

  @override
  String get vpnUp => 'up';

  @override
  String get wakeOnLanHelp =>
      'A suspended or powered-off computer wakes up with a packet sent over the network. It applies from the next time the connection comes up, and the BIOS must allow it too.';

  @override
  String get wakeOnLanNone => 'No active wired connection.';

  @override
  String get wakeOnLanTitle => 'Wake over the network (Wake-on-LAN)';

  @override
  String get warningSeparateSession =>
      'This does NOT serve the existing session: it opens another session on the host.';

  @override
  String get warningSharedVisible =>
      'The existing session stays visible on the host physical screen.';

  @override
  String weekday(String day) {
    String _temp0 = intl.Intl.selectLogic(day, {
      'mon': 'Mon',
      'tue': 'Tue',
      'wed': 'Wed',
      'thu': 'Thu',
      'fri': 'Fri',
      'sat': 'Sat',
      'sun': 'Sun',
      'other': '$day',
    });
    return '$_temp0';
  }

  @override
  String get windowEnd => 'End (HH:MM)';

  @override
  String get windowStart => 'Start (HH:MM)';
}
