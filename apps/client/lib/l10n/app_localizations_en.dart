// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'app_localizations.dart';

// ignore_for_file: type=lint

/// The translations for English (`en`).
class AppLocalizationsEn extends AppLocalizations {
  AppLocalizationsEn([String locale = 'en']) : super(locale);

  @override
  String get appTitle => 'EveryDesk';

  @override
  String adjustingResolution(int width, int height) {
    return 'Adjusting the resolution to $width×$height…';
  }

  @override
  String get audioDevicesNote =>
      'Microphone and speaker selection and meters depend on the audio engine; in this version the system default devices are used.';

  @override
  String get audioOutput => 'Audio output';

  @override
  String audioOutputName(String value) {
    String _temp0 = intl.Intl.selectLogic(value, {
      'local': 'On this device',
      'remote': 'On the remote computer',
      'off': 'Off',
      'other': '$value',
    });
    return '$_temp0';
  }

  @override
  String get autoReconnect => 'Reconnect automatically';

  @override
  String get autoReconnectHelp =>
      'After a network drop, tries to resume the same session for up to 15 s.';

  @override
  String get back => 'Back';

  @override
  String get badgeAuto => 'Automatic';

  @override
  String get badgePrivateExisting => 'Your session, private';

  @override
  String get badgeSeparate => 'Separate session';

  @override
  String get badgeShadow => 'Observation';

  @override
  String get badgeShared => 'Shared';

  @override
  String get cancel => 'Cancel';

  @override
  String get captureOff => 'Shortcut capture off';

  @override
  String get captureOn => 'Shortcut capture on';

  @override
  String get captureShortcuts => 'Capture system shortcuts';

  @override
  String get captureShortcutsHelp =>
      'Super, Alt+Tab and similar keys go to the remote computer while the session window has focus.';

  @override
  String get certificatePinned => 'Pinned certificate';

  @override
  String get certificatePinnedValue => 'Pinned fingerprint';

  @override
  String get certificatePresented => 'Fingerprint presented by the server';

  @override
  String get certIssuer => 'Issuer';

  @override
  String get certPolicyHelp =>
      'The chain is validated against the system CAs; if untrusted, the connection asks for pinning or is refused per policy.';

  @override
  String certPolicyName(String kind) {
    String _temp0 = intl.Intl.selectLogic(kind, {
      'system_ca': 'System CAs',
      'enterprise_ca': 'Corporate CA',
      'pinned': 'Pinned certificate',
      'other': '$kind',
    });
    return '$_temp0';
  }

  @override
  String get certSubject => 'Subject';

  @override
  String get certValidity => 'Validity';

  @override
  String get change => 'Change';

  @override
  String channelState(String state) {
    String _temp0 = intl.Intl.selectLogic(state, {
      'not_requested': 'Not requested',
      'negotiating': 'Negotiating',
      'negotiated': 'Active',
      'refused_by_server': 'Refused by the server',
      'blocked_by_policy': 'Blocked by policy',
      'no_os_permission': 'No system permission',
      'unsupported_by_engine': 'Not supported by this engine',
      'failed': 'Failed',
      'closed': 'Closed',
      'other': '$state',
    });
    return '$_temp0';
  }

  @override
  String get clearHistory => 'Clear history';

  @override
  String get clearHistoryBody =>
      'Removes all personal history records from this device.';

  @override
  String get clearHistoryTitle => 'Clear the history?';

  @override
  String get clientName => 'Client name';

  @override
  String get clientNameHelp =>
      'Sent to the server during the handshake; do not use your machine name or your own name.';

  @override
  String get clipboard => 'Clipboard';

  @override
  String clipboardDirections(String direction) {
    String _temp0 = intl.Intl.selectLogic(direction, {
      'both': 'Copy and paste both ways.',
      'to_host': 'Only from this computer to the remote one.',
      'from_host': 'Only from the remote computer to this one.',
      'other': 'Blocked by policy or not supported by this engine.',
    });
    return '$_temp0';
  }

  @override
  String get clipboardFromHost => 'Copy from the remote computer to this one';

  @override
  String get clipboardPolicyNote =>
      'The policy may restrict the allowed directions.';

  @override
  String get clipboardToHost => 'Copy from this computer to the remote one';

  @override
  String get clipboardTooLarge =>
      'The copied text is over 4 MB and was not sent to the remote computer.';

  @override
  String get close => 'Close';

  @override
  String get closeWithSessionsAction => 'Disconnect and close';

  @override
  String closeWithSessionsBody(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: 'There are $count open connections.',
      one: 'There is 1 open connection.',
    );
    return '$_temp0 Closing the window disconnects and leaves EveryDesk in the tray.';
  }

  @override
  String get closeWithSessionsTitle => 'Close the window?';

  @override
  String get connect => 'Connect';

  @override
  String get connectFailed => 'Connection failed';

  @override
  String get connecting => 'Connecting';

  @override
  String connectingTo(String name) {
    return 'Connecting to $name';
  }

  @override
  String connectionPhase(String phase) {
    String _temp0 = intl.Intl.selectLogic(phase, {
      'connecting': 'Connecting…',
      'connected': 'Connected',
      'reconnecting': 'Reconnecting…',
      'failed': 'Failed',
      'closed': 'Closed',
      'other': '$phase',
    });
    return '$_temp0';
  }

  @override
  String get continueAction => 'Continue';

  @override
  String get copy => 'Copy';

  @override
  String cpDeviceId(String id) {
    return 'Device: $id';
  }

  @override
  String get cpDeviceName => 'Name for this device (optional)';

  @override
  String get cpDeviceNameHelp =>
      'Shown to the administrator; avoid personal data.';

  @override
  String get cpEnroll => 'Enroll';

  @override
  String cpEnrolledAt(String url) {
    return 'Enrolled at $url';
  }

  @override
  String get cpEnrollIntro =>
      'To reach company computers, enroll this device with the one-time token provided by the administrator. The device key is created here and kept in the system vault.';

  @override
  String cpErrorKind(String kind) {
    String _temp0 = intl.Intl.selectLogic(kind, {
      'login_required': 'Sign in to the Control Plane to continue.',
      'login_expired': 'The sign-in code expired; start again.',
      'login_denied': 'The identity provider refused the sign-in.',
      'no_native_client': 'The Control Plane does not publish a client for the app; contact the administrator.',
      'not_enrolled': 'This device is not enrolled in the Control Plane yet.',
      'insecure_url': 'The Control Plane address must use https.',
      'refused': 'The Control Plane refused the request.',
      'network': 'No answer from the Control Plane; check the network.',
      'protocol': 'Unexpected answer from the Control Plane.',
      'missing_pin': 'The Control Plane did not provide the host certificate; the connection was refused.',
      'vault': 'System vault unavailable.',
      'other': '$kind',
    });
    return '$_temp0';
  }

  @override
  String get cpHostsTitle => 'Company computers';

  @override
  String get cpHostUnavailable =>
      'No access available right now. Your administrator can see why on the host page in the console.';

  @override
  String get cpLoggedIn =>
      'Signed in. The computers available to you appear under Access.';

  @override
  String get cpLoggedOut => 'Control Plane session ended on this device.';

  @override
  String get cpLoginAction => 'Sign in';

  @override
  String get cpLoginCodeLabel => 'Verification code';

  @override
  String get cpLoginNeeded =>
      'Sign in to the Control Plane to see the computers available to you.';

  @override
  String get cpLoginStep1 => '1. Open this address in any browser:';

  @override
  String get cpLoginStep2 =>
      '2. When the browser asks, type this code and sign in with your company account (with MFA):';

  @override
  String get cpLoginTitle => 'Sign in to the Control Plane';

  @override
  String get cpLoginWaiting => 'Waiting for confirmation in the browser...';

  @override
  String get cpLogout => 'Sign out of the Control Plane';

  @override
  String get cpNoHosts => 'No computers available to you.';

  @override
  String get cpToken => 'One-time token';

  @override
  String get cpTokenHelp => 'Valid for a single enrollment; it is not stored.';

  @override
  String get cpUrl => 'Control Plane address';

  @override
  String get cpUrlHelp => 'https://cp.company.example';

  @override
  String credentialFor(String name) {
    return 'Credential for $name. The password is never shown or logged.';
  }

  @override
  String get credentialsForgotten => 'Credential removed from the vault.';

  @override
  String get delete => 'Delete';

  @override
  String deleteProfileBody(String name) {
    return 'Delete \"$name\" and the credentials stored in the vault?';
  }

  @override
  String get deleteProfileTitle => 'Delete connection';

  @override
  String get disconnect => 'Disconnect';

  @override
  String get disconnectBody =>
      'The remote session stays protected on the host: the physical screen remains locked.';

  @override
  String get disconnectTitle => 'Disconnect?';

  @override
  String get doNotTrust => 'Do not trust';

  @override
  String get dynamicResolution => 'Fit resolution to the window size';

  @override
  String get edit => 'Edit';

  @override
  String get editConnection => 'Edit connection';

  @override
  String get emptyProfilesBody =>
      'Add your first computer to reach your session from anywhere.';

  @override
  String get emptyProfilesTitle => 'No connections yet';

  @override
  String engineInfo(String engine) {
    return 'RDP engine: $engine';
  }

  @override
  String get errorUnknown => 'Unknown error.';

  @override
  String get exitFullscreen => 'Exit full screen';

  @override
  String get exportProfile => 'Copy profile (JSON)';

  @override
  String get fieldRequired => 'Required field';

  @override
  String fileReadFailed(String detail) {
    return 'Could not read the file: $detail';
  }

  @override
  String fileReceived(int bytes) {
    return 'File received from the remote computer: $bytes bytes, in the exchange folder.';
  }

  @override
  String fileRefused(String reason) {
    return 'File refused: $reason.';
  }

  @override
  String fileRemoved(String reason) {
    return 'File from the remote computer removed from the exchange folder: $reason.';
  }

  @override
  String fileSent(int bytes, String sha) {
    return 'File sent: $bytes bytes, SHA-256 $sha. It is on the remote computer\'s “EveryDesk” drive.';
  }

  @override
  String get filesOff =>
      'File transfer is off in this session. In the personal profile, turn it on in Settings; it needs the FreeRDP engine.';

  @override
  String get filesReceiveOnly =>
      'Sending is off by policy: only files from the remote computer arrive.';

  @override
  String get fileTransferCorporate =>
      'In the corporate profile, file transfer stays off.';

  @override
  String get fileTransferHelp =>
      'Each session gets an exchange folder, shown on the remote computer as the “EveryDesk” drive (FreeRDP engine only). Your home folder is never shared. Applies from the next connection.';

  @override
  String get fingerprintInvalid =>
      'The SHA-256 fingerprint must have 64 hexadecimal digits.';

  @override
  String get fingerprintSha256 => 'SHA-256 fingerprint';

  @override
  String get forgetGatewayPassword => 'Forget gateway password';

  @override
  String get forgetHostPassword => 'Forget remote computer password';

  @override
  String get fullscreen => 'Full screen';

  @override
  String get gatewayAccount => 'Gateway account';

  @override
  String get gatewayAccountHelp =>
      'Identity separate from the remote computer account.';

  @override
  String get gatewayAccountTitle => 'Gateway account';

  @override
  String get gatewayHost => 'RD Gateway address';

  @override
  String get gatewayReuse => 'Use the same account as the remote computer';

  @override
  String get gatewayReuseHelp =>
      'Only when the gateway and the host trust the same domain.';

  @override
  String get gatewayTransport => 'Gateway transport';

  @override
  String gatewayTransportName(String t) {
    String _temp0 = intl.Intl.selectLogic(t, {
      'auto': 'Automatic',
      'http': 'HTTP',
      'websocket': 'WebSocket',
      'other': '$t',
    });
    return '$_temp0';
  }

  @override
  String get height => 'Height';

  @override
  String get hidePanel => 'Hide panel';

  @override
  String get hidePassword => 'Hide password';

  @override
  String get historyEmpty => 'No records yet.';

  @override
  String historyEvent(String event) {
    String _temp0 = intl.Intl.selectLogic(event, {
      'connect_requested': 'Connection requested',
      'session_established': 'Session established',
      'session_ended': 'Session ended',
      'stage_failed': 'Connection failed',
      'certificate_pinned': 'Certificate pinned',
      'certificate_rejected': 'Certificate refused',
      'reconnect_gave_up': 'Reconnection abandoned',
      'vault_unavailable': 'Vault unavailable',
      'session_expired': 'Session expired',
      'session_idle': 'Session ended for inactivity',
      'file_sent': 'File sent',
      'file_received': 'File received',
      'file_refused': 'File refused',
      'other': '$event',
    });
    return '$_temp0';
  }

  @override
  String get historyRetentionNote =>
      'History stays only on this device, without passwords or screen content, and is deleted after 90 days.';

  @override
  String get historyTitle => 'History';

  @override
  String get hostAccount => 'Remote computer account';

  @override
  String get hostAccountHelp => 'user, DOMAIN\\user or user@domain';

  @override
  String get hostAccountTitle => 'Remote computer account';

  @override
  String get hostAddress => 'Address (name or IP)';

  @override
  String get hostAddressHelp => 'Use the FQDN listed in the host certificate.';

  @override
  String get hostKind => 'Computer type';

  @override
  String get hostKindLinux => 'Linux with EveryDesk Agent';

  @override
  String get hostKindOther => 'Windows or other';

  @override
  String identityDomainUser(String domain, String user) {
    return 'Domain $domain, user $user';
  }

  @override
  String identityUserOnly(String user) {
    return 'User $user, no domain';
  }

  @override
  String get importEmptyClipboard =>
      'The clipboard does not contain a profile.';

  @override
  String get importFailed => 'Import failed';

  @override
  String get importProfile => 'Import profile from clipboard';

  @override
  String get internalNetworks => 'Internal networks';

  @override
  String get internalNetworksHelp =>
      'CIDRs where the \"gateway only outside the internal network\" route skips the gateway, one per line.';

  @override
  String get keyWin => 'Win/Super';

  @override
  String get language => 'Language';

  @override
  String languageName(String lang) {
    String _temp0 = intl.Intl.selectLogic(lang, {
      'system': 'System default',
      'pt': 'Português (Brasil)',
      'en': 'English',
      'es': 'Español',
      'other': '$lang',
    });
    return '$_temp0';
  }

  @override
  String limitingFactor(String f) {
    String _temp0 = intl.Intl.selectLogic(f, {
      'none': 'none',
      'network': 'network',
      'server': 'server',
      'local_decode': 'local decoding',
      'other': '$f',
    });
    return '$_temp0';
  }

  @override
  String get loading => 'Loading';

  @override
  String get metricBitrate => 'Bitrate';

  @override
  String get metricCodec => 'Codec';

  @override
  String get metricDecode => 'Decoding';

  @override
  String get metricFps => 'Frames/s';

  @override
  String get metricLimiting => 'Limiting factor';

  @override
  String get metricRtt => 'Latency (RTT)';

  @override
  String get metricsPending => 'Waiting for measurements...';

  @override
  String get microphone => 'Microphone';

  @override
  String get microphoneHelp =>
      'Sends this device\'s microphone; the remote computer\'s is never opened.';

  @override
  String get microphoneInUse => 'Microphone in use by the remote computer';

  @override
  String get microphoneSourceHint =>
      'On a computer with EveryDesk, choose the input “EveryDesk (microfone do acesso remoto)” in the program.';

  @override
  String microphoneState(String state) {
    String _temp0 = intl.Intl.selectLogic(state, {
      'not_requested': 'Off. Turning it on reconnects and also applies to the next connections',
      'negotiating':
          'Ready: opens only when a program on the remote computer records',
      'negotiated': 'In use by the remote computer',
      'muted': 'Muted: the remote computer gets silence',
      'refused_by_server': 'Refused by the server',
      'blocked_by_policy': 'Blocked by policy',
      'no_os_permission': 'No permission: allow the microphone for EveryDesk in the system settings',
      'unsupported_by_engine': 'Not available on this platform',
      'failed': 'Did not open; the app keeps trying',
      'closed': 'Closed',
      'other': '$state',
    });
    return '$_temp0';
  }

  @override
  String get camera => 'Camera';

  @override
  String get cameraHelp =>
      'Apps on the remote computer (browser, OBS) can use this computer\'s camera during the session; it only turns on when one of them asks, and the host must allow it too.';

  @override
  String get cameraUnsupported =>
      'This EveryDesk build can\'t take the camera to the remote computer yet.';

  @override
  String get cameraDevice => 'Camera to use';

  @override
  String get cameraAutomatic => 'The first one available';

  @override
  String get cameraMissing => 'Chosen camera (not found right now)';

  @override
  String minutes(int count) {
    return '$count min';
  }

  @override
  String modeName(String mode) {
    String _temp0 = intl.Intl.selectLogic(mode, {
      'AUTO': 'Automatic',
      'PRIVATE_EXISTING': 'My session, private (recommended)',
      'SHARED_ASSISTANCE': 'My session, shared with the physical screen',
      'REMOTE_LOGIN': 'New login (separate session)',
      'VIRTUAL_HEADLESS': 'Virtual session without monitor (separate)',
      'SHADOW': 'Observe session',
      'other': '$mode',
    });
    return '$_temp0';
  }

  @override
  String get moreActions => 'More actions';

  @override
  String get multimonitor => 'Use all monitors';

  @override
  String get muteMic => 'Mute microphone';

  @override
  String get navAccess => 'Access';

  @override
  String get navThisComputer => 'This computer';

  @override
  String get networkProfile => 'Network profile';

  @override
  String networkProfileName(String p) {
    String _temp0 = intl.Intl.selectLogic(p, {
      'auto': 'Automatic',
      'crisp_text': 'Crisp text',
      'data_saver': 'Data saver',
      'smooth_video': 'Smooth video',
      'low_latency': 'Low latency',
      'other': '$p',
    });
    return '$_temp0';
  }

  @override
  String get newConnection => 'New connection';

  @override
  String get notifyFailClosedBody =>
      'The session was locked for safety because privacy could not be confirmed.';

  @override
  String get notifyPrivateBody =>
      'Physical screens are protected; local input does not control this session.';

  @override
  String get notifySharedBody =>
      'People in front of the computer can see this session. To revoke it, use the EveryDesk icon in the tray.';

  @override
  String get offline => 'Offline';

  @override
  String get online => 'Online';

  @override
  String get openFolder => 'Open folder';

  @override
  String openFolderFailed(String path) {
    return 'Could not open the file manager. Folder: $path';
  }

  @override
  String get openSession => 'Open';

  @override
  String get panelAudio => 'Audio and camera';

  @override
  String get panelClipboard => 'Files and clipboard';

  @override
  String get panelConnection => 'Connection';

  @override
  String get panelKeyboard => 'Keyboard';

  @override
  String get panelPrivacy => 'Privacy';

  @override
  String get password => 'Password';

  @override
  String get passwordInVaultNote =>
      'Passwords are never stored in the profile: they are asked at connection time and, if you allow it, kept in the system vault.';

  @override
  String get pin => 'Pin';

  @override
  String get pinCompareWarning =>
      'Compare the fingerprint with the one shown on the host (everydeskctl status) through another channel before trusting it.';

  @override
  String pinExplanation(String server) {
    return 'The certificate of $server is not trusted by this computer\'s CAs. If you confirm, it is pinned and any future change will be blocked.';
  }

  @override
  String get pinGatewayTitle => 'Trust the gateway certificate?';

  @override
  String get pinHostTitle => 'Trust the remote computer certificate?';

  @override
  String get pinManualBody =>
      'Paste the SHA-256 fingerprint verified out of band.';

  @override
  String get pinManualTitle => 'Pin fingerprint manually';

  @override
  String get policyDowngradeBody =>
      'The personal profile allows pinning untrusted certificates and relaxes copy restrictions. Use it only outside corporate management.';

  @override
  String get policyDowngradeTitle => 'Switch to the personal profile?';

  @override
  String policyName(String p) {
    String _temp0 = intl.Intl.selectLogic(p, {
      'personal': 'Personal',
      'corporate': 'Corporate',
      'other': '$p',
    });
    return '$_temp0';
  }

  @override
  String get policyProfile => 'Policy profile';

  @override
  String get policyProfileHelp =>
      'Corporate: no manual pinning and no trust on first use.';

  @override
  String get port => 'Port';

  @override
  String get portInvalid => 'Port between 1 and 65535';

  @override
  String get privacyFromHost =>
      'State reported by the host to the Control Plane.';

  @override
  String get privacyKeptWhileReconnecting =>
      'The host\'s physical screen stays protected while reconnecting.';

  @override
  String privacyStateName(String state) {
    String _temp0 = intl.Intl.selectLogic(state, {
      'LOCAL_ONLY': 'Local only: no remote session',
      'PREPARING': 'Preparing the physical screen protection',
      'PRIVATE_ACTIVE': 'Private: the host physical screen is protected',
      'SHARED_EXPLICIT': 'Shared: the physical screen shows the session',
      'LOCKED_DISCONNECTED': 'Disconnected with the session locked',
      'LOCAL_RECLAIM': 'The owner is taking over at the computer',
      'UNSUPPORTED': 'Private mode not supported on this host',
      'ERROR_FAIL_CLOSED':
          'Protection failed: the host locked the session for safety',
      'other': '$state',
    });
    return '$_temp0';
  }

  @override
  String get privacyStateUnknown =>
      'Waiting for the state reported by the host';

  @override
  String get profileExported =>
      'Profile copied to the clipboard (no passwords).';

  @override
  String get profileImported => 'Profile imported.';

  @override
  String get profileName => 'Connection name';

  @override
  String get profileRemoved => 'Removed profile';

  @override
  String get profilesLoadFailed => 'Could not load the connections.';

  @override
  String get quitAction => 'Quit';

  @override
  String get quitAgentKept =>
      'EveryDesk was closed, but the agent is still running: the administrator password was not given.';

  @override
  String get quitBody =>
      'The app closes and the service stops: the remote access server for this session and the EveryDesk agent. This computer stops accepting remote access until the service is started again from the app, or until the computer restarts. Stopping the agent asks for the administrator password.';

  @override
  String get quitTitle => 'Quit EveryDesk?';

  @override
  String get reconnect => 'Reconnect';

  @override
  String reconnectingAttempt(int attempt) {
    return 'Reconnecting (attempt $attempt)...';
  }

  @override
  String get refresh => 'Refresh';

  @override
  String get releaseKey => 'Key to release capture';

  @override
  String releaseKeyHint(String key) {
    String _temp0 = intl.Intl.selectLogic(key, {
      'rightCtrl': 'Right Ctrl toggles capture.',
      'ctrlAltHome': 'Ctrl+Alt+Home toggles capture.',
      'other': '$key',
    });
    return '$_temp0';
  }

  @override
  String releaseKeyName(String key) {
    String _temp0 = intl.Intl.selectLogic(key, {
      'rightCtrl': 'Right Ctrl',
      'ctrlAltHome': 'Ctrl+Alt+Home',
      'other': '$key',
    });
    return '$_temp0';
  }

  @override
  String get remediation => 'How to fix';

  @override
  String get rememberInVault => 'Store in the system vault';

  @override
  String get remoteAudio => 'Remote computer audio';

  @override
  String remoteScreenLabel(String name) {
    return 'Remote screen of $name';
  }

  @override
  String get retry => 'Try again';

  @override
  String routeLabel(String route) {
    String _temp0 = intl.Intl.selectLogic(route, {
      'direct': 'Direct connection',
      'via_gateway': 'Via RD Gateway',
      'other': '$route',
    });
    return '$_temp0';
  }

  @override
  String routeName(String route) {
    String _temp0 = intl.Intl.selectLogic(route, {
      'gateway_always': 'Always through the gateway',
      'external_only': 'Gateway only outside the internal network',
      'never': 'Never',
      'other': '$route',
    });
    return '$_temp0';
  }

  @override
  String get routePreference => 'When to use the gateway';

  @override
  String get save => 'Save';

  @override
  String get scale => 'Scale';

  @override
  String get scrollSpeed => 'Scroll sensitivity';

  @override
  String get scrollSpeedHelp =>
      'How far the remote window scrolls when you drag two fingers in a session. At 1×, it moves about as far as your fingers.';

  @override
  String scrollSpeedValue(double speed) {
    final intl.NumberFormat speedNumberFormat =
        intl.NumberFormat.decimalPattern(localeName);
    final String speedString = speedNumberFormat.format(speed);

    return '$speedString×';
  }

  @override
  String get searchConnections => 'Search connections';

  @override
  String get sectionAbout => 'About';

  @override
  String get sectionAppearance => 'Appearance';

  @override
  String get sectionAudio => 'Audio and camera';

  @override
  String get sectionCertificate => 'Host certificate';

  @override
  String get sectionClipboard => 'Clipboard';

  @override
  String get sectionControlPlane => 'Control Plane (company)';

  @override
  String get sectionDestination => 'Destination';

  @override
  String get sectionFileTransfer => 'File transfer';

  @override
  String get sectionGateway => 'RD Gateway';

  @override
  String get sectionIdentity => 'Identity on the remote computer';

  @override
  String get sectionPerformance => 'Performance';

  @override
  String get sectionPrivacy => 'Privacy';

  @override
  String get sectionQuality => 'Quality and display';

  @override
  String get sectionTouch => 'Touch';

  @override
  String get sendFile => 'Send to the remote computer';

  @override
  String get sendFileHelp => 'Full path of the file on this computer.';

  @override
  String get sendFileLabel => 'File to send';

  @override
  String get separateAck =>
      'I understand this is not my existing session: it opens another session on the remote computer.';

  @override
  String get separateAckRequired =>
      'Confirm you understand that the chosen mode opens a separate session.';

  @override
  String get sessionMode => 'Session mode';

  @override
  String get sessionModes => 'Session modes';

  @override
  String get sessionModesHelp =>
      'Check the modes the computer offers. With more than one, the app asks which one to use on each connection.';

  @override
  String get chooseModeTitle => 'How do you want to connect?';

  @override
  String get settingsSaved => 'Settings saved.';

  @override
  String get settingsTitle => 'Settings';

  @override
  String sftpDone(int bytes, String sha) {
    return 'Transfer finished: $bytes bytes, SHA-256 $sha.';
  }

  @override
  String get sftpDownload => 'Download';

  @override
  String get sftpList => 'List';

  @override
  String get sftpLocalPath => 'Local file';

  @override
  String get sftpLocalPathHelp =>
      'To upload, the file to send; to download, the destination (default: ~/Downloads).';

  @override
  String get sftpRemotePath => 'Remote folder';

  @override
  String get sftpTitle => 'Files (SFTP)';

  @override
  String get sftpUpload => 'Upload';

  @override
  String get shareConfirmNote =>
      'The final confirmation is made by the owner, with a password, in the remote session.';

  @override
  String get shareControl => 'Control';

  @override
  String get shareDuration => 'Duration';

  @override
  String get shareNeedsControlPlane =>
      'Releasing the physical screen requires the state reported by the host through the Control Plane, not yet available in this client.';

  @override
  String get sharePhysicalScreen => 'Share with the physical screen';

  @override
  String get shareRequest => 'Request sharing with the physical screen';

  @override
  String shareRequestBody(String scope, int minutes) {
    String _temp0 = intl.Intl.selectLogic(scope, {
      'control': 'see and control',
      'other': 'see',
    });
    return 'The EveryDesk client asked to let whoever is in front of the computer $_temp0 this session for $minutes min. To allow it, use the EveryDesk menu in the tray; your password will be asked.';
  }

  @override
  String shareRequested(String status) {
    return 'Request sent (status: $status).';
  }

  @override
  String get shareRequestTitle => 'Sharing request';

  @override
  String get shareStop => 'Stop sharing';

  @override
  String get shareViewOnly => 'View only';

  @override
  String get showMetrics => 'Show measurements in the session';

  @override
  String get showPanel => 'Show panel';

  @override
  String get showPassword => 'Show password';

  @override
  String get sshCredentials => 'Credential in the vault';

  @override
  String get sshCredentialsNote =>
      'SSH credentials and policy are independent from RDP.';

  @override
  String sshExited(String status) {
    return 'The remote session ended (status $status).';
  }

  @override
  String get sshGenerateKey => 'Generate Ed25519 key';

  @override
  String sshHostKeyBody(String host) {
    return 'First access to $host. If you confirm, the key is pinned and a future change will be refused (ED-SSH-001).';
  }

  @override
  String get sshHostKeyCompare =>
      'Compare with `ssh-keygen -lf` on the server, through another channel, before trusting it.';

  @override
  String sshHostKeyPinned(String fingerprint) {
    return 'Host key pinned: $fingerprint';
  }

  @override
  String get sshHostKeyTitle => 'Trust the SSH host key?';

  @override
  String get sshImportKey => 'Import key';

  @override
  String get sshNewProfile => 'New SSH profile';

  @override
  String get sshPassphrase => 'Key passphrase (only for importing)';

  @override
  String get sshPasswordRejected =>
      'The server refused the password; this is the last attempt.';

  @override
  String sshPasswordTitle(String name) {
    return 'SSH password for $name';
  }

  @override
  String get sshPickProfile =>
      'Pick a profile and connect to open the terminal.';

  @override
  String get sshPrivateKey => 'Private key';

  @override
  String get sshPrivateKeyPem => 'Private key (OpenSSH, PKCS#8 or PPK)';

  @override
  String get sshPublicKey => 'Public key for authorized_keys';

  @override
  String get sshTerminalLabel => 'Remote SSH terminal';

  @override
  String get sshTitle => 'SSH terminal';

  @override
  String get sshUnavailableBody =>
      'The SSH core (everydesk-ssh) is not yet exposed by the client library in this version.';

  @override
  String get sshUser => 'SSH user';

  @override
  String stageName(String stage) {
    String _temp0 = intl.Intl.selectLogic(stage, {
      'route': 'Route',
      'gateway': 'RD Gateway',
      'tls': 'TLS and certificate',
      'nla': 'Authentication (NLA)',
      'channels': 'Channels',
      'session': 'Session',
      'other': '$stage',
    });
    return '$_temp0';
  }

  @override
  String stageStatus(String status) {
    String _temp0 = intl.Intl.selectLogic(status, {
      'pending': 'waiting',
      'started': 'in progress',
      'succeeded': 'ok',
      'skipped': 'not applicable',
      'failed': 'failed',
      'other': '$status',
    });
    return '$_temp0';
  }

  @override
  String get startupErrorBody =>
      'The EveryDesk core library (libeverydesk_ffi) could not be loaded. Reinstall the package; the client cannot operate without it.';

  @override
  String get startupErrorTitle => 'Could not start';

  @override
  String get statusFromHostNote =>
      'The state confirmed by the host appears when it is managed by the Control Plane.';

  @override
  String statusNotPrivate(String mode) {
    return 'Requested mode: $mode';
  }

  @override
  String get statusPrivate =>
      'Private: the host\'s physical screen stays protected';

  @override
  String get systemLogin => 'Sign in with the computer account password';

  @override
  String get systemLoginHelp =>
      'For EveryDesk hosts with this option turned on. This sign-in has no NLA: the password goes over the TLS connection, after the certificate is checked.';

  @override
  String get textMode => 'Text mode (IME)';

  @override
  String get textModeHelp =>
      'For composed accents, Asian languages and virtual keyboards; text is sent as Unicode.';

  @override
  String get textModeLabel => 'Type here to send to the remote computer';

  @override
  String get theme => 'Theme';

  @override
  String themeName(String t) {
    String _temp0 = intl.Intl.selectLogic(t, {
      'system': 'System default',
      'light': 'Light',
      'dark': 'Dark',
      'highContrast': 'High contrast',
      'other': '$t',
    });
    return '$_temp0';
  }

  @override
  String get transferAllowed => 'Allowed extensions';

  @override
  String get transferAllowedHelp =>
      'Comma separated, no dot. Empty: every extension that is not blocked.';

  @override
  String get transferBlocked => 'Blocked extensions';

  @override
  String get transferBlockedHelp =>
      'Executables and scripts are blocked by default.';

  @override
  String get transferFolder => 'Exchange folder';

  @override
  String get transferFolderHelp =>
      'On the remote computer it shows up as the “EveryDesk” drive. Whatever the host saves there arrives here, checked against the policy.';

  @override
  String get transferMaxMb => 'Maximum size per file (MB)';

  @override
  String get transferReceive => 'Receive files from the remote computer';

  @override
  String get transferSend => 'Send files to the remote computer';

  @override
  String transferViolation(String violation) {
    String _temp0 = intl.Intl.selectLogic(violation, {
      'direction_blocked': 'the policy does not allow this direction',
      'extension_blocked': 'extension blocked by policy',
      'too_large': 'over the policy size limit',
      'not_regular_file': 'regular files only, no links or devices',
      'other': 'refused by policy',
    });
    return '$_temp0';
  }

  @override
  String get trayAgentStopped => 'Service stopped: no remote access';

  @override
  String get trayAgentUnavailable => 'EveryDesk agent unavailable';

  @override
  String get trayOpen => 'Open EveryDesk';

  @override
  String get trayQuit => 'Quit EveryDesk';

  @override
  String get trayRevoke => 'Revoke sharing now';

  @override
  String get trayShare => 'Share with the physical screen…';

  @override
  String trayShareControl(int minutes) {
    return 'Allow local interaction — $minutes min';
  }

  @override
  String trayShareViewOnly(int minutes) {
    return 'View only — $minutes min';
  }

  @override
  String get trayStartService => 'Start the EveryDesk service';

  @override
  String get trustAndPin => 'Trust and pin';

  @override
  String get unmuteMic => 'Unmute microphone';

  @override
  String get unpin => 'Remove pin';

  @override
  String get useAccountPassword => 'Sign in with the account password';

  @override
  String get useAccountPasswordHelp =>
      'Turns on “Sign in with the computer account password” for this connection and connects again.';

  @override
  String get useGateway => 'Use RD Gateway';

  @override
  String get useGatewayHelp =>
      'To connect over the Internet without exposing the RDP port.';

  @override
  String get viaGateway => 'Via RD Gateway';

  @override
  String get videoCopyP50 => 'Frame conversion (p50)';

  @override
  String get videoCopyP95 => 'Frame conversion (p95)';

  @override
  String get videoDiagnostics => 'Video diagnostics';

  @override
  String get videoPathFallback => 'Path: surface copy (no native texture)';

  @override
  String get videoPathTexture => 'Path: native texture with double buffer';

  @override
  String get videoRasterP95 => 'Raster with upload (p95)';

  @override
  String get viewOnly => 'View only';

  @override
  String get viewOnlyHelp =>
      'Keyboard and mouse are not sent to the host; one imposed by policy cannot be turned off.';

  @override
  String get vpnPrefixes => 'VPN interface prefixes';

  @override
  String get vpnPrefixesHelp =>
      'Interfaces with these prefixes count as the internal network (e.g. wg, tun).';

  @override
  String get waitingFirstFrame => 'Waiting for the first frame';

  @override
  String get warningSeparateSession =>
      'This is NOT your existing session: the remote computer opens another session, separate from the one on the physical screen.';

  @override
  String get warningShadow =>
      'Observation mode: the session is viewed by someone else.';

  @override
  String get warningSharedVisible =>
      'Your existing session will be visible on the remote computer\'s physical screen while sharing lasts.';

  @override
  String get width => 'Width';

  @override
  String get recentAccesses => 'Recent connections';

  @override
  String get savedHosts => 'Saved computers';

  @override
  String lastAccessAt(String when) {
    return 'Last access: $when';
  }

  @override
  String get touchMode => 'Direct touch';

  @override
  String get trackpadMode => 'Trackpad';

  @override
  String get touchModeHelp =>
      'Tap: click · Long press: right click · Long press and drag: drag · One finger: move the zoomed view · Two fingers: scroll · Pinch: zoom';

  @override
  String get trackpadModeHelp =>
      'One finger: move the pointer · Tap: click · Long press or two-finger tap: right click · Long press and drag: drag · Two fingers: scroll · Pinch: zoom';

  @override
  String get showKeyboard => 'Keyboard';

  @override
  String get extraKeys => 'Extra keys';

  @override
  String get extraKeysHelp =>
      'Ctrl, Alt, Shift and Win: one tap applies to the next key or click; two taps lock until tapped again.';

  @override
  String modifierOnce(String key) {
    return '$key: next key';
  }

  @override
  String modifierLocked(String key) {
    return '$key: locked';
  }

  @override
  String get remoteScreens => 'Computer screens';

  @override
  String get allScreens => 'All screens';

  @override
  String screenNumber(int number) {
    return 'Screen $number';
  }

  @override
  String primaryScreen(int number) {
    return 'Screen $number (main)';
  }

  @override
  String get nextScreen => 'Next screen';

  @override
  String get fitToScreen => 'Fit to screen';

  @override
  String get sessionPanel => 'Session panel';

  @override
  String get hideToolbar => 'Hide toolbar';

  @override
  String get showToolbar => 'Show toolbar';

  @override
  String get moveToolbar => 'Drag to move the toolbar';

  @override
  String get gestureHelp => 'Gestures';

  @override
  String hostRefused(String name) {
    return '$name refused the connection. Check whether this account is allowed remote access on that computer.';
  }

  @override
  String hostRefusedMode(String name) {
    return '$name refused the connection. On that computer, check that remote access is on for the chosen mode, that no session is open in the other mode and that nobody else is using the monitor.';
  }

  @override
  String get sessionOpenNotice => 'Remote session open';

  @override
  String get sessionOpenNoticeText =>
      'EveryDesk is still connected. Tap to return.';
}
