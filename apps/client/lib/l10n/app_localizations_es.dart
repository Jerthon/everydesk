// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'app_localizations.dart';

// ignore_for_file: type=lint

/// The translations for Spanish Castilian (`es`).
class AppLocalizationsEs extends AppLocalizations {
  AppLocalizationsEs([String locale = 'es']) : super(locale);

  @override
  String get appTitle => 'EveryDesk';

  @override
  String adjustingResolution(int width, int height) {
    return 'Ajustando la resolución a $width×$height…';
  }

  @override
  String get audioDevicesNote =>
      'La selección de micrófono y altavoz y los medidores dependen del motor de audio; en esta versión se usan los dispositivos predeterminados del sistema.';

  @override
  String get audioOutput => 'Salida de audio';

  @override
  String audioOutputName(String value) {
    String _temp0 = intl.Intl.selectLogic(value, {
      'local': 'En este dispositivo',
      'remote': 'En el equipo remoto',
      'off': 'Desactivada',
      'other': '$value',
    });
    return '$_temp0';
  }

  @override
  String get autoReconnect => 'Reconectar automáticamente';

  @override
  String get autoReconnectHelp =>
      'Tras una caída de red, intenta retomar la misma sesión por hasta 15 s.';

  @override
  String get back => 'Volver';

  @override
  String get badgeAuto => 'Automático';

  @override
  String get badgePrivateExisting => 'Tu sesión, privada';

  @override
  String get badgeSeparate => 'Sesión separada';

  @override
  String get badgeShadow => 'Observación';

  @override
  String get badgeShared => 'Compartida';

  @override
  String get cancel => 'Cancelar';

  @override
  String get captureOff => 'Captura de atajos desactivada';

  @override
  String get captureOn => 'Captura de atajos activada';

  @override
  String get captureShortcuts => 'Capturar atajos del sistema';

  @override
  String get captureShortcutsHelp =>
      'Super, Alt+Tab y similares van al equipo remoto mientras la ventana de la sesión tiene el foco.';

  @override
  String get certificatePinned => 'Certificado fijado';

  @override
  String get certificatePinnedValue => 'Huella fijada';

  @override
  String get certificatePresented => 'Huella presentada por el servidor';

  @override
  String get certIssuer => 'Emisor';

  @override
  String get certPolicyHelp =>
      'La cadena se valida con las CA del sistema; si no es de confianza, la conexión pide fijar el certificado o se rechaza según la política.';

  @override
  String certPolicyName(String kind) {
    String _temp0 = intl.Intl.selectLogic(kind, {
      'system_ca': 'CA del sistema',
      'enterprise_ca': 'CA corporativa',
      'pinned': 'Certificado fijado',
      'other': '$kind',
    });
    return '$_temp0';
  }

  @override
  String get certSubject => 'Titular';

  @override
  String get certValidity => 'Validez';

  @override
  String get change => 'Cambiar';

  @override
  String channelState(String state) {
    String _temp0 = intl.Intl.selectLogic(state, {
      'not_requested': 'No solicitado',
      'negotiating': 'Negociando',
      'negotiated': 'Activo',
      'refused_by_server': 'Rechazado por el servidor',
      'blocked_by_policy': 'Bloqueado por la política',
      'no_os_permission': 'Sin permiso del sistema',
      'unsupported_by_engine': 'No compatible con este motor',
      'failed': 'Falló',
      'closed': 'Cerrado',
      'other': '$state',
    });
    return '$_temp0';
  }

  @override
  String get clearHistory => 'Borrar historial';

  @override
  String get clearHistoryBody =>
      'Elimina todos los registros del historial personal de este dispositivo.';

  @override
  String get clearHistoryTitle => '¿Borrar el historial?';

  @override
  String get clientName => 'Nombre del cliente';

  @override
  String get clientNameHelp =>
      'Se envía al servidor durante el handshake; no uses el nombre de tu equipo ni el tuyo.';

  @override
  String get clipboard => 'Portapapeles';

  @override
  String clipboardDirections(String direction) {
    String _temp0 = intl.Intl.selectLogic(direction, {
      'both': 'Copiar y pegar en ambos sentidos.',
      'to_host': 'Solo de este equipo al remoto.',
      'from_host': 'Solo del equipo remoto a este.',
      'other': 'Bloqueado por la política o no compatible con este motor.',
    });
    return '$_temp0';
  }

  @override
  String get clipboardFromHost => 'Copiar del equipo remoto a este';

  @override
  String get clipboardPolicyNote =>
      'La política puede restringir los sentidos permitidos.';

  @override
  String get clipboardToHost => 'Copiar de este equipo al remoto';

  @override
  String get clipboardTooLarge =>
      'El texto copiado supera los 4 MB y no se envió al equipo remoto.';

  @override
  String get close => 'Cerrar';

  @override
  String get closeWithSessionsAction => 'Desconectar y cerrar';

  @override
  String closeWithSessionsBody(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: 'Hay $count conexiones abiertas.',
      one: 'Hay 1 conexión abierta.',
    );
    return '$_temp0 Al cerrar la ventana se desconecta y EveryDesk queda en la bandeja.';
  }

  @override
  String get closeWithSessionsTitle => '¿Cerrar la ventana?';

  @override
  String get connect => 'Conectar';

  @override
  String get connectFailed => 'Falló la conexión';

  @override
  String get connecting => 'Conectando';

  @override
  String connectingTo(String name) {
    return 'Conectando con $name';
  }

  @override
  String connectionPhase(String phase) {
    String _temp0 = intl.Intl.selectLogic(phase, {
      'connecting': 'Conectando…',
      'connected': 'Conectado',
      'reconnecting': 'Reconectando…',
      'failed': 'Falló',
      'closed': 'Cerrado',
      'other': '$phase',
    });
    return '$_temp0';
  }

  @override
  String get continueAction => 'Continuar';

  @override
  String get copy => 'Copiar';

  @override
  String cpDeviceId(String id) {
    return 'Dispositivo: $id';
  }

  @override
  String get cpDeviceName => 'Nombre de este dispositivo (opcional)';

  @override
  String get cpDeviceNameHelp =>
      'Lo ve el administrador; evita datos personales.';

  @override
  String get cpEnroll => 'Registrar';

  @override
  String cpEnrolledAt(String url) {
    return 'Registrado en $url';
  }

  @override
  String get cpEnrollIntro =>
      'Para acceder a los equipos de la empresa, registra este dispositivo con el token de un solo uso que te dio el administrador. La clave del dispositivo se crea aquí y queda en la bóveda del sistema.';

  @override
  String cpErrorKind(String kind) {
    String _temp0 = intl.Intl.selectLogic(kind, {
      'login_required': 'Inicia sesión en el Control Plane para continuar.',
      'login_expired':
          'El código de inicio de sesión expiró; empieza de nuevo.',
      'login_denied': 'El proveedor de identidad rechazó el inicio de sesión.',
      'no_native_client': 'El Control Plane no publica un cliente para la app; contacta al administrador.',
      'not_enrolled':
          'Este dispositivo aún no está registrado en el Control Plane.',
      'insecure_url': 'La dirección del Control Plane debe usar https.',
      'refused': 'El Control Plane rechazó la solicitud.',
      'network': 'Sin respuesta del Control Plane; revisa la red.',
      'protocol': 'Respuesta inesperada del Control Plane.',
      'missing_pin': 'El Control Plane no entregó el certificado del host; se rechazó la conexión.',
      'vault': 'Bóveda del sistema no disponible.',
      'other': '$kind',
    });
    return '$_temp0';
  }

  @override
  String get cpHostsTitle => 'Equipos de la empresa';

  @override
  String get cpHostUnavailable =>
      'No hay acceso disponible por ahora. Tu administrador puede ver el motivo en la página del host, en la consola.';

  @override
  String get cpLoggedIn =>
      'Sesión iniciada. Los equipos disponibles para ti aparecen en Acceder.';

  @override
  String get cpLoggedOut =>
      'Se cerró la sesión del Control Plane en este dispositivo.';

  @override
  String get cpLoginAction => 'Iniciar sesión';

  @override
  String get cpLoginCodeLabel => 'Código de verificación';

  @override
  String get cpLoginNeeded =>
      'Inicia sesión en el Control Plane para ver los equipos disponibles para ti.';

  @override
  String get cpLoginStep1 => '1. Abre esta dirección en cualquier navegador:';

  @override
  String get cpLoginStep2 =>
      '2. Cuando el navegador lo pida, escribe este código e inicia sesión con tu cuenta de la empresa (con MFA):';

  @override
  String get cpLoginTitle => 'Iniciar sesión en el Control Plane';

  @override
  String get cpLoginWaiting => 'Esperando la confirmación en el navegador...';

  @override
  String get cpLogout => 'Cerrar sesión en el Control Plane';

  @override
  String get cpNoHosts => 'No hay equipos disponibles para ti.';

  @override
  String get cpToken => 'Token de un solo uso';

  @override
  String get cpTokenHelp => 'Válido para un único registro; no se guarda.';

  @override
  String get cpUrl => 'Dirección del Control Plane';

  @override
  String get cpUrlHelp => 'https://cp.company.example';

  @override
  String credentialFor(String name) {
    return 'Credencial de $name. La contraseña nunca se muestra ni se registra.';
  }

  @override
  String get credentialsForgotten => 'Credencial eliminada de la bóveda.';

  @override
  String get delete => 'Eliminar';

  @override
  String deleteProfileBody(String name) {
    return '¿Eliminar \"$name\" y las credenciales guardadas en la bóveda?';
  }

  @override
  String get deleteProfileTitle => 'Eliminar conexión';

  @override
  String get disconnect => 'Desconectar';

  @override
  String get disconnectBody =>
      'La sesión remota sigue protegida en el host: la pantalla física permanece bloqueada.';

  @override
  String get disconnectTitle => '¿Desconectar?';

  @override
  String get doNotTrust => 'No confiar';

  @override
  String get dynamicResolution =>
      'Ajustar la resolución al tamaño de la ventana';

  @override
  String get edit => 'Editar';

  @override
  String get editConnection => 'Editar conexión';

  @override
  String get emptyProfilesBody =>
      'Agrega tu primer equipo para acceder a tu sesión desde cualquier lugar.';

  @override
  String get emptyProfilesTitle => 'Aún no hay conexiones';

  @override
  String engineInfo(String engine) {
    return 'Motor RDP: $engine';
  }

  @override
  String get errorUnknown => 'Error desconocido.';

  @override
  String get exitFullscreen => 'Salir de pantalla completa';

  @override
  String get exportProfile => 'Copiar perfil (JSON)';

  @override
  String get fieldRequired => 'Campo obligatorio';

  @override
  String fileReadFailed(String detail) {
    return 'No se pudo leer el archivo: $detail';
  }

  @override
  String fileReceived(int bytes) {
    return 'Archivo recibido del equipo remoto: $bytes bytes, en la carpeta de intercambio.';
  }

  @override
  String fileRefused(String reason) {
    return 'Archivo rechazado: $reason.';
  }

  @override
  String fileRemoved(String reason) {
    return 'Archivo del equipo remoto eliminado de la carpeta de intercambio: $reason.';
  }

  @override
  String fileSent(int bytes, String sha) {
    return 'Archivo enviado: $bytes bytes, SHA-256 $sha. Está en la unidad “EveryDesk” del equipo remoto.';
  }

  @override
  String get filesOff =>
      'La transferencia de archivos está desactivada en esta sesión. En el perfil personal, actívala en Configuración; requiere el motor FreeRDP.';

  @override
  String get filesReceiveOnly =>
      'El envío está desactivado por la política: solo llegan archivos del equipo remoto.';

  @override
  String get fileTransferCorporate =>
      'En el perfil corporativo, la transferencia de archivos permanece desactivada.';

  @override
  String get fileTransferHelp =>
      'Cada sesión recibe una carpeta de intercambio, que aparece en el equipo remoto como la unidad “EveryDesk” (solo con el motor FreeRDP). Tu carpeta personal nunca se comparte. Se aplica desde la próxima conexión.';

  @override
  String get fingerprintInvalid =>
      'La huella SHA-256 debe tener 64 dígitos hexadecimales.';

  @override
  String get fingerprintSha256 => 'Huella SHA-256';

  @override
  String get forgetGatewayPassword => 'Olvidar la contraseña del gateway';

  @override
  String get forgetHostPassword => 'Olvidar la contraseña del equipo remoto';

  @override
  String get fullscreen => 'Pantalla completa';

  @override
  String get gatewayAccount => 'Cuenta del gateway';

  @override
  String get gatewayAccountHelp =>
      'Identidad distinta de la cuenta del equipo remoto.';

  @override
  String get gatewayAccountTitle => 'Cuenta del gateway';

  @override
  String get gatewayHost => 'Dirección del RD Gateway';

  @override
  String get gatewayReuse => 'Usar la misma cuenta del equipo remoto';

  @override
  String get gatewayReuseHelp =>
      'Solo cuando el gateway y el host confían en el mismo dominio.';

  @override
  String get gatewayTransport => 'Transporte del gateway';

  @override
  String gatewayTransportName(String t) {
    String _temp0 = intl.Intl.selectLogic(t, {
      'auto': 'Automático',
      'http': 'HTTP',
      'websocket': 'WebSocket',
      'other': '$t',
    });
    return '$_temp0';
  }

  @override
  String get height => 'Alto';

  @override
  String get hidePanel => 'Ocultar panel';

  @override
  String get hidePassword => 'Ocultar contraseña';

  @override
  String get historyEmpty => 'Aún no hay registros.';

  @override
  String historyEvent(String event) {
    String _temp0 = intl.Intl.selectLogic(event, {
      'connect_requested': 'Conexión solicitada',
      'session_established': 'Sesión establecida',
      'session_ended': 'Sesión finalizada',
      'stage_failed': 'Falló la conexión',
      'certificate_pinned': 'Certificado fijado',
      'certificate_rejected': 'Certificado rechazado',
      'reconnect_gave_up': 'Reconexión abandonada',
      'vault_unavailable': 'Bóveda no disponible',
      'session_expired': 'Sesión expirada',
      'session_idle': 'Sesión finalizada por inactividad',
      'file_sent': 'Archivo enviado',
      'file_received': 'Archivo recibido',
      'file_refused': 'Archivo rechazado',
      'other': '$event',
    });
    return '$_temp0';
  }

  @override
  String get historyRetentionNote =>
      'El historial queda solo en este dispositivo, sin contraseñas ni contenido de pantalla, y se elimina a los 90 días.';

  @override
  String get historyTitle => 'Historial';

  @override
  String get hostAccount => 'Cuenta del equipo remoto';

  @override
  String get hostAccountHelp => 'usuario, DOMINIO\\usuario o usuario@dominio';

  @override
  String get hostAccountTitle => 'Cuenta del equipo remoto';

  @override
  String get hostAddress => 'Dirección (nombre o IP)';

  @override
  String get hostAddressHelp =>
      'Usa el FQDN que figura en el certificado del host.';

  @override
  String get hostKind => 'Tipo de equipo';

  @override
  String get hostKindLinux => 'Linux con EveryDesk Agent';

  @override
  String get hostKindOther => 'Windows u otro';

  @override
  String identityDomainUser(String domain, String user) {
    return 'Dominio $domain, usuario $user';
  }

  @override
  String identityUserOnly(String user) {
    return 'Usuario $user, sin dominio';
  }

  @override
  String get importEmptyClipboard => 'El portapapeles no contiene un perfil.';

  @override
  String get importFailed => 'Falló la importación';

  @override
  String get importProfile => 'Importar perfil del portapapeles';

  @override
  String get internalNetworks => 'Redes internas';

  @override
  String get internalNetworksHelp =>
      'CIDR en los que la ruta \"gateway solo fuera de la red interna\" omite el gateway, uno por línea.';

  @override
  String get keyWin => 'Win/Super';

  @override
  String get language => 'Idioma';

  @override
  String languageName(String lang) {
    String _temp0 = intl.Intl.selectLogic(lang, {
      'system': 'Predeterminado del sistema',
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
      'none': 'ninguno',
      'network': 'red',
      'server': 'servidor',
      'local_decode': 'decodificación local',
      'other': '$f',
    });
    return '$_temp0';
  }

  @override
  String get loading => 'Cargando';

  @override
  String get metricBitrate => 'Bitrate';

  @override
  String get metricCodec => 'Códec';

  @override
  String get metricDecode => 'Decodificación';

  @override
  String get metricFps => 'Fotogramas/s';

  @override
  String get metricLimiting => 'Factor limitante';

  @override
  String get metricRtt => 'Latencia (RTT)';

  @override
  String get metricsPending => 'Esperando mediciones...';

  @override
  String get microphone => 'Micrófono';

  @override
  String get microphoneHelp =>
      'Envía el micrófono de este dispositivo; nunca se abre el del equipo remoto.';

  @override
  String get microphoneInUse => 'Micrófono en uso por el equipo remoto';

  @override
  String get microphoneSourceHint =>
      'En un equipo con EveryDesk, elija en el programa la entrada “EveryDesk (microfone do acesso remoto)”.';

  @override
  String microphoneState(String state) {
    String _temp0 = intl.Intl.selectLogic(state, {
      'not_requested': 'Desactivado. Activarlo rehace la conexión y vale también para las próximas',
      'negotiating':
          'Listo: solo se abre cuando un programa del equipo remoto grabe',
      'negotiated': 'En uso por el equipo remoto',
      'muted': 'Silenciado: el equipo remoto recibe silencio',
      'refused_by_server': 'Rechazado por el servidor',
      'blocked_by_policy': 'Bloqueado por la política',
      'no_os_permission': 'Sin permiso: permita el micrófono de EveryDesk en los ajustes del sistema',
      'unsupported_by_engine': 'No disponible en esta plataforma',
      'failed': 'No se abrió; la aplicación sigue intentándolo',
      'closed': 'Cerrado',
      'other': '$state',
    });
    return '$_temp0';
  }

  @override
  String get camera => 'Cámara';

  @override
  String get cameraHelp =>
      'Los programas del equipo remoto (navegador, OBS) pueden usar la cámara de este equipo durante el acceso; solo se enciende cuando uno la pide, y el host también debe permitirlo.';

  @override
  String get cameraUnsupported =>
      'Esta versión de EveryDesk todavía no lleva la cámara al equipo remoto.';

  @override
  String get cameraDevice => 'Cámara a usar';

  @override
  String get cameraAutomatic => 'La primera disponible';

  @override
  String get cameraMissing => 'Cámara elegida (no encontrada ahora)';

  @override
  String minutes(int count) {
    return '$count min';
  }

  @override
  String modeName(String mode) {
    String _temp0 = intl.Intl.selectLogic(mode, {
      'AUTO': 'Automático',
      'PRIVATE_EXISTING': 'Mi sesión, privada (recomendado)',
      'SHARED_ASSISTANCE': 'Mi sesión, compartida con la pantalla física',
      'REMOTE_LOGIN': 'Nuevo inicio de sesión (sesión separada)',
      'VIRTUAL_HEADLESS': 'Sesión virtual sin monitor (separada)',
      'SHADOW': 'Observar sesión',
      'other': '$mode',
    });
    return '$_temp0';
  }

  @override
  String get moreActions => 'Más acciones';

  @override
  String get multimonitor => 'Usar todos los monitores';

  @override
  String get muteMic => 'Silenciar micrófono';

  @override
  String get navAccess => 'Acceder';

  @override
  String get navThisComputer => 'Este equipo';

  @override
  String get networkProfile => 'Perfil de red';

  @override
  String networkProfileName(String p) {
    String _temp0 = intl.Intl.selectLogic(p, {
      'auto': 'Automático',
      'crisp_text': 'Texto nítido',
      'data_saver': 'Ahorro de datos',
      'smooth_video': 'Video fluido',
      'low_latency': 'Baja latencia',
      'other': '$p',
    });
    return '$_temp0';
  }

  @override
  String get newConnection => 'Nueva conexión';

  @override
  String get notifyFailClosedBody =>
      'La sesión se bloqueó por seguridad porque no se pudo confirmar la privacidad.';

  @override
  String get notifyPrivateBody =>
      'Las pantallas físicas están protegidas; la entrada local no controla esta sesión.';

  @override
  String get notifySharedBody =>
      'Las personas frente al equipo pueden ver esta sesión. Para revocarlo, usa el ícono de EveryDesk en la bandeja.';

  @override
  String get offline => 'Sin conexión';

  @override
  String get online => 'En línea';

  @override
  String get openFolder => 'Abrir carpeta';

  @override
  String openFolderFailed(String path) {
    return 'No se pudo abrir el administrador de archivos. Carpeta: $path';
  }

  @override
  String get openSession => 'Abrir';

  @override
  String get panelAudio => 'Audio y cámara';

  @override
  String get panelClipboard => 'Archivos y portapapeles';

  @override
  String get panelConnection => 'Conexión';

  @override
  String get panelKeyboard => 'Teclado';

  @override
  String get panelPrivacy => 'Privacidad';

  @override
  String get password => 'Contraseña';

  @override
  String get passwordInVaultNote =>
      'Las contraseñas nunca se guardan en el perfil: se piden al conectar y, si lo permites, se guardan en la bóveda del sistema.';

  @override
  String get pin => 'Fijar';

  @override
  String get pinCompareWarning =>
      'Compara la huella con la que muestra el host (everydeskctl status) por otro canal antes de confiar en ella.';

  @override
  String pinExplanation(String server) {
    return 'El certificado de $server no es de confianza para las CA de este equipo. Si confirmas, se fija y cualquier cambio futuro se bloqueará.';
  }

  @override
  String get pinGatewayTitle => '¿Confiar en el certificado del gateway?';

  @override
  String get pinHostTitle => '¿Confiar en el certificado del equipo remoto?';

  @override
  String get pinManualBody =>
      'Pega la huella SHA-256 verificada fuera de banda.';

  @override
  String get pinManualTitle => 'Fijar huella manualmente';

  @override
  String get policyDowngradeBody =>
      'El perfil personal permite fijar certificados no confiables y flexibiliza las restricciones de copia. Úsalo solo fuera de la gestión corporativa.';

  @override
  String get policyDowngradeTitle => '¿Cambiar al perfil personal?';

  @override
  String policyName(String p) {
    String _temp0 = intl.Intl.selectLogic(p, {
      'personal': 'Personal',
      'corporate': 'Corporativo',
      'other': '$p',
    });
    return '$_temp0';
  }

  @override
  String get policyProfile => 'Perfil de política';

  @override
  String get policyProfileHelp =>
      'Corporativo: sin fijación manual y sin confianza en el primer uso.';

  @override
  String get port => 'Puerto';

  @override
  String get portInvalid => 'Puerto entre 1 y 65535';

  @override
  String get privacyFromHost =>
      'Estado informado por el host al Control Plane.';

  @override
  String get privacyKeptWhileReconnecting =>
      'La pantalla física del host sigue protegida durante la reconexión.';

  @override
  String privacyStateName(String state) {
    String _temp0 = intl.Intl.selectLogic(state, {
      'LOCAL_ONLY': 'Solo local: sin sesión remota',
      'PREPARING': 'Preparando la protección de la pantalla física',
      'PRIVATE_ACTIVE': 'Privada: la pantalla física del host está protegida',
      'SHARED_EXPLICIT': 'Compartida: la pantalla física muestra la sesión',
      'LOCKED_DISCONNECTED': 'Desconectado con la sesión bloqueada',
      'LOCAL_RECLAIM': 'El titular está retomando el control del equipo',
      'UNSUPPORTED': 'Modo privado no compatible con este host',
      'ERROR_FAIL_CLOSED':
          'Falló la protección: el host bloqueó la sesión por seguridad',
      'other': '$state',
    });
    return '$_temp0';
  }

  @override
  String get privacyStateUnknown => 'Esperando el estado informado por el host';

  @override
  String get profileExported =>
      'Perfil copiado al portapapeles (sin contraseñas).';

  @override
  String get profileImported => 'Perfil importado.';

  @override
  String get profileName => 'Nombre de la conexión';

  @override
  String get profileRemoved => 'Perfil eliminado';

  @override
  String get profilesLoadFailed => 'No se pudieron cargar las conexiones.';

  @override
  String get quitAction => 'Salir';

  @override
  String get quitAgentKept =>
      'EveryDesk se cerró, pero el agente sigue en ejecución: no se ingresó la contraseña de administrador.';

  @override
  String get quitBody =>
      'La app se cierra y el servicio se detiene: el servidor de acceso remoto de esta sesión y el agente de EveryDesk. Este equipo deja de aceptar acceso remoto hasta que el servicio se inicie de nuevo desde la app o hasta que el equipo se reinicie. Detener el agente pide la contraseña de administrador.';

  @override
  String get quitTitle => '¿Salir de EveryDesk?';

  @override
  String get reconnect => 'Reconectar';

  @override
  String reconnectingAttempt(int attempt) {
    return 'Reconectando (intento $attempt)...';
  }

  @override
  String get refresh => 'Actualizar';

  @override
  String get releaseKey => 'Tecla para liberar la captura';

  @override
  String releaseKeyHint(String key) {
    String _temp0 = intl.Intl.selectLogic(key, {
      'rightCtrl': 'Ctrl derecho activa o desactiva la captura.',
      'ctrlAltHome': 'Ctrl+Alt+Home activa o desactiva la captura.',
      'other': '$key',
    });
    return '$_temp0';
  }

  @override
  String releaseKeyName(String key) {
    String _temp0 = intl.Intl.selectLogic(key, {
      'rightCtrl': 'Ctrl derecho',
      'ctrlAltHome': 'Ctrl+Alt+Home',
      'other': '$key',
    });
    return '$_temp0';
  }

  @override
  String get remediation => 'Cómo solucionarlo';

  @override
  String get rememberInVault => 'Guardar en la bóveda del sistema';

  @override
  String get remoteAudio => 'Audio del equipo remoto';

  @override
  String remoteScreenLabel(String name) {
    return 'Pantalla remota de $name';
  }

  @override
  String get retry => 'Intentar de nuevo';

  @override
  String routeLabel(String route) {
    String _temp0 = intl.Intl.selectLogic(route, {
      'direct': 'Conexión directa',
      'via_gateway': 'Mediante RD Gateway',
      'other': '$route',
    });
    return '$_temp0';
  }

  @override
  String routeName(String route) {
    String _temp0 = intl.Intl.selectLogic(route, {
      'gateway_always': 'Siempre por el gateway',
      'external_only': 'Gateway solo fuera de la red interna',
      'never': 'Nunca',
      'other': '$route',
    });
    return '$_temp0';
  }

  @override
  String get routePreference => 'Cuándo usar el gateway';

  @override
  String get save => 'Guardar';

  @override
  String get scale => 'Escala';

  @override
  String get scrollSpeed => 'Sensibilidad del desplazamiento';

  @override
  String get scrollSpeedHelp =>
      'Cuánto se desplaza la ventana del equipo remoto al arrastrar dos dedos en la sesión. Con 1×, avanza más o menos lo mismo que los dedos.';

  @override
  String scrollSpeedValue(double speed) {
    final intl.NumberFormat speedNumberFormat =
        intl.NumberFormat.decimalPattern(localeName);
    final String speedString = speedNumberFormat.format(speed);

    return '$speedString×';
  }

  @override
  String get searchConnections => 'Buscar conexiones';

  @override
  String get sectionAbout => 'Acerca de';

  @override
  String get sectionAppearance => 'Apariencia';

  @override
  String get sectionAudio => 'Audio y cámara';

  @override
  String get sectionCertificate => 'Certificado del host';

  @override
  String get sectionClipboard => 'Portapapeles';

  @override
  String get sectionControlPlane => 'Control Plane (empresa)';

  @override
  String get sectionDestination => 'Destino';

  @override
  String get sectionFileTransfer => 'Transferencia de archivos';

  @override
  String get sectionGateway => 'RD Gateway';

  @override
  String get sectionIdentity => 'Identidad en el equipo remoto';

  @override
  String get sectionPerformance => 'Rendimiento';

  @override
  String get sectionPrivacy => 'Privacidad';

  @override
  String get sectionQuality => 'Calidad y visualización';

  @override
  String get sectionTouch => 'Pantalla táctil';

  @override
  String get sendFile => 'Enviar al equipo remoto';

  @override
  String get sendFileHelp => 'Ruta completa del archivo en este equipo.';

  @override
  String get sendFileLabel => 'Archivo a enviar';

  @override
  String get separateAck =>
      'Entiendo que esta no es mi sesión existente: abre otra sesión en el equipo remoto.';

  @override
  String get separateAckRequired =>
      'Confirma que entiendes que el modo elegido abre una sesión separada.';

  @override
  String get sessionMode => 'Modo de sesión';

  @override
  String get sessionModes => 'Modos de sesión';

  @override
  String get sessionModesHelp =>
      'Marque los modos que ofrece el equipo. Con más de uno, la app pregunta cuál usar en cada conexión.';

  @override
  String get chooseModeTitle => '¿Cómo quiere acceder?';

  @override
  String get settingsSaved => 'Configuración guardada.';

  @override
  String get settingsTitle => 'Configuración';

  @override
  String sftpDone(int bytes, String sha) {
    return 'Transferencia finalizada: $bytes bytes, SHA-256 $sha.';
  }

  @override
  String get sftpDownload => 'Descargar';

  @override
  String get sftpList => 'Listar';

  @override
  String get sftpLocalPath => 'Archivo local';

  @override
  String get sftpLocalPathHelp =>
      'Para subir, el archivo a enviar; para descargar, el destino (predeterminado: ~/Downloads).';

  @override
  String get sftpRemotePath => 'Carpeta remota';

  @override
  String get sftpTitle => 'Archivos (SFTP)';

  @override
  String get sftpUpload => 'Subir';

  @override
  String get shareConfirmNote =>
      'La confirmación final la hace el titular, con una contraseña, en la sesión remota.';

  @override
  String get shareControl => 'Control';

  @override
  String get shareDuration => 'Duración';

  @override
  String get shareNeedsControlPlane =>
      'Liberar la pantalla física requiere el estado informado por el host a través del Control Plane, que aún no está disponible en este cliente.';

  @override
  String get sharePhysicalScreen => 'Compartir con la pantalla física';

  @override
  String get shareRequest => 'Solicitar compartir con la pantalla física';

  @override
  String shareRequestBody(String scope, int minutes) {
    String _temp0 = intl.Intl.selectLogic(scope, {
      'control': 'vea y controle',
      'other': 'vea',
    });
    return 'El cliente de EveryDesk pidió permitir que quien esté frente al equipo $_temp0 esta sesión durante $minutes min. Para permitirlo, usa el menú de EveryDesk en la bandeja; se pedirá tu contraseña.';
  }

  @override
  String shareRequested(String status) {
    return 'Solicitud enviada (estado: $status).';
  }

  @override
  String get shareRequestTitle => 'Solicitud de uso compartido';

  @override
  String get shareStop => 'Dejar de compartir';

  @override
  String get shareViewOnly => 'Solo ver';

  @override
  String get showMetrics => 'Mostrar mediciones en la sesión';

  @override
  String get showPanel => 'Mostrar panel';

  @override
  String get showPassword => 'Mostrar contraseña';

  @override
  String get sshCredentials => 'Credencial en la bóveda';

  @override
  String get sshCredentialsNote =>
      'Las credenciales y la política de SSH son independientes de RDP.';

  @override
  String sshExited(String status) {
    return 'La sesión remota terminó (estado $status).';
  }

  @override
  String get sshGenerateKey => 'Generar clave Ed25519';

  @override
  String sshHostKeyBody(String host) {
    return 'Primer acceso a $host. Si confirmas, la clave se fija y un cambio futuro se rechazará (ED-SSH-001).';
  }

  @override
  String get sshHostKeyCompare =>
      'Compárala con `ssh-keygen -lf` en el servidor, por otro canal, antes de confiar en ella.';

  @override
  String sshHostKeyPinned(String fingerprint) {
    return 'Clave del host fijada: $fingerprint';
  }

  @override
  String get sshHostKeyTitle => '¿Confiar en la clave de host SSH?';

  @override
  String get sshImportKey => 'Importar clave';

  @override
  String get sshNewProfile => 'Nuevo perfil SSH';

  @override
  String get sshPassphrase =>
      'Frase de contraseña de la clave (solo para importar)';

  @override
  String get sshPasswordRejected =>
      'El servidor rechazó la contraseña; este es el último intento.';

  @override
  String sshPasswordTitle(String name) {
    return 'Contraseña SSH de $name';
  }

  @override
  String get sshPickProfile =>
      'Elige un perfil y conéctate para abrir la terminal.';

  @override
  String get sshPrivateKey => 'Clave privada';

  @override
  String get sshPrivateKeyPem => 'Clave privada (OpenSSH, PKCS#8 o PPK)';

  @override
  String get sshPublicKey => 'Clave pública para authorized_keys';

  @override
  String get sshTerminalLabel => 'Terminal SSH remota';

  @override
  String get sshTitle => 'Terminal SSH';

  @override
  String get sshUnavailableBody =>
      'El núcleo SSH (everydesk-ssh) aún no está expuesto por la biblioteca del cliente en esta versión.';

  @override
  String get sshUser => 'Usuario SSH';

  @override
  String stageName(String stage) {
    String _temp0 = intl.Intl.selectLogic(stage, {
      'route': 'Ruta',
      'gateway': 'RD Gateway',
      'tls': 'TLS y certificado',
      'nla': 'Autenticación (NLA)',
      'channels': 'Canales',
      'session': 'Sesión',
      'other': '$stage',
    });
    return '$_temp0';
  }

  @override
  String stageStatus(String status) {
    String _temp0 = intl.Intl.selectLogic(status, {
      'pending': 'en espera',
      'started': 'en curso',
      'succeeded': 'ok',
      'skipped': 'no aplica',
      'failed': 'falló',
      'other': '$status',
    });
    return '$_temp0';
  }

  @override
  String get startupErrorBody =>
      'No se pudo cargar la biblioteca principal de EveryDesk (libeverydesk_ffi). Reinstala el paquete; el cliente no puede funcionar sin ella.';

  @override
  String get startupErrorTitle => 'No se pudo iniciar';

  @override
  String get statusFromHostNote =>
      'El estado confirmado por el host aparece cuando lo gestiona el Control Plane.';

  @override
  String statusNotPrivate(String mode) {
    return 'Modo solicitado: $mode';
  }

  @override
  String get statusPrivate =>
      'Privada: la pantalla física del host sigue protegida';

  @override
  String get systemLogin =>
      'Iniciar sesión con la contraseña de la cuenta del equipo';

  @override
  String get systemLoginHelp =>
      'Para hosts EveryDesk con esta opción activada. Este inicio de sesión no usa NLA: la contraseña viaja por la conexión TLS, después de verificar el certificado.';

  @override
  String get textMode => 'Modo de texto (IME)';

  @override
  String get textModeHelp =>
      'Para acentos compuestos, idiomas asiáticos y teclados virtuales; el texto se envía como Unicode.';

  @override
  String get textModeLabel => 'Escribe aquí para enviar al equipo remoto';

  @override
  String get theme => 'Tema';

  @override
  String themeName(String t) {
    String _temp0 = intl.Intl.selectLogic(t, {
      'system': 'Predeterminado del sistema',
      'light': 'Claro',
      'dark': 'Oscuro',
      'highContrast': 'Alto contraste',
      'other': '$t',
    });
    return '$_temp0';
  }

  @override
  String get transferAllowed => 'Extensiones permitidas';

  @override
  String get transferAllowedHelp =>
      'Separadas por comas, sin punto. Vacío: todas las extensiones que no estén bloqueadas.';

  @override
  String get transferBlocked => 'Extensiones bloqueadas';

  @override
  String get transferBlockedHelp =>
      'Los ejecutables y scripts están bloqueados de forma predeterminada.';

  @override
  String get transferFolder => 'Carpeta de intercambio';

  @override
  String get transferFolderHelp =>
      'En el equipo remoto aparece como la unidad “EveryDesk”. Lo que el host guarde allí llega aquí, verificado contra la política.';

  @override
  String get transferMaxMb => 'Tamaño máximo por archivo (MB)';

  @override
  String get transferReceive => 'Recibir archivos del equipo remoto';

  @override
  String get transferSend => 'Enviar archivos al equipo remoto';

  @override
  String transferViolation(String violation) {
    String _temp0 = intl.Intl.selectLogic(violation, {
      'direction_blocked': 'la política no permite este sentido',
      'extension_blocked': 'extensión bloqueada por la política',
      'too_large': 'supera el límite de tamaño de la política',
      'not_regular_file':
          'solo archivos regulares, sin enlaces ni dispositivos',
      'other': 'rechazado por la política',
    });
    return '$_temp0';
  }

  @override
  String get trayAgentStopped => 'Servicio detenido: sin acceso remoto';

  @override
  String get trayAgentUnavailable => 'Agente de EveryDesk no disponible';

  @override
  String get trayOpen => 'Abrir EveryDesk';

  @override
  String get trayQuit => 'Salir de EveryDesk';

  @override
  String get trayRevoke => 'Revocar el uso compartido ahora';

  @override
  String get trayShare => 'Compartir con la pantalla física…';

  @override
  String trayShareControl(int minutes) {
    return 'Permitir interacción local — $minutes min';
  }

  @override
  String trayShareViewOnly(int minutes) {
    return 'Solo ver — $minutes min';
  }

  @override
  String get trayStartService => 'Iniciar el servicio de EveryDesk';

  @override
  String get trustAndPin => 'Confiar y fijar';

  @override
  String get unmuteMic => 'Activar micrófono';

  @override
  String get unpin => 'Quitar fijación';

  @override
  String get useAccountPassword =>
      'Iniciar sesión con la contraseña de la cuenta';

  @override
  String get useAccountPasswordHelp =>
      'Activa “Iniciar sesión con la contraseña de la cuenta del equipo” en esta conexión y se conecta de nuevo.';

  @override
  String get useGateway => 'Usar RD Gateway';

  @override
  String get useGatewayHelp =>
      'Para conectarte por Internet sin exponer el puerto RDP.';

  @override
  String get viaGateway => 'Mediante RD Gateway';

  @override
  String get videoCopyP50 => 'Conversión de fotogramas (p50)';

  @override
  String get videoCopyP95 => 'Conversión de fotogramas (p95)';

  @override
  String get videoDiagnostics => 'Diagnóstico de video';

  @override
  String get videoPathFallback =>
      'Ruta: copia de superficie (sin textura nativa)';

  @override
  String get videoPathTexture => 'Ruta: textura nativa con doble búfer';

  @override
  String get videoRasterP95 => 'Rasterización con carga (p95)';

  @override
  String get viewOnly => 'Solo visualización';

  @override
  String get viewOnlyHelp =>
      'El teclado y el mouse no se envían al host; si la política lo impone, no se puede desactivar.';

  @override
  String get vpnPrefixes => 'Prefijos de interfaz VPN';

  @override
  String get vpnPrefixesHelp =>
      'Las interfaces con estos prefijos cuentan como red interna (p. ej., wg, tun).';

  @override
  String get waitingFirstFrame => 'Esperando el primer fotograma';

  @override
  String get warningSeparateSession =>
      'Esta NO es tu sesión existente: el equipo remoto abre otra sesión, separada de la de la pantalla física.';

  @override
  String get warningShadow =>
      'Modo de observación: la sesión la está viendo otra persona.';

  @override
  String get warningSharedVisible =>
      'Tu sesión existente será visible en la pantalla física del equipo remoto mientras dure el uso compartido.';

  @override
  String get width => 'Ancho';

  @override
  String get recentAccesses => 'Accesos recientes';

  @override
  String get savedHosts => 'Equipos guardados';

  @override
  String lastAccessAt(String when) {
    return 'Último acceso: $when';
  }

  @override
  String get touchMode => 'Toque directo';

  @override
  String get trackpadMode => 'Trackpad';

  @override
  String get touchModeHelp =>
      'Toque: clic · Toque largo: botón derecho · Toque largo y arrastre: arrastrar · Un dedo: mover la vista ampliada · Dos dedos: desplazar · Pellizco: zoom';

  @override
  String get trackpadModeHelp =>
      'Un dedo: mover el puntero · Toque: clic · Toque largo o toque con dos dedos: botón derecho · Toque largo y arrastre: arrastrar · Dos dedos: desplazar · Pellizco: zoom';

  @override
  String get showKeyboard => 'Teclado';

  @override
  String get extraKeys => 'Teclas adicionales';

  @override
  String get extraKeysHelp =>
      'Ctrl, Alt, Shift y Win: un toque vale para la siguiente tecla o clic; dos toques bloquean hasta tocar de nuevo.';

  @override
  String modifierOnce(String key) {
    return '$key: siguiente tecla';
  }

  @override
  String modifierLocked(String key) {
    return '$key: bloqueada';
  }

  @override
  String get remoteScreens => 'Pantallas del equipo';

  @override
  String get allScreens => 'Todas las pantallas';

  @override
  String screenNumber(int number) {
    return 'Pantalla $number';
  }

  @override
  String primaryScreen(int number) {
    return 'Pantalla $number (principal)';
  }

  @override
  String get nextScreen => 'Siguiente pantalla';

  @override
  String get fitToScreen => 'Ajustar a la pantalla';

  @override
  String get sessionPanel => 'Panel de la sesión';

  @override
  String get hideToolbar => 'Ocultar la barra';

  @override
  String get showToolbar => 'Mostrar la barra';

  @override
  String get moveToolbar => 'Arrastre para mover la barra';

  @override
  String get gestureHelp => 'Gestos';

  @override
  String hostRefused(String name) {
    return '$name rechazó la conexión. Comprueba si esta cuenta tiene permiso de acceso remoto en ese equipo.';
  }

  @override
  String hostRefusedMode(String name) {
    return '$name rechazó la conexión. Comprueba, en ese equipo, que el acceso remoto esté activado para el modo elegido y que no haya una sesión abierta en el otro modo ni otra persona usando el monitor.';
  }

  @override
  String get sessionOpenNotice => 'Sesión remota abierta';

  @override
  String get sessionOpenNoticeText =>
      'EveryDesk sigue conectado. Toca para volver.';
}
