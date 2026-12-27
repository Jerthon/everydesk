// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'host_localizations.dart';

// ignore_for_file: type=lint

/// The translations for Spanish Castilian (`es`).
class HostLocalizationsEs extends HostLocalizations {
  HostLocalizationsEs([String locale = 'es']) : super(locale);

  @override
  String get appTitle => 'EveryDesk';

  @override
  String get appSubtitle => 'Este equipo';

  @override
  String get accountPasswordConfirm => 'Confirmar contraseña';

  @override
  String get accountPasswordConfirmed => 'Contraseña confirmada.';

  @override
  String get accountPasswordField => 'Contraseña de esta cuenta';

  @override
  String get accountPasswordHelp =>
      'mstsc inicia sesión con el nombre de usuario y la contraseña de esta cuenta. EveryDesk guarda solo el hash de la contraseña, que se obtiene del inicio de sesión y del desbloqueo de la pantalla. Confírmala aquí si no has escrito la contraseña desde que creaste el endpoint, o si la cambiaste en la configuración del sistema.';

  @override
  String get accountPasswordMissing =>
      'Contraseña de la cuenta aún sin confirmar';

  @override
  String get accountPasswordRefused => 'El sistema rechazó la contraseña.';

  @override
  String get accountPasswordStored => 'Contraseña de la cuenta confirmada';

  @override
  String get accountPasswordTitle =>
      'Contraseña de la cuenta para el acceso remoto';

  @override
  String get acknowledgementAccept =>
      'He leído y acepto; el agente registra quién aceptó, cuándo y el texto mostrado.';

  @override
  String get acknowledgementText =>
      'Al habilitar el acceso desatendido, se podrá acceder a este equipo de forma remota sin nadie presente, según los usuarios, redes y horarios definidos aquí. Durante el acceso, la pantalla física permanece protegida y bloqueada, y cada conexión queda registrada en la auditoría. Puedes revocarlo en cualquier momento, y al revocarlo se cierran las sesiones en curso.';

  @override
  String get acknowledgementTitle => 'Aceptación del acceso desatendido';

  @override
  String get addWindow => 'Agregar ventana de horario';

  @override
  String get agentStoppedHelp =>
      'Con el agente detenido, este equipo no acepta acceso remoto. Iniciarlo pide la contraseña de administrador.';

  @override
  String get apply => 'Aplicar';

  @override
  String get assistedHelp =>
      'Libera la pantalla física para que alguien pueda seguir tu sesión remota. La liberación es temporal, requiere tu contraseña (polkit) y se puede revocar en cualquier momento.';

  @override
  String get assistedTitle => 'Acceso asistido (compartir mi sesión)';

  @override
  String get auditAll => 'Todos los usuarios (administrador)';

  @override
  String get auditEmpty => 'No hay eventos registrados.';

  @override
  String get auditHelp =>
      'De forma predeterminada solo ves tus propios eventos; ver todos requiere autenticación de administrador.';

  @override
  String get auditTitle => 'Registro de auditoría';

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
  String get backendsTitle => 'Backends y modos';

  @override
  String get bindAddress => 'IP de escucha';

  @override
  String get bindAddressHelp =>
      '* para todas; restringe el origen con el firewall';

  @override
  String get bindInvalid =>
      'Use * para todas las direcciones, o una IP de este equipo.';

  @override
  String get cancel => 'Cancelar';

  @override
  String capabilityStatus(String status) {
    String _temp0 = intl.Intl.selectLogic(status, {
      'SUPPORTED': 'compatible',
      'PARTIAL': 'parcial',
      'UNSUPPORTED': 'no compatible',
      'other': '$status',
    });
    return '$_temp0';
  }

  @override
  String get certificateFingerprint => 'Huella SHA-256 del certificado';

  @override
  String get clearSearch => 'Borrar búsqueda';

  @override
  String get confirm => 'Confirmar';

  @override
  String get connectivityTitle => 'Prueba de conectividad';

  @override
  String get copy => 'Copiar';

  @override
  String cpDeviceId(String id) {
    return 'Dispositivo: $id';
  }

  @override
  String get cpEnroll => 'Registrar';

  @override
  String cpEnrolledAt(String url) {
    return 'Registrado en $url';
  }

  @override
  String get cpEnrollHostIntro =>
      'Registra este host en el Control Plane con el token de un solo uso del administrador. La clave del host se crea aquí y al servidor solo llega la clave pública.';

  @override
  String cpLastHeartbeat(String when) {
    return 'Último contacto: $when';
  }

  @override
  String cpPolicyVersion(String version) {
    return 'Versión de la política $version';
  }

  @override
  String get cpRevoked => 'Dispositivo revocado en el Control Plane';

  @override
  String get cpToken => 'Token de un solo uso';

  @override
  String get cpTokenHelp => 'Válido para un único registro; no se guarda.';

  @override
  String get cpUrl => 'Dirección del Control Plane';

  @override
  String get create => 'Crear';

  @override
  String currentUserAdded(String name) {
    return 'Tu usuario ($name) se agregó a los titulares de cuenta permitidos.';
  }

  @override
  String curtain(String mechanism) {
    String _temp0 = intl.Intl.selectLogic(mechanism, {
      'SeatSwitch': 'cambio de sesión del seat (greeter en la pantalla física)',
      'CompositorOutputs': 'salidas físicas apagadas por el compositor',
      'other': '$mechanism',
    });
    return 'Cortina: $_temp0';
  }

  @override
  String get devicesTitle => 'Dispositivo y Control Plane';

  @override
  String get disabled => 'deshabilitado';

  @override
  String get done => 'Listo';

  @override
  String get enabled => 'habilitado';

  @override
  String get endpointCreated => 'Endpoint creado';

  @override
  String get endpointId => 'Identificador';

  @override
  String get endpointIdHelp => 'Letras minúsculas sin tilde, números, - y _.';

  @override
  String get endpointIdRequired => 'Indique un identificador.';

  @override
  String get endpointIdTaken => 'Ya existe un endpoint con ese identificador.';

  @override
  String get endpointsHelp =>
      'Cada endpoint es una IP y un puerto. El del backend EveryDesk puede ofrecer más de un modo, y quien se conecta elige cuál usar; en los otros backends, el endpoint tiene un único modo. Los modos distintos de PRIVATE_EXISTING abren otra sesión o dejan la pantalla física visible.';

  @override
  String get endpointsTitle => 'Endpoints';

  @override
  String get enrolled => 'Host registrado.';

  @override
  String get errorAccessDenied =>
      'Acción no autorizada: polkit la rechazó o se canceló la autenticación.';

  @override
  String get errorAgentMissing =>
      'El agente de EveryDesk no está en ejecución. Inícialo en la tarjeta Servicio, en Estado.';

  @override
  String get everydeskCreated =>
      'Quien se conecte inicia sesión con el nombre de usuario y la contraseña de esta cuenta.';

  @override
  String get everydeskLoginHelp =>
      'Quien se conecte inicia sesión con el nombre de usuario y la contraseña de esta cuenta, con NLA, desde mstsc o la app de EveryDesk. No hay contraseña de soporte.';

  @override
  String get explicitOptIn =>
      'Confirmo que este endpoint no atiende la sesión existente con la pantalla protegida.';

  @override
  String featureName(String feature) {
    String _temp0 = intl.Intl.selectLogic(feature, {
      'AUDIO_OUT': 'Audio remoto',
      'AUDIO_IN': 'Micrófono del cliente',
      'CLIPBOARD_TEXT': 'Portapapeles de texto',
      'DYNAMIC_RESOLUTION': 'Resolución dinámica',
      'MULTIMONITOR': 'Varios monitores',
      'SHARED_ASSISTANCE_IN_PLACE': 'Compartir sin reconectar',
      'SHARED_ASSISTANCE_RECONNECT': 'Compartir con reconexión',
      'other': '$feature',
    });
    return '$_temp0';
  }

  @override
  String firewallManaged(int rules) {
    return 'Firewall gestionado por el agente ($rules reglas)';
  }

  @override
  String get firewallTitle => 'Firewall';

  @override
  String get firewallUnmanaged =>
      'Firewall no gestionado por el agente: la restricción de origen solo se aplica en la autorización.';

  @override
  String groupId(int id) {
    return 'Grupo $id';
  }

  @override
  String handoffState(String state) {
    String _temp0 = intl.Intl.selectLogic(state, {
      'LOCAL_ACTIVE': 'En uso en el equipo',
      'LOCAL_LOCKED': 'Bloqueada en el equipo',
      'PREPARE_HANDOFF': 'Preparando el acceso',
      'PRIVATE_REMOTE_ACTIVE': 'Acceso remoto privado',
      'PRIVATE_DISCONNECTED': 'Remota, desconectada',
      'SHARED_ASSISTANCE': 'Asistencia compartida',
      'LOCAL_RECLAIM': 'Retomada en el equipo',
      'FAIL_CLOSED': 'Bloqueada por seguridad',
      'other': '$state',
    });
    return '$_temp0';
  }

  @override
  String get hostCaptureNever =>
      'El micrófono y la cámara físicos de este equipo nunca van a quien se conecta.';

  @override
  String installedVersion(String version) {
    return 'EveryDesk $version';
  }

  @override
  String get listening => 'escuchando';

  @override
  String get logindAdminHelp =>
      'Como administrador: crea /etc/systemd/logind.conf.d/50-everydesk.conf con [Login] e IdleAction=ignore, y luego ejecuta systemctl kill -s HUP systemd-logind.';

  @override
  String logindSuspends(String action) {
    return 'El sistema se suspende por inactividad (IdleAction=$action)';
  }

  @override
  String matrixChannelError(String error) {
    return 'La última verificación del canal falló: $error';
  }

  @override
  String matrixEntries(int count) {
    return '$count combinaciones en la matriz de compatibilidad';
  }

  @override
  String matrixFromChannel(String serial, int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count combinaciones conocidas',
      one: '1 combinación conocida',
    );
    return 'Matriz de compatibilidad $serial, del canal de la organización, con $_temp0';
  }

  @override
  String matrixFromPackage(String serial, int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count combinaciones conocidas',
      one: '1 combinación conocida',
    );
    return 'Matriz de compatibilidad $serial, del paquete, con $_temp0';
  }

  @override
  String get matrixHelp =>
      'La matriz enumera lo que se sabe que falla en cada combinación de sistema y servidor RDP. Viene con el paquete; con un canal configurado por la organización, llega firmada por ese canal.';

  @override
  String get matrixNone =>
      'Sin matriz de compatibilidad: solo se aplican las sondas de este equipo';

  @override
  String matrixOutcome(String outcome, String serial) {
    String _temp0 = intl.Intl.selectLogic(outcome, {
      'up_to_date': 'La matriz ya es la más reciente ($serial).',
      'installed': 'Matriz $serial instalada.',
      'rolled_back': 'Se volvió a la matriz $serial.',
      'other': '$outcome $serial',
    });
    return '$_temp0';
  }

  @override
  String matrixUnavailable(String error) {
    return 'Matriz de compatibilidad no disponible: solo se aplican las sondas de este equipo ($error).';
  }

  @override
  String get mediaAudioOut => 'Sonido de este equipo';

  @override
  String get mediaAudioOutHelp =>
      'Lo que se reproduce aquí sale por el equipo de quien se conecta.';

  @override
  String get mediaBlockedByPolicy =>
      'Bloqueado por la política de este equipo.';

  @override
  String get mediaCamera => 'Cámara de quien se conecta';

  @override
  String get mediaCameraHelp =>
      'Los navegadores, OBS y otros programas de aquí que usan cámaras de PipeWire ven la cámara de quien se conecta, cuando también está activada en la app del otro lado.';

  @override
  String get mediaHelp =>
      'Funciones de cada servidor en esta versión; lo que la política prohíbe nunca llega a quien se conecta.';

  @override
  String get mediaMicrophoneIn => 'Micrófono de quien se conecta';

  @override
  String get mediaMicrophoneInHelp =>
      'Los programas de aquí oyen el micrófono de quien se conecta, si además lo activan en su app.';

  @override
  String get mediaNeedsAgent =>
      'El agente en ejecución no tiene estas opciones; reinicia el servicio en Estado.';

  @override
  String get mediaTitle => 'Qué ofrece cada servidor';

  @override
  String minutes(int count) {
    return '$count min';
  }

  @override
  String modeName(String mode) {
    String _temp0 = intl.Intl.selectLogic(mode, {
      'AUTO': 'Automático',
      'PRIVATE_EXISTING': 'Sesión existente, privada',
      'SHARED_ASSISTANCE': 'Sesión existente, compartida',
      'REMOTE_LOGIN': 'Nuevo inicio de sesión (sesión separada)',
      'VIRTUAL_HEADLESS': 'Sesión virtual sin monitor',
      'SHADOW': 'Observación',
      'other': '$mode',
    });
    return '$_temp0';
  }

  @override
  String get navAccess => 'Autorizaciones';

  @override
  String get navAudit => 'Registros';

  @override
  String get navConnectivity => 'Conectividad';

  @override
  String get navMedia => 'Multimedia';

  @override
  String get navPower => 'Energía';

  @override
  String get navSessions => 'Sesiones';

  @override
  String get navStatus => 'Estado';

  @override
  String get newEndpoint => 'Nuevo endpoint';

  @override
  String get noBackends => 'No se detectó ningún backend RDP.';

  @override
  String get noCurtain =>
      'Sin mecanismo de cortina: modo privado no disponible';

  @override
  String get noEndpoints => 'No hay ningún endpoint aprovisionado.';

  @override
  String get noOwnSession =>
      'No se identificó la sesión gráfica propia (falta XDG_SESSION_ID).';

  @override
  String get noSessions => 'No hay ninguna sesión gráfica por ahora.';

  @override
  String get notListening => 'no escucha';

  @override
  String get port => 'Puerto';

  @override
  String get portInvalid => 'Use un puerto de 1 a 65535.';

  @override
  String portTaken(String id) {
    return 'Puerto ya usado por el endpoint $id.';
  }

  @override
  String get powerFailed => 'No se pudo cambiar el ajuste de energía.';

  @override
  String get powerHelp =>
      'Para aceptar acceso remoto, este equipo debe estar encendido y activo. Estas opciones se aplican a esta cuenta, con el equipo conectado a la corriente; con batería, el sistema mantiene sus propios ajustes.';

  @override
  String powerHours(int hours) {
    String _temp0 = intl.Intl.pluralLogic(
      hours,
      locale: localeName,
      other: 'Después de $hours horas',
      one: 'Después de 1 hora',
    );
    return '$_temp0';
  }

  @override
  String get powerIdleLabel => 'Suspender cuando nadie lo use';

  @override
  String get powerIdleNeverHelp =>
      'El equipo se mantiene activo esperando acceso remoto.';

  @override
  String get powerIdleUnsupported =>
      'EveryDesk no configura este entorno de escritorio; usa los ajustes de energía del sistema.';

  @override
  String get powerIdleWarning =>
      'Mientras está suspendido, el equipo no acepta acceso remoto hasta que alguien lo reactive.';

  @override
  String get powerLidAdmin =>
      'En este entorno de escritorio, la acción de la tapa es del sistema (logind), y solo el administrador puede cambiarla.';

  @override
  String powerLidChoice(String choice) {
    String _temp0 = intl.Intl.selectLogic(choice, {
      'nothing': 'No hacer nada',
      'lock': 'Bloquear la pantalla',
      'suspend': 'Suspender',
      'other': '$choice',
    });
    return '$_temp0';
  }

  @override
  String get powerLidLabel => 'Al cerrar la tapa';

  @override
  String powerMinutes(int minutes) {
    return 'Después de $minutes min';
  }

  @override
  String get powerNever => 'Nunca';

  @override
  String get powerRecommended => 'Usar lo recomendado para el acceso remoto';

  @override
  String get powerSystemDefault => 'Predeterminado del sistema';

  @override
  String get powerTitle => 'Energía con el equipo enchufado';

  @override
  String get principalAdd => 'Agregar';

  @override
  String principalAlready(String name) {
    return '$name ya está en la lista.';
  }

  @override
  String principalGid(int id) {
    return 'GID $id';
  }

  @override
  String get principalGroup => 'Grupo';

  @override
  String get principalNameOrId => 'Nombre o número (UID/GID)';

  @override
  String principalNotFound(String name) {
    return 'Cuenta o grupo no encontrado: $name';
  }

  @override
  String principalRemove(String name) {
    return 'Quitar $name';
  }

  @override
  String principalsCount(int users, int groups) {
    String _temp0 = intl.Intl.pluralLogic(
      users,
      locale: localeName,
      other: '$users usuarios',
      one: '1 usuario',
      zero: 'ningún usuario',
    );
    String _temp1 = intl.Intl.pluralLogic(
      groups,
      locale: localeName,
      other: '$groups grupos',
      one: '1 grupo',
      zero: 'ningún grupo',
    );
    return '$_temp0 · $_temp1';
  }

  @override
  String get principalsEmpty =>
      'No hay ningún usuario ni grupo permitido. Sin uno, no se puede activar el acceso desatendido.';

  @override
  String get principalsHelp =>
      'Quién puede conectarse sin nadie presente. Las cuentas y grupos de dominio se resuelven mediante SSSD.';

  @override
  String principalsNoMatch(String query) {
    return 'Sin resultados para \"$query\".';
  }

  @override
  String get principalsSearch => 'Buscar usuarios o grupos';

  @override
  String get principalsTitle => 'Usuarios y grupos permitidos';

  @override
  String principalUid(int id) {
    return 'UID $id';
  }

  @override
  String get principalUser => 'Usuario';

  @override
  String get principalYou => 'tú';

  @override
  String privacyStateName(String state) {
    String _temp0 = intl.Intl.selectLogic(state, {
      'LOCAL_ONLY': 'Solo local',
      'PREPARING': 'Preparando la protección',
      'PRIVATE_ACTIVE': 'Privada: pantalla física protegida',
      'SHARED_EXPLICIT': 'Compartida con la pantalla física',
      'LOCKED_DISCONNECTED': 'Desconectada y bloqueada',
      'LOCAL_RECLAIM': 'Retomada en el equipo',
      'UNSUPPORTED': 'Modo privado no compatible',
      'ERROR_FAIL_CLOSED': 'Fail-closed: sesión bloqueada',
      'other': '$state',
    });
    return '$_temp0';
  }

  @override
  String get provisionAccountPasswordHelp =>
      'Escríbela ahora para que quien se conecte ya pueda iniciar sesión con ella. En blanco, se confirma en el próximo inicio de sesión o desbloqueo de la pantalla.';

  @override
  String get provisionAccountPasswordStoredHelp =>
      'Contraseña ya confirmada. Escríbela solo si la cambiaste en la configuración del sistema.';

  @override
  String get publiclyExposed => 'EXPUESTO públicamente';

  @override
  String get refresh => 'Actualizar';

  @override
  String get remediation => 'Cómo solucionarlo';

  @override
  String get remediationTitle => 'Problemas y soluciones';

  @override
  String get remoteMediaHelp =>
      'Se aplican al servidor de EveryDesk de esta cuenta a partir de la próxima conexión. El Escritorio remoto de KDE, el de GNOME y xrdp siguen sus propios ajustes.';

  @override
  String get remoteMediaTitle =>
      'Sonido, micrófono y cámara en el acceso remoto';

  @override
  String get remove => 'Quitar';

  @override
  String removeEndpointBody(String id) {
    return '¿Quitar el endpoint $id? El backend vuelve a su configuración anterior.';
  }

  @override
  String get removeEndpointTitle => 'Quitar endpoint';

  @override
  String get revokeShare => 'Revocar uso compartido';

  @override
  String get rollbackMatrix => 'Volver a la matriz anterior';

  @override
  String get save => 'Guardar';

  @override
  String get saved => 'Configuración guardada.';

  @override
  String serviceAction(String action) {
    String _temp0 = intl.Intl.selectLogic(action, {
      'start': 'Iniciar',
      'stop': 'Detener',
      'restart': 'Reiniciar',
      'other': '$action',
    });
    return '$_temp0';
  }

  @override
  String serviceFailed(String message) {
    return 'systemd rechazó la acción: $message';
  }

  @override
  String serviceName(String unit) {
    String _temp0 = intl.Intl.selectLogic(unit, {
      'agent': 'Agente de EveryDesk',
      'server': 'Servidor de acceso remoto de esta sesión',
      'other': '$unit',
    });
    return '$_temp0';
  }

  @override
  String serviceSince(String when) {
    return 'desde $when';
  }

  @override
  String serviceState(String state) {
    String _temp0 = intl.Intl.selectLogic(state, {
      'active': 'En ejecución',
      'reloading': 'En ejecución',
      'activating': 'Iniciando…',
      'deactivating': 'Deteniendo…',
      'failed': 'Falló',
      'inactive': 'Detenido',
      'missing': 'No instalado',
      'other': 'Estado desconocido',
    });
    return '$_temp0';
  }

  @override
  String serviceStopBody(String unit) {
    String _temp0 = intl.Intl.selectLogic(unit, {
      'agent': 'Este equipo deja de aceptar acceso remoto, y el acceso desatendido deja de funcionar hasta que el agente vuelva. Vuelve al reiniciar el equipo o con el botón Iniciar. Detenerlo pide la contraseña de administrador.',
      'other': 'Quien esté conectado por esta sesión se desconecta, y el servidor deja de aceptar conexiones hasta que se inicie de nuevo con el botón Iniciar o en el próximo inicio de sesión.',
    });
    return '$_temp0';
  }

  @override
  String serviceStopTitle(String unit) {
    String _temp0 = intl.Intl.selectLogic(unit, {
      'agent': '¿Detener el agente de EveryDesk?',
      'other': '¿Detener el servidor de acceso remoto de esta sesión?',
    });
    return '$_temp0';
  }

  @override
  String get serviceTitle => 'Servicio';

  @override
  String sessionEndpoint(String id) {
    return 'endpoint $id';
  }

  @override
  String sessionLabel(String id) {
    return 'Sesión $id';
  }

  @override
  String get sessionMode => 'Modo de sesión';

  @override
  String get sessionModes => 'Modos de sesión';

  @override
  String get sessionModesHelp =>
      'Marque uno o los dos. Con los dos, quien se conecta con la app EveryDesk elige el modo; los demás clientes RDP entran en el privado.';

  @override
  String get sessionsTitle => 'Sesiones';

  @override
  String get shareControl => 'Control';

  @override
  String get shareDuration => 'Duración';

  @override
  String get shareGranted => 'Uso compartido liberado.';

  @override
  String get shareMySession => 'Compartir mi sesión';

  @override
  String get shareRevoked => 'Uso compartido revocado.';

  @override
  String get shareViewOnly => 'Solo ver';

  @override
  String get sourceNetworks => 'Redes de origen (CIDR)';

  @override
  String get sourceNetworksHelp =>
      'Una por línea; vacío acepta solo redes locales y de VPN. El agente las aplica en el firewall.';

  @override
  String get systemLogin =>
      'Permitir iniciar sesión con la contraseña de la cuenta de este equipo';

  @override
  String get systemLoginCreated =>
      'En la app de quien se conectará, activa \"Iniciar sesión con la contraseña de la cuenta del equipo\" en el perfil de esta conexión y usa el nombre de usuario y la contraseña de la cuenta.';

  @override
  String get systemLoginHelp =>
      'El titular de la cuenta inicia sesión con la contraseña que ya usa aquí. El servidor pasa a aceptar solo TLS, sin NLA, incluso para la contraseña aleatoria de soporte, que sigue funcionando.';

  @override
  String get testPorts => 'Probar puertos locales';

  @override
  String get timeWindows => 'Ventanas de horario';

  @override
  String get transportPassword => 'Contraseña de transporte (NLA)';

  @override
  String get transportPasswordOnce =>
      'Anótala ahora: no se mostrará de nuevo y no es la contraseña de tu cuenta.';

  @override
  String get unattendedEnabled => 'Habilitar acceso desatendido';

  @override
  String get unattendedEnabledHelp =>
      'Si no se habilita, el agente rechaza cualquier acceso remoto.';

  @override
  String get unattendedNotReadable =>
      'No se pudo leer la configuración guardada por el agente. Para no reemplazarla sin verla, la app no guarda desde aquí; usa `sudo everydeskctl unattended enable`.';

  @override
  String get unattendedTitle => 'Acceso desatendido';

  @override
  String unmanagedListeners(String ports) {
    return 'Puertos RDP ajenos al producto: $ports';
  }

  @override
  String get updateMatrix => 'Buscar una matriz nueva';

  @override
  String get updatesViaSystem =>
      'EveryDesk se actualiza con el gestor de paquetes del sistema (Discover, Software, apt o dnf), junto con los demás programas.';

  @override
  String userId(int id) {
    return 'Usuario $id';
  }

  @override
  String get versionTitle => 'Versión y actualizaciones';

  @override
  String get versionUnknown => 'no proviene de un paquete (desarrollo)';

  @override
  String get virtualMonitorTitle => 'Monitor virtual y cortina';

  @override
  String get vpnDown => 'inactiva';

  @override
  String get vpnTitle => 'VPN';

  @override
  String get vpnUp => 'activa';

  @override
  String get wakeOnLanHelp =>
      'Un equipo suspendido o apagado se activa con un paquete enviado por la red. Se aplica desde la próxima vez que la conexión se levante, y la BIOS también debe permitirlo.';

  @override
  String get wakeOnLanNone => 'No hay ninguna conexión cableada activa.';

  @override
  String get wakeOnLanTitle => 'Activar por la red (Wake-on-LAN)';

  @override
  String get warningSeparateSession =>
      'Esto NO atiende la sesión existente: abre otra sesión en el host.';

  @override
  String get warningSharedVisible =>
      'La sesión existente sigue visible en la pantalla física del host.';

  @override
  String weekday(String day) {
    String _temp0 = intl.Intl.selectLogic(day, {
      'mon': 'lun',
      'tue': 'mar',
      'wed': 'mié',
      'thu': 'jue',
      'fri': 'vie',
      'sat': 'sáb',
      'sun': 'dom',
      'other': '$day',
    });
    return '$_temp0';
  }

  @override
  String get windowEnd => 'Fin (HH:MM)';

  @override
  String get windowStart => 'Inicio (HH:MM)';
}
