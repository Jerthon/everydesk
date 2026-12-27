// Espanhol do catálogo de motivos (T-241); o que faltar aqui aparece em português.

const Map<String, (String, String?)> reasonCatalogEs = {
  'ED-PRIV-001': (
    'El modo privado no está disponible en este host: el backend no saca la sesión de la pantalla física.',
    'Usa el servidor de EveryDesk en una sesión de KDE Plasma (con Plasma Login, SDDM o GDM) o KRdp 6.8+ con Plasma Login o SDDM; el diagnóstico muestra el motivo.',
  ),
  'ED-PRIV-002': (
    'Falló la verificación de la cortina de la consola física.',
    'La sesión se bloqueó por seguridad; revisa el log del backend.',
  ),
  'ED-PRIV-003': (
    'Una salida física volvió a mostrar la sesión protegida.',
    'Se aplicó fail-closed; informa la combinación detectada.',
  ),
  'ED-PRIV-004': (
    'Hay audio reproduciéndose en altavoces físicos durante la sesión privada.',
    'Se aplicó fail-closed; revisa el enrutamiento de audio de la sesión.',
  ),
  'ED-PRIV-005': ('El backend no admite compartir con la pantalla física en esta versión.', null),
  'ED-PRIV-006': (
    'La matriz de compatibilidad registra que este modo o función no funciona en esta combinación.',
    'El diagnóstico muestra la entrada de la matriz; usa otro backend o endpoint.',
  ),
  'ED-PRIV-007': (
    'El handoff no se confirmó dentro del tiempo límite.',
    'Se aplicó fail-closed; intenta conectarte de nuevo.',
  ),
  'ED-PRIV-008': ('El producto abrió el micrófono o la cámara físicos del host.', 'Se aplicó fail-closed.'),
  'ED-PRIV-009': ('La sesión debería estar bloqueada y no lo está.', 'Se aplicó fail-closed.'),
  'ED-PRIV-010': ('La salida virtual está inactiva o vinculada a otra sesión.', null),
  'ED-PRIV-011': (
    'La matriz de compatibilidad registra soporte parcial en esta combinación; no habilita el modo privado.',
    null,
  ),
  'ED-PRIV-012': ('Solo se puede compartir desde una sesión privada activa.', null),
  'ED-PRIV-013': (
    'Estado anterior desconocido tras reiniciar el agente.',
    'Se aplicó fail-closed hasta una nueva verificación.',
  ),
  'ED-PRIV-014': (
    'Una verificación de privacidad lleva demasiado tiempo sin datos.',
    'Verifica que el agente de sesión esté en ejecución.',
  ),
  'ED-SESS-001': (
    'No hay ninguna sesión gráfica del usuario en seat0.',
    'Inicia sesión en el equipo o usa un endpoint REMOTE_LOGIN explícito, si está aprovisionado.',
  ),
  'ED-SESS-002': ('Hay más de una sesión gráfica candidata para el usuario.', 'Cierra las sesiones duplicadas.'),
  'ED-SESS-003': ('La identidad autenticada no coincide con el titular de la sesión.', null),
  'ED-SESS-004': ('Ya hay una conexión remota activa para esta sesión.', 'Cierra la conexión anterior.'),
  'ED-SESS-005': (
    'La política no permite tomar el control de una sesión local desbloqueada.',
    'Bloquea la sesión antes de irte.',
  ),
  'ED-SESS-006': ('La recuperación presencial está en curso.', null),
  'ED-POL-001': (
    'Acceso denegado por la política (titular, red de origen o ventana de horario).',
    'Revisa la configuración del acceso desatendido.',
  ),
  'ED-POL-002': ('El modo laboratorio está prohibido por esta política.', null),
  'ED-POL-003': (
    'Modo laboratorio activo: combinaciones no homologadas habilitadas para pruebas.',
    'Nunca lo uses en producción.',
  ),
  'ED-POL-004': (
    'El acceso desatendido no está habilitado en este host.',
    'Habilítalo con `everydeskctl unattended enable`.',
  ),
  'ED-POL-005': ('Documento de política no válido.', null),
  'ED-PORT-001': ('El puerto ya está en uso por otro servicio.', 'Elige otro puerto u otra IP.'),
  'ED-PORT-002': (
    'El puerto RDP está expuesto en una interfaz o zona pública.',
    'Ajusta la zona del firewall o usa una VPN.',
  ),
  'ED-PORT-003': ('Ya existe un endpoint en esta IP y puerto.', null),
  'ED-PORT-004': (
    'El puerto está abierto a toda la zona del firewall; la restricción de origen no tiene efecto.',
    'Quita el puerto o el servicio rdp de la zona y deja que el agente habilite solo los orígenes permitidos.',
  ),
  'ED-VPN-001': (
    'Red de origen pública configurada sin una VPN activa que la cubra.',
    'Prefiere WireGuard/Headscale con MFA en el servidor de la VPN; evita RDP expuesto a Internet.',
  ),
  'ED-PORT-005': (
    'El firewall del host no está gestionado por el agente; la restricción de origen solo vale en la autorización.',
    'Activa firewalld (systemctl enable --now firewalld).',
  ),
  'ED-PORT-006': (
    'El servidor de este endpoint ya atiende a otro endpoint y solo escucha en el puerto de este último.',
    'Quita uno de los dos: KRdp y GRD headless atienden un endpoint por cuenta; GRD de sistema y xrdp, uno por host. El servidor integrado atiende varios.',
  ),
  'ED-CERT-001': ('El certificado fijado cambió.', 'Compara las huellas fuera de banda antes de volver a fijar.'),
  'ED-CERT-002': (
    'Cadena de certificados no confiable.',
    'Instala la CA corporativa o fija el certificado explícitamente.',
  ),
  'ED-CERT-003': ('El nombre del host no coincide con el certificado.', 'Usa el FQDN que figura en el certificado.'),
  'ED-CERT-004': (
    'La política no permite fijar certificados no confiables.',
    'Usa un certificado emitido por una CA o la prefijación mediante el Control Plane.',
  ),
  'ED-AUTH-001': (
    'Falló la autenticación.',
    'Revisa el usuario y la contraseña. Si la contraseña cambió en el equipo remoto, actualiza la que está guardada en esta conexión.',
  ),
  'ED-DIR-001': (
    'Cuenta de dominio no resuelta: controlador no disponible o cuenta inexistente.',
    'Verifica la red hasta el controlador de dominio y `everydeskctl domain status`.',
  ),
  'ED-AUTH-002': ('Cuenta expirada, bloqueada o sin derecho de inicio de sesión remoto.', 'Contacta al administrador.'),
  'ED-AUTH-003': (
    'La cuenta no está habilitada para el acceso remoto en el equipo remoto.',
    'En el equipo remoto, confirma la contraseña de la cuenta para el acceso remoto: en EveryDesk, en Este equipo › Estado, con `everydeskctl account-password confirm` o bloqueando y desbloqueando la pantalla una vez. En Windows, la cuenta necesita el derecho de inicio de sesión mediante Servicios de Escritorio remoto.',
  ),
  'ED-GW-001': ('Falló la autenticación en el RD Gateway.', null),
  'ED-GW-002': ('El RD Gateway denegó el acceso por la política (CAP/RAP).', 'La CAP del gateway autoriza cuentas; la RAP, equipos y puertos. Si el detalle menciona la RAP, el equipo debe estar en su grupo, con la dirección en la forma que ella espera (FQDN o IP), y un equipo fuera del dominio entra por un grupo administrado por el gateway: pida la autorización al administrador del gateway.'),
  'ED-GW-003': ('Certificado del RD Gateway no válido.', null),
  'ED-AUD-001': ('El backend no admite micrófono (AUDIO_INPUT) en esta versión.', null),
  'ED-AUD-002': ('El backend no admite salida de audio (RDPSND) en esta versión.', null),
  'ED-SEL-001': ('Se detectó una denegación de SELinux/AppArmor.', 'Instala el módulo de política de EveryDesk.'),
  'ED-PWR-001': ('La política de energía suspenderá el host.', 'Abre el asistente de energía.'),
  'ED-BKD-001': ('Backend no instalado.', null),
  'ED-BKD-002': ('No se pudo determinar la versión del backend.', null),
  'ED-BKD-003': ('El backend devolvió un error.', null),
  'ED-BKD-004': ('El backend no expone eventos suficientes para la verificación.', null),
  'ED-BKD-005': (
    'El backend no ofrece este modo o función en este host.',
    'Usa otro backend o endpoint; el diagnóstico muestra el motivo.',
  ),
  'ED-BKD-006': (
    'El backend no permite elegir la IP de escucha.',
    'Usa \'*\' y restringe el origen con el firewall, o elige otro backend.',
  ),
  'ED-BKD-007': (
    'El backend no ofrece NLA: la contraseña solo se pide después de TLS, en la pantalla de inicio de sesión del servidor.',
    'Los clientes EveryDesk rechazan la conexión; usa un backend con NLA o solo clientes Microsoft.',
  ),
  'ED-BKD-008': ('Función negociada entre el cliente y el servidor al conectarse.', null),
  'ED-PRB-001': ('Falló una sonda del entorno.', null),
  'ED-MTX-001': ('Firma de la matriz de compatibilidad no válida.', 'Reinstala la matriz desde el canal oficial.'),
  'ED-MTX-002': ('Matriz de compatibilidad mal formada.', null),
  'ED-MTX-003': ('No hay ninguna clave de confianza configurada para la matriz.', null),
  'ED-NET-001': ('El host no respondió en la red.', 'Verifica la conexión, la VPN y que el host esté encendido.'),
  'ED-NET-002': ('Se agotó el tiempo durante la conexión.', 'Verifica la red e inténtalo de nuevo.'),
  'ED-NET-003': ('No se pudo resolver el nombre del host.', 'Revisa la dirección o el DNS de la red.'),
  'ED-PROTO-001': ('Error de protocolo RDP.', 'Actualiza el cliente o el servidor e inténtalo de nuevo.'),
  'ED-PROTO-002': (
    'El servidor rechazó la negociación de seguridad (NLA).',
    'Si el equipo al que accedes acepta la contraseña de la cuenta (sin NLA), marca “Iniciar sesión con la contraseña de la cuenta del equipo” en la conexión. Si no, habilita NLA en el servidor: el cliente no reduce la seguridad por su cuenta.',
  ),
  'ED-ENG-001': ('Función no admitida por el motor RDP de este build.', 'Usa un build con el motor necesario.'),
  'ED-VLT-001': (
    'Bóveda de credenciales del sistema no disponible.',
    'La credencial vale solo para esta sesión; revisa el llavero del sistema.',
  ),
  'ED-ROUTE-001': (
    'La ruta exige un RD Gateway, pero el perfil no tiene un gateway configurado.',
    'Configura el gateway o cambia la preferencia de ruta.',
  ),
  'ED-CLI-001': ('Operación cancelada por el usuario.', null),
  'ED-CLI-002': ('Perfil de conexión no válido o inexistente.', 'Revisa el perfil.'),
  'ED-CLI-003': (
    'La política no permite fijar certificados manualmente.',
    'En el perfil corporativo, la fijación viene del Control Plane.',
  ),
  'ED-UPD-001': (
    'Manifiesto de actualización sin una firma válida de una clave de confianza.',
    'Se rechazó la actualización; reinstala desde el canal oficial.',
  ),
  'ED-UPD-002': ('La versión ofrecida es anterior a la instalada y no hay una directiva de rollback firmada.', null),
  'ED-UPD-003': (
    'El paquete descargado no coincide con el tamaño ni con el SHA-256 del manifiesto firmado.',
    'Inténtalo de nuevo; si persiste, informa el canal de distribución.',
  ),
  'ED-UPD-004': (
    'Documento expirado o más antiguo que el último aceptado (posible replay).',
    'Verifica el reloj del sistema y el canal de actualización.',
  ),
  'ED-UPD-005': (
    'Falló la instalación de la actualización; se mantuvo o restauró la versión anterior.',
    'Revisa el log del instalador.',
  ),
  'ED-CLI-004': ('La sesión expirará pronto.', 'Guarda tu trabajo; al expirar, la sesión se bloquea y se desconecta.'),
  'ED-CLI-005': ('Sesión finalizada: terminó el plazo del acceso.', 'Solicita un nuevo acceso para continuar.'),
  'ED-CLI-006': ('Sesión finalizada por inactividad.', 'Conéctate de nuevo cuando lo necesites.'),
  'ED-CLI-007': ('Modo de solo visualización: el teclado y el mouse no se envían al host.', null),
  'ED-CLI-008': ('Este tipo de entrada está bloqueado por la política de la sesión.', null),
  'ED-SSH-001': (
    'La clave del host SSH cambió.',
    'Compara la huella fuera de banda antes de aceptarla; en el perfil corporativo, la nueva clave viene del Control Plane.',
  ),
  'ED-SSH-002': (
    'Clave de host SSH desconocida y la política no permite confiar en el primer uso.',
    'Prefija la huella de la clave del host en el perfil o mediante el Control Plane.',
  ),
  'ED-SSH-003': (
    'El servidor SSH rechazó la autenticación.',
    'Revisa el usuario y la contraseña o la clave registrada en el perfil.',
  ),
  'ED-SSH-004': (
    'Clave privada SSH no válida o ausente en la bóveda.',
    'Importa la clave en formato OpenSSH; queda en la bóveda del sistema.',
  ),
  'ED-SSH-005': ('La política no permite una terminal SSH en este acceso.', null),
  'ED-SSH-006': ('Transferencia de archivos bloqueada por la política.', null),
  'ED-SSH-007': ('Archivo por encima del límite de tamaño de la política.', null),
  'ED-SSH-008': (
    'Error al leer o escribir el archivo local de la transferencia.',
    'Revisa la ruta, los permisos y el espacio en disco.',
  ),
};
