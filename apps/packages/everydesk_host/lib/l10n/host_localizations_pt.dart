// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'host_localizations.dart';

// ignore_for_file: type=lint

/// The translations for Portuguese (`pt`).
class HostLocalizationsPt extends HostLocalizations {
  HostLocalizationsPt([String locale = 'pt']) : super(locale);

  @override
  String get appTitle => 'EveryDesk';

  @override
  String get appSubtitle => 'Este computador';

  @override
  String get accountPasswordConfirm => 'Confirmar senha';

  @override
  String get accountPasswordConfirmed => 'Senha confirmada.';

  @override
  String get accountPasswordField => 'Senha desta conta';

  @override
  String get accountPasswordHelp =>
      'O mstsc entra com o usuário e a senha desta conta. O EveryDesk guarda só o hash da senha, que vem do login e do desbloqueio da tela. Confirme aqui se ainda não digitou a senha desde que criou o endpoint, ou se trocou a senha nas configurações do sistema.';

  @override
  String get accountPasswordMissing => 'Senha da conta ainda não confirmada';

  @override
  String get accountPasswordRefused => 'O sistema recusou a senha.';

  @override
  String get accountPasswordStored => 'Senha da conta confirmada';

  @override
  String get accountPasswordTitle => 'Senha da conta para o acesso remoto';

  @override
  String get acknowledgementAccept =>
      'Li e aceito; o agente registra quem aceitou, quando e o texto exibido.';

  @override
  String get acknowledgementText =>
      'Ao habilitar o acesso não assistido, este computador poderá ser acessado remotamente sem ninguém presente, pelos usuários, redes e horários definidos aqui. Durante o acesso a tela física fica protegida e bloqueada, e cada conexão é registrada na auditoria. Você pode revogar a qualquer momento, e a revogação encerra as sessões em curso.';

  @override
  String get acknowledgementTitle => 'Aceite do acesso não assistido';

  @override
  String get addWindow => 'Adicionar janela de horário';

  @override
  String get agentStoppedHelp =>
      'Com o agente parado, este computador não aceita acesso remoto. Iniciar pede a senha de administrador.';

  @override
  String get apply => 'Aplicar';

  @override
  String get assistedHelp =>
      'Libere a tela física para alguém acompanhar a sua sessão remota. A liberação é temporária, exige a sua senha (polkit) e pode ser revogada a qualquer momento.';

  @override
  String get assistedTitle => 'Acesso assistido (compartilhar a minha sessão)';

  @override
  String get auditAll => 'Todos os usuários (administrador)';

  @override
  String get auditEmpty => 'Nenhum evento registrado.';

  @override
  String get auditHelp =>
      'Por padrão você vê só os seus eventos; ver todos exige autenticação de administrador.';

  @override
  String get auditTitle => 'Registro de auditoria';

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
  String get backendsTitle => 'Backends e modos';

  @override
  String get bindAddress => 'IP de escuta';

  @override
  String get bindAddressHelp =>
      '* para todos; restrinja a origem pelo firewall';

  @override
  String get bindInvalid =>
      'Use * para todos os endereços, ou um IP deste computador.';

  @override
  String get cancel => 'Cancelar';

  @override
  String capabilityStatus(String status) {
    String _temp0 = intl.Intl.selectLogic(status, {
      'SUPPORTED': 'suportado',
      'PARTIAL': 'parcial',
      'UNSUPPORTED': 'não suportado',
      'other': '$status',
    });
    return '$_temp0';
  }

  @override
  String get certificateFingerprint => 'Impressão SHA-256 do certificado';

  @override
  String get clearSearch => 'Limpar a pesquisa';

  @override
  String get confirm => 'Confirmar';

  @override
  String get connectivityTitle => 'Teste de conectividade';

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
    return 'Registrado em $url';
  }

  @override
  String get cpEnrollHostIntro =>
      'Registre este host no Control Plane com o token de uso único do administrador. A chave do host nasce aqui e só a pública vai ao servidor.';

  @override
  String cpLastHeartbeat(String when) {
    return 'Último contato: $when';
  }

  @override
  String cpPolicyVersion(String version) {
    return 'Política na versão $version';
  }

  @override
  String get cpRevoked => 'Dispositivo revogado no Control Plane';

  @override
  String get cpToken => 'Token de uso único';

  @override
  String get cpTokenHelp => 'Vale para um único registro; não é guardado.';

  @override
  String get cpUrl => 'Endereço do Control Plane';

  @override
  String get create => 'Criar';

  @override
  String currentUserAdded(String name) {
    return 'Seu usuário ($name) foi incluído entre os titulares permitidos.';
  }

  @override
  String curtain(String mechanism) {
    String _temp0 = intl.Intl.selectLogic(mechanism, {
      'SeatSwitch': 'troca de sessão no seat (greeter na tela física)',
      'CompositorOutputs': 'saídas físicas desligadas pelo compositor',
      'other': '$mechanism',
    });
    return 'Cortina: $_temp0';
  }

  @override
  String get devicesTitle => 'Dispositivo e Control Plane';

  @override
  String get disabled => 'desativado';

  @override
  String get done => 'Concluído';

  @override
  String get enabled => 'ativado';

  @override
  String get endpointCreated => 'Endpoint criado';

  @override
  String get endpointId => 'Identificador';

  @override
  String get endpointIdHelp => 'Letras minúsculas sem acento, números, - e _.';

  @override
  String get endpointIdRequired => 'Informe um identificador.';

  @override
  String get endpointIdTaken => 'Já existe um endpoint com esse identificador.';

  @override
  String get endpointsHelp =>
      'Cada endpoint é um IP e uma porta. O do backend EveryDesk pode oferecer mais de um modo, e quem conecta escolhe qual usar; nos outros backends, o endpoint tem um modo só. Modos fora de PRIVATE_EXISTING abrem outra sessão ou deixam a tela física visível.';

  @override
  String get endpointsTitle => 'Endpoints';

  @override
  String get enrolled => 'Host registrado.';

  @override
  String get errorAccessDenied =>
      'Ação não autorizada: o polkit recusou ou a autenticação foi cancelada.';

  @override
  String get errorAgentMissing =>
      'O agente do EveryDesk não está em execução. Inicie-o no cartão Serviço, em Status.';

  @override
  String get everydeskCreated =>
      'Quem acessa entra com o usuário e a senha desta conta.';

  @override
  String get everydeskLoginHelp =>
      'Quem acessa entra com o usuário e a senha desta conta, com NLA, pelo mstsc ou pelo app EveryDesk. Não há senha de suporte.';

  @override
  String get explicitOptIn =>
      'Confirmo que este endpoint não atende a sessão existente com a tela protegida.';

  @override
  String featureName(String feature) {
    String _temp0 = intl.Intl.selectLogic(feature, {
      'AUDIO_OUT': 'Áudio remoto',
      'AUDIO_IN': 'Microfone do cliente',
      'CLIPBOARD_TEXT': 'Clipboard de texto',
      'DYNAMIC_RESOLUTION': 'Resolução dinâmica',
      'MULTIMONITOR': 'Vários monitores',
      'SHARED_ASSISTANCE_IN_PLACE': 'Compartilhar sem reconectar',
      'SHARED_ASSISTANCE_RECONNECT': 'Compartilhar com reconexão',
      'other': '$feature',
    });
    return '$_temp0';
  }

  @override
  String firewallManaged(int rules) {
    return 'Firewall gerido pelo agente ($rules regras)';
  }

  @override
  String get firewallTitle => 'Firewall';

  @override
  String get firewallUnmanaged =>
      'Firewall fora da gestão do agente: a restrição de origem vale só na autorização.';

  @override
  String groupId(int id) {
    return 'Grupo $id';
  }

  @override
  String handoffState(String state) {
    String _temp0 = intl.Intl.selectLogic(state, {
      'LOCAL_ACTIVE': 'Em uso no computador',
      'LOCAL_LOCKED': 'Bloqueada no computador',
      'PREPARE_HANDOFF': 'Preparando o acesso',
      'PRIVATE_REMOTE_ACTIVE': 'Acesso remoto privado',
      'PRIVATE_DISCONNECTED': 'Remota, desconectada',
      'SHARED_ASSISTANCE': 'Assistência compartilhada',
      'LOCAL_RECLAIM': 'Retomada no computador',
      'FAIL_CLOSED': 'Bloqueada por segurança',
      'other': '$state',
    });
    return '$_temp0';
  }

  @override
  String get hostCaptureNever =>
      'O microfone e a câmera físicos deste computador nunca vão para quem acessa.';

  @override
  String installedVersion(String version) {
    return 'EveryDesk $version';
  }

  @override
  String get listening => 'escutando';

  @override
  String get logindAdminHelp =>
      'Como administrador: crie /etc/systemd/logind.conf.d/50-everydesk.conf com [Login] e IdleAction=ignore, e rode systemctl kill -s HUP systemd-logind.';

  @override
  String logindSuspends(String action) {
    return 'O sistema suspende por inatividade (IdleAction=$action)';
  }

  @override
  String matrixChannelError(String error) {
    return 'Última consulta ao canal falhou: $error';
  }

  @override
  String matrixEntries(int count) {
    return '$count combinações na matriz de compatibilidade';
  }

  @override
  String matrixFromChannel(String serial, int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count combinações conhecidas',
      one: '1 combinação conhecida',
    );
    return 'Matriz de compatibilidade $serial, do canal da organização, com $_temp0';
  }

  @override
  String matrixFromPackage(String serial, int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count combinações conhecidas',
      one: '1 combinação conhecida',
    );
    return 'Matriz de compatibilidade $serial, do pacote, com $_temp0';
  }

  @override
  String get matrixHelp =>
      'A matriz lista o que já se sabe que falha em cada combinação de sistema e servidor RDP. Ela vem no pacote; com um canal configurado pela organização, chega assinada por ele.';

  @override
  String get matrixNone =>
      'Sem matriz de compatibilidade: valem só as sondas deste computador';

  @override
  String matrixOutcome(String outcome, String serial) {
    String _temp0 = intl.Intl.selectLogic(outcome, {
      'up_to_date': 'A matriz já é a mais nova ($serial).',
      'installed': 'Matriz $serial instalada.',
      'rolled_back': 'De volta à matriz $serial.',
      'other': '$outcome $serial',
    });
    return '$_temp0';
  }

  @override
  String matrixUnavailable(String error) {
    return 'Matriz de compatibilidade indisponível: valem só as sondas deste computador ($error).';
  }

  @override
  String get mediaAudioOut => 'Som deste computador';

  @override
  String get mediaAudioOutHelp =>
      'O que toca aqui sai no computador de quem acessa.';

  @override
  String get mediaBlockedByPolicy =>
      'Bloqueado pela política deste computador.';

  @override
  String get mediaCamera => 'Câmera de quem acessa';

  @override
  String get mediaCameraHelp =>
      'Navegadores, OBS e outros programas daqui que usam câmeras do PipeWire veem a câmera de quem acessa, quando ela também está ligada no app do outro lado.';

  @override
  String get mediaHelp =>
      'Recursos de cada servidor nesta versão; o que a política proíbe não chega a quem acessa.';

  @override
  String get mediaMicrophoneIn => 'Microfone de quem acessa';

  @override
  String get mediaMicrophoneInHelp =>
      'Os programas daqui ouvem o microfone de quem acessa, se ele também o ligar no app dele.';

  @override
  String get mediaNeedsAgent =>
      'O agente em execução não tem estas opções; reinicie o serviço em Status.';

  @override
  String get mediaTitle => 'O que cada servidor oferece';

  @override
  String minutes(int count) {
    return '$count min';
  }

  @override
  String modeName(String mode) {
    String _temp0 = intl.Intl.selectLogic(mode, {
      'AUTO': 'Automático',
      'PRIVATE_EXISTING': 'Sessão existente, privada',
      'SHARED_ASSISTANCE': 'Sessão existente, compartilhada',
      'REMOTE_LOGIN': 'Novo login (sessão separada)',
      'VIRTUAL_HEADLESS': 'Sessão virtual sem monitor',
      'SHADOW': 'Observação',
      'other': '$mode',
    });
    return '$_temp0';
  }

  @override
  String get navAccess => 'Autorizações';

  @override
  String get navAudit => 'Registros';

  @override
  String get navConnectivity => 'Conectividade';

  @override
  String get navMedia => 'Mídia';

  @override
  String get navPower => 'Energia';

  @override
  String get navSessions => 'Sessões';

  @override
  String get navStatus => 'Status';

  @override
  String get newEndpoint => 'Novo endpoint';

  @override
  String get noBackends => 'Nenhum backend RDP detectado.';

  @override
  String get noCurtain => 'Sem mecanismo de cortina: modo privado indisponível';

  @override
  String get noEndpoints => 'Nenhum endpoint provisionado.';

  @override
  String get noOwnSession =>
      'Sessão gráfica própria não identificada (XDG_SESSION_ID ausente).';

  @override
  String get noSessions => 'Nenhuma sessão gráfica no momento.';

  @override
  String get notListening => 'não escuta';

  @override
  String get port => 'Porta';

  @override
  String get portInvalid => 'Use uma porta de 1 a 65535.';

  @override
  String portTaken(String id) {
    return 'Porta já usada pelo endpoint $id.';
  }

  @override
  String get powerFailed => 'Não foi possível mudar a configuração de energia.';

  @override
  String get powerHelp =>
      'Para aceitar acesso remoto, este computador precisa estar ligado e acordado. Estas opções valem para esta conta, com o computador na tomada; na bateria, o sistema segue como está.';

  @override
  String powerHours(int hours) {
    String _temp0 = intl.Intl.pluralLogic(
      hours,
      locale: localeName,
      other: 'Após $hours horas',
      one: 'Após 1 hora',
    );
    return '$_temp0';
  }

  @override
  String get powerIdleLabel => 'Suspender quando ninguém usa';

  @override
  String get powerIdleNeverHelp =>
      'O computador fica acordado esperando o acesso remoto.';

  @override
  String get powerIdleUnsupported =>
      'Este ambiente gráfico não é configurado pelo EveryDesk; use as configurações de energia do sistema.';

  @override
  String get powerIdleWarning =>
      'Suspenso, o computador não aceita acesso remoto até alguém acordá-lo.';

  @override
  String get powerLidAdmin =>
      'Neste ambiente gráfico, a ação da tampa é do sistema (logind), e só o administrador a muda.';

  @override
  String powerLidChoice(String choice) {
    String _temp0 = intl.Intl.selectLogic(choice, {
      'nothing': 'Não fazer nada',
      'lock': 'Bloquear a tela',
      'suspend': 'Suspender',
      'other': '$choice',
    });
    return '$_temp0';
  }

  @override
  String get powerLidLabel => 'Ao fechar a tampa';

  @override
  String powerMinutes(int minutes) {
    return 'Após $minutes min';
  }

  @override
  String get powerNever => 'Nunca';

  @override
  String get powerRecommended => 'Usar o recomendado para acesso remoto';

  @override
  String get powerSystemDefault => 'Padrão do sistema';

  @override
  String get powerTitle => 'Energia na tomada';

  @override
  String get principalAdd => 'Adicionar';

  @override
  String principalAlready(String name) {
    return '$name já está na lista.';
  }

  @override
  String principalGid(int id) {
    return 'GID $id';
  }

  @override
  String get principalGroup => 'Grupo';

  @override
  String get principalNameOrId => 'Nome ou número (UID/GID)';

  @override
  String principalNotFound(String name) {
    return 'Conta ou grupo não encontrado: $name';
  }

  @override
  String principalRemove(String name) {
    return 'Remover $name';
  }

  @override
  String principalsCount(int users, int groups) {
    String _temp0 = intl.Intl.pluralLogic(
      users,
      locale: localeName,
      other: '$users usuários',
      one: '1 usuário',
      zero: 'nenhum usuário',
    );
    String _temp1 = intl.Intl.pluralLogic(
      groups,
      locale: localeName,
      other: '$groups grupos',
      one: '1 grupo',
      zero: 'nenhum grupo',
    );
    return '$_temp0 · $_temp1';
  }

  @override
  String get principalsEmpty =>
      'Nenhum usuário ou grupo permitido. Sem titular, o acesso não assistido não liga.';

  @override
  String get principalsHelp =>
      'Quem pode acessar sem ninguém presente. Contas e grupos de domínio são resolvidos pelo SSSD.';

  @override
  String principalsNoMatch(String query) {
    return 'Nenhum resultado para \"$query\".';
  }

  @override
  String get principalsSearch => 'Pesquisar usuário ou grupo';

  @override
  String get principalsTitle => 'Usuários e grupos permitidos';

  @override
  String principalUid(int id) {
    return 'UID $id';
  }

  @override
  String get principalUser => 'Usuário';

  @override
  String get principalYou => 'você';

  @override
  String privacyStateName(String state) {
    String _temp0 = intl.Intl.selectLogic(state, {
      'LOCAL_ONLY': 'Só local',
      'PREPARING': 'Preparando a proteção',
      'PRIVATE_ACTIVE': 'Privado: tela física protegida',
      'SHARED_EXPLICIT': 'Compartilhado com a tela física',
      'LOCKED_DISCONNECTED': 'Desconectado e bloqueado',
      'LOCAL_RECLAIM': 'Retomada presencial',
      'UNSUPPORTED': 'Modo privado não suportado',
      'ERROR_FAIL_CLOSED': 'Falha fechada: sessão bloqueada',
      'other': '$state',
    });
    return '$_temp0';
  }

  @override
  String get provisionAccountPasswordHelp =>
      'Informe a senha agora para quem acessa já entrar com ela. Em branco, ela é confirmada no próximo login ou desbloqueio da tela.';

  @override
  String get provisionAccountPasswordStoredHelp =>
      'Senha já confirmada. Informe só se a trocou nas configurações do sistema.';

  @override
  String get publiclyExposed => 'EXPOSTO publicamente';

  @override
  String get refresh => 'Atualizar';

  @override
  String get remediation => 'Como resolver';

  @override
  String get remediationTitle => 'Pendências e correções';

  @override
  String get remoteMediaHelp =>
      'Valem para o servidor do EveryDesk desta conta, a partir da próxima conexão. A Área de trabalho remota do KDE, a do GNOME e o xrdp seguem as configurações deles.';

  @override
  String get remoteMediaTitle => 'Som, microfone e câmera no acesso remoto';

  @override
  String get remove => 'Remover';

  @override
  String removeEndpointBody(String id) {
    return 'Remover o endpoint $id? O backend volta à configuração anterior.';
  }

  @override
  String get removeEndpointTitle => 'Remover endpoint';

  @override
  String get revokeShare => 'Revogar compartilhamento';

  @override
  String get rollbackMatrix => 'Voltar à matriz anterior';

  @override
  String get save => 'Salvar';

  @override
  String get saved => 'Configuração salva.';

  @override
  String serviceAction(String action) {
    String _temp0 = intl.Intl.selectLogic(action, {
      'start': 'Iniciar',
      'stop': 'Parar',
      'restart': 'Reiniciar',
      'other': '$action',
    });
    return '$_temp0';
  }

  @override
  String serviceFailed(String message) {
    return 'O systemd recusou a ação: $message';
  }

  @override
  String serviceName(String unit) {
    String _temp0 = intl.Intl.selectLogic(unit, {
      'agent': 'Agente do EveryDesk',
      'server': 'Servidor de acesso desta sessão',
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
      'active': 'Em execução',
      'reloading': 'Em execução',
      'activating': 'Iniciando…',
      'deactivating': 'Parando…',
      'failed': 'Falhou',
      'inactive': 'Parado',
      'missing': 'Não instalado',
      'other': 'Estado desconhecido',
    });
    return '$_temp0';
  }

  @override
  String serviceStopBody(String unit) {
    String _temp0 = intl.Intl.selectLogic(unit, {
      'agent': 'Este computador deixa de aceitar acesso remoto, e o acesso não assistido para de valer até o agente voltar. Ele volta ao reiniciar o computador ou pelo botão Iniciar. Parar pede a senha de administrador.',
      'other': 'Quem estiver conectado por esta sessão cai, e ela deixa de aceitar conexões até o servidor voltar pelo botão Iniciar ou no próximo login.',
    });
    return '$_temp0';
  }

  @override
  String serviceStopTitle(String unit) {
    String _temp0 = intl.Intl.selectLogic(unit, {
      'agent': 'Parar o agente do EveryDesk?',
      'other': 'Parar o servidor de acesso desta sessão?',
    });
    return '$_temp0';
  }

  @override
  String get serviceTitle => 'Serviço';

  @override
  String sessionEndpoint(String id) {
    return 'endpoint $id';
  }

  @override
  String sessionLabel(String id) {
    return 'Sessão $id';
  }

  @override
  String get sessionMode => 'Modo de sessão';

  @override
  String get sessionModes => 'Modos de sessão';

  @override
  String get sessionModesHelp =>
      'Marque um ou os dois. Com os dois, quem conecta pelo app EveryDesk escolhe o modo; os outros clientes RDP entram no privado.';

  @override
  String get sessionsTitle => 'Sessões';

  @override
  String get shareControl => 'Controle';

  @override
  String get shareDuration => 'Duração';

  @override
  String get shareGranted => 'Compartilhamento liberado.';

  @override
  String get shareMySession => 'Compartilhar a minha sessão';

  @override
  String get shareRevoked => 'Compartilhamento revogado.';

  @override
  String get shareViewOnly => 'Só visualizar';

  @override
  String get sourceNetworks => 'Redes de origem (CIDR)';

  @override
  String get sourceNetworksHelp =>
      'Uma por linha; vazio aceita só redes locais e VPN. O agente aplica no firewall.';

  @override
  String get systemLogin =>
      'Permitir entrar com a senha da conta deste computador';

  @override
  String get systemLoginCreated =>
      'No app de quem vai acessar, ligue \"Entrar com a senha da conta do computador\" no perfil desta conexão e use o usuário e a senha da conta.';

  @override
  String get systemLoginHelp =>
      'O titular entra com a senha que já usa aqui. O servidor passa a aceitar só TLS, sem NLA, inclusive para a senha aleatória de suporte, que continua valendo.';

  @override
  String get testPorts => 'Testar portas locais';

  @override
  String get timeWindows => 'Janelas de horário';

  @override
  String get transportPassword => 'Senha de transporte (NLA)';

  @override
  String get transportPasswordOnce =>
      'Anote agora: ela não será exibida de novo e não é a senha da sua conta.';

  @override
  String get unattendedEnabled => 'Habilitar acesso não assistido';

  @override
  String get unattendedEnabledHelp =>
      'Sem habilitar, o agente recusa qualquer acesso remoto.';

  @override
  String get unattendedNotReadable =>
      'Não foi possível ler a configuração gravada no agente. Para não substituí-la sem mostrar, o app não salva daqui; use `sudo everydeskctl unattended enable`.';

  @override
  String get unattendedTitle => 'Acesso não assistido';

  @override
  String unmanagedListeners(String ports) {
    return 'Portas RDP fora do produto: $ports';
  }

  @override
  String get updateMatrix => 'Procurar matriz nova';

  @override
  String get updatesViaSystem =>
      'O EveryDesk se atualiza pelo gerenciador de pacotes do sistema (Discover, Software, apt ou dnf), junto com os outros programas.';

  @override
  String userId(int id) {
    return 'Usuário $id';
  }

  @override
  String get versionTitle => 'Versão e atualizações';

  @override
  String get versionUnknown => 'fora do pacote (desenvolvimento)';

  @override
  String get virtualMonitorTitle => 'Monitor virtual e cortina';

  @override
  String get vpnDown => 'inativa';

  @override
  String get vpnTitle => 'VPN';

  @override
  String get vpnUp => 'ativa';

  @override
  String get wakeOnLanHelp =>
      'O computador suspenso ou desligado acorda com um pacote enviado pela rede. Vale a partir da próxima vez que a conexão ligar, e a BIOS também precisa permitir.';

  @override
  String get wakeOnLanNone => 'Nenhuma conexão cabeada ativa.';

  @override
  String get wakeOnLanTitle => 'Acordar pela rede (Wake-on-LAN)';

  @override
  String get warningSeparateSession =>
      'Isto NÃO atende a sessão existente: abre outra sessão no host.';

  @override
  String get warningSharedVisible =>
      'A sessão existente fica visível na tela física do host.';

  @override
  String weekday(String day) {
    String _temp0 = intl.Intl.selectLogic(day, {
      'mon': 'seg',
      'tue': 'ter',
      'wed': 'qua',
      'thu': 'qui',
      'fri': 'sex',
      'sat': 'sáb',
      'sun': 'dom',
      'other': '$day',
    });
    return '$_temp0';
  }

  @override
  String get windowEnd => 'Fim (HH:MM)';

  @override
  String get windowStart => 'Início (HH:MM)';
}
