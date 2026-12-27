// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'app_localizations.dart';

// ignore_for_file: type=lint

/// The translations for Portuguese (`pt`).
class AppLocalizationsPt extends AppLocalizations {
  AppLocalizationsPt([String locale = 'pt']) : super(locale);

  @override
  String get appTitle => 'EveryDesk';

  @override
  String adjustingResolution(int width, int height) {
    return 'Ajustando a resolução para $width×$height…';
  }

  @override
  String get audioDevicesNote =>
      'A escolha de microfone e alto-falante e os medidores dependem do motor de áudio; nesta versão o sistema usa os dispositivos padrão.';

  @override
  String get audioOutput => 'Saída de áudio';

  @override
  String audioOutputName(String value) {
    String _temp0 = intl.Intl.selectLogic(value, {
      'local': 'Neste aparelho',
      'remote': 'No computador remoto',
      'off': 'Desligada',
      'other': '$value',
    });
    return '$_temp0';
  }

  @override
  String get autoReconnect => 'Reconectar automaticamente';

  @override
  String get autoReconnectHelp =>
      'Após queda de rede, tenta retomar a mesma sessão por até 15 s.';

  @override
  String get back => 'Voltar';

  @override
  String get badgeAuto => 'Automático';

  @override
  String get badgePrivateExisting => 'Sua sessão, privada';

  @override
  String get badgeSeparate => 'Sessão separada';

  @override
  String get badgeShadow => 'Observação';

  @override
  String get badgeShared => 'Compartilhada';

  @override
  String get cancel => 'Cancelar';

  @override
  String get captureOff => 'Captura de atalhos desligada';

  @override
  String get captureOn => 'Captura de atalhos ligada';

  @override
  String get captureShortcuts => 'Capturar atalhos do sistema';

  @override
  String get captureShortcutsHelp =>
      'Super, Alt+Tab e similares vão para o computador remoto quando a janela da sessão está em foco.';

  @override
  String get certificatePinned => 'Certificado fixado';

  @override
  String get certificatePinnedValue => 'Impressão fixada';

  @override
  String get certificatePresented => 'Impressão apresentada pelo servidor';

  @override
  String get certIssuer => 'Emissor';

  @override
  String get certPolicyHelp =>
      'A cadeia é validada pelas CAs do sistema; sem confiança, a conexão pede fixação ou é recusada conforme a política.';

  @override
  String certPolicyName(String kind) {
    String _temp0 = intl.Intl.selectLogic(kind, {
      'system_ca': 'CAs do sistema',
      'enterprise_ca': 'CA corporativa',
      'pinned': 'Certificado fixado',
      'other': '$kind',
    });
    return '$_temp0';
  }

  @override
  String get certSubject => 'Titular';

  @override
  String get certValidity => 'Validade';

  @override
  String get change => 'Alterar';

  @override
  String channelState(String state) {
    String _temp0 = intl.Intl.selectLogic(state, {
      'not_requested': 'Não solicitado',
      'negotiating': 'Negociando',
      'negotiated': 'Ativo',
      'refused_by_server': 'Recusado pelo servidor',
      'blocked_by_policy': 'Bloqueado pela política',
      'no_os_permission': 'Sem permissão do sistema',
      'unsupported_by_engine': 'Não suportado por este motor',
      'failed': 'Falhou',
      'closed': 'Encerrado',
      'other': '$state',
    });
    return '$_temp0';
  }

  @override
  String get clearHistory => 'Limpar histórico';

  @override
  String get clearHistoryBody =>
      'Remove todos os registros do histórico pessoal deste dispositivo.';

  @override
  String get clearHistoryTitle => 'Limpar o histórico?';

  @override
  String get clientName => 'Nome do cliente';

  @override
  String get clientNameHelp =>
      'Enviado ao servidor no handshake; não use o nome da máquina nem o seu.';

  @override
  String get clipboard => 'Área de transferência';

  @override
  String clipboardDirections(String direction) {
    String _temp0 = intl.Intl.selectLogic(direction, {
      'both': 'Copiar e colar nos dois sentidos.',
      'to_host': 'Só deste computador para o remoto.',
      'from_host': 'Só do computador remoto para este.',
      'other': 'Bloqueada pela política ou sem suporte neste motor.',
    });
    return '$_temp0';
  }

  @override
  String get clipboardFromHost => 'Copiar do computador remoto para este';

  @override
  String get clipboardPolicyNote =>
      'A política pode restringir as direções permitidas.';

  @override
  String get clipboardToHost => 'Copiar deste computador para o remoto';

  @override
  String get clipboardTooLarge =>
      'O texto copiado passa de 4 MB e não foi enviado ao computador remoto.';

  @override
  String get close => 'Fechar';

  @override
  String get closeWithSessionsAction => 'Desconectar e fechar';

  @override
  String closeWithSessionsBody(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: 'Há $count conexões abertas.',
      one: 'Há 1 conexão aberta.',
    );
    return '$_temp0 Fechar a janela desconecta e deixa o EveryDesk na bandeja.';
  }

  @override
  String get closeWithSessionsTitle => 'Fechar a janela?';

  @override
  String get connect => 'Conectar';

  @override
  String get connectFailed => 'Falha ao conectar';

  @override
  String get connecting => 'Conectando';

  @override
  String connectingTo(String name) {
    return 'Conectando a $name';
  }

  @override
  String connectionPhase(String phase) {
    String _temp0 = intl.Intl.selectLogic(phase, {
      'connecting': 'Conectando…',
      'connected': 'Conectada',
      'reconnecting': 'Reconectando…',
      'failed': 'Falhou',
      'closed': 'Encerrada',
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
  String get cpDeviceName => 'Nome deste dispositivo (opcional)';

  @override
  String get cpDeviceNameHelp =>
      'Aparece para o administrador; evite dados pessoais.';

  @override
  String get cpEnroll => 'Registrar';

  @override
  String cpEnrolledAt(String url) {
    return 'Registrado em $url';
  }

  @override
  String get cpEnrollIntro =>
      'Para acessar computadores da empresa, registre este dispositivo com o token de uso único fornecido pelo administrador. A chave do dispositivo nasce aqui e fica no cofre do sistema.';

  @override
  String cpErrorKind(String kind) {
    String _temp0 = intl.Intl.selectLogic(kind, {
      'login_required': 'Entre no Control Plane para continuar.',
      'login_expired': 'O código de login expirou; comece de novo.',
      'login_denied': 'O provedor de identidade recusou o login.',
      'no_native_client': 'O Control Plane não publica cliente para o app; fale com o administrador.',
      'not_enrolled':
          'Este dispositivo ainda não foi registrado no Control Plane.',
      'insecure_url': 'O endereço do Control Plane precisa usar https.',
      'refused': 'O Control Plane recusou o pedido.',
      'network': 'Sem resposta do Control Plane; verifique a rede.',
      'protocol': 'Resposta inesperada do Control Plane.',
      'missing_pin': 'O Control Plane não informou o certificado do host; a conexão foi recusada.',
      'vault': 'Cofre do sistema indisponível.',
      'other': '$kind',
    });
    return '$_temp0';
  }

  @override
  String get cpHostsTitle => 'Computadores da empresa';

  @override
  String get cpHostUnavailable =>
      'Nenhum acesso disponível agora. O administrador vê o motivo no console, na página do host.';

  @override
  String get cpLoggedIn =>
      'Sessão iniciada. Os computadores liberados para você aparecem em Acessar.';

  @override
  String get cpLoggedOut =>
      'Sessão do Control Plane encerrada neste dispositivo.';

  @override
  String get cpLoginAction => 'Entrar';

  @override
  String get cpLoginCodeLabel => 'Código de verificação';

  @override
  String get cpLoginNeeded =>
      'Entre no Control Plane para ver os computadores liberados para você.';

  @override
  String get cpLoginStep1 => '1. Abra este endereço em qualquer navegador:';

  @override
  String get cpLoginStep2 =>
      '2. Quando o navegador pedir, digite este código e faça o login da empresa (com MFA):';

  @override
  String get cpLoginTitle => 'Entrar no Control Plane';

  @override
  String get cpLoginWaiting => 'Aguardando a confirmação no navegador...';

  @override
  String get cpLogout => 'Sair do Control Plane';

  @override
  String get cpNoHosts => 'Nenhum computador liberado para você.';

  @override
  String get cpToken => 'Token de uso único';

  @override
  String get cpTokenHelp => 'Vale para um único registro; não é guardado.';

  @override
  String get cpUrl => 'Endereço do Control Plane';

  @override
  String get cpUrlHelp => 'https://cp.empresa.exemplo';

  @override
  String credentialFor(String name) {
    return 'Credencial para $name. A senha não é exibida nem registrada.';
  }

  @override
  String get credentialsForgotten => 'Credencial removida do cofre.';

  @override
  String get delete => 'Excluir';

  @override
  String deleteProfileBody(String name) {
    return 'Excluir \"$name\" e as credenciais guardadas no cofre?';
  }

  @override
  String get deleteProfileTitle => 'Excluir conexão';

  @override
  String get disconnect => 'Desconectar';

  @override
  String get disconnectBody =>
      'A sessão remota continua protegida no host: a tela física segue bloqueada.';

  @override
  String get disconnectTitle => 'Desconectar?';

  @override
  String get doNotTrust => 'Não confiar';

  @override
  String get dynamicResolution => 'Ajustar resolução ao tamanho da janela';

  @override
  String get edit => 'Editar';

  @override
  String get editConnection => 'Editar conexão';

  @override
  String get emptyProfilesBody =>
      'Cadastre o primeiro computador para acessar a sua sessão de qualquer lugar.';

  @override
  String get emptyProfilesTitle => 'Nenhuma conexão cadastrada';

  @override
  String engineInfo(String engine) {
    return 'Motor RDP: $engine';
  }

  @override
  String get errorUnknown => 'Erro desconhecido.';

  @override
  String get exitFullscreen => 'Sair da tela cheia';

  @override
  String get exportProfile => 'Copiar perfil (JSON)';

  @override
  String get fieldRequired => 'Campo obrigatório';

  @override
  String fileReadFailed(String detail) {
    return 'Não foi possível ler o arquivo: $detail';
  }

  @override
  String fileReceived(int bytes) {
    return 'Arquivo recebido do computador remoto: $bytes bytes, na pasta de troca.';
  }

  @override
  String fileRefused(String reason) {
    return 'Arquivo recusado: $reason.';
  }

  @override
  String fileRemoved(String reason) {
    return 'Arquivo do computador remoto removido da pasta de troca: $reason.';
  }

  @override
  String fileSent(int bytes, String sha) {
    return 'Arquivo enviado: $bytes bytes, SHA-256 $sha. Ele está na unidade “EveryDesk” do computador remoto.';
  }

  @override
  String get filesOff =>
      'Transferência de arquivos desligada nesta sessão. No perfil pessoal, ligue em Configurações; precisa do motor FreeRDP.';

  @override
  String get filesReceiveOnly =>
      'Envio desligado pela política: só chegam arquivos do computador remoto.';

  @override
  String get fileTransferCorporate =>
      'No perfil corporativo a transferência de arquivos fica desligada.';

  @override
  String get fileTransferHelp =>
      'Cada sessão ganha uma pasta de troca, que aparece no computador remoto como a unidade “EveryDesk” (só com o motor FreeRDP). Sua pasta pessoal nunca é compartilhada. Vale a partir da próxima conexão.';

  @override
  String get fingerprintInvalid =>
      'A impressão SHA-256 deve ter 64 dígitos hexadecimais.';

  @override
  String get fingerprintSha256 => 'Impressão SHA-256';

  @override
  String get forgetGatewayPassword => 'Esquecer senha do gateway';

  @override
  String get forgetHostPassword => 'Esquecer senha do computador remoto';

  @override
  String get fullscreen => 'Tela cheia';

  @override
  String get gatewayAccount => 'Conta do gateway';

  @override
  String get gatewayAccountHelp =>
      'Identidade separada da conta do computador remoto.';

  @override
  String get gatewayAccountTitle => 'Conta do gateway';

  @override
  String get gatewayHost => 'Endereço do RD Gateway';

  @override
  String get gatewayReuse => 'Usar a mesma conta do computador remoto';

  @override
  String get gatewayReuseHelp =>
      'Só quando o gateway e o host confiam no mesmo domínio.';

  @override
  String get gatewayTransport => 'Transporte do gateway';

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
  String get height => 'Altura';

  @override
  String get hidePanel => 'Ocultar painel';

  @override
  String get hidePassword => 'Ocultar senha';

  @override
  String get historyEmpty => 'Nenhum registro ainda.';

  @override
  String historyEvent(String event) {
    String _temp0 = intl.Intl.selectLogic(event, {
      'connect_requested': 'Conexão solicitada',
      'session_established': 'Sessão estabelecida',
      'session_ended': 'Sessão encerrada',
      'stage_failed': 'Falha na conexão',
      'certificate_pinned': 'Certificado fixado',
      'certificate_rejected': 'Certificado recusado',
      'reconnect_gave_up': 'Reconexão abandonada',
      'vault_unavailable': 'Cofre indisponível',
      'session_expired': 'Sessão expirada',
      'session_idle': 'Sessão encerrada por inatividade',
      'file_sent': 'Arquivo enviado',
      'file_received': 'Arquivo recebido',
      'file_refused': 'Arquivo recusado',
      'other': '$event',
    });
    return '$_temp0';
  }

  @override
  String get historyRetentionNote =>
      'O histórico fica só neste dispositivo, sem senhas nem conteúdo de tela, e é apagado após 90 dias.';

  @override
  String get historyTitle => 'Histórico';

  @override
  String get hostAccount => 'Conta do computador remoto';

  @override
  String get hostAccountHelp => 'usuario, DOMINIO\\usuario ou usuario@dominio';

  @override
  String get hostAccountTitle => 'Conta do computador remoto';

  @override
  String get hostAddress => 'Endereço (nome ou IP)';

  @override
  String get hostAddressHelp => 'Use o FQDN que consta no certificado do host.';

  @override
  String get hostKind => 'Tipo de computador';

  @override
  String get hostKindLinux => 'Linux com EveryDesk Agent';

  @override
  String get hostKindOther => 'Windows ou outro';

  @override
  String identityDomainUser(String domain, String user) {
    return 'Domínio $domain, usuário $user';
  }

  @override
  String identityUserOnly(String user) {
    return 'Usuário $user, sem domínio';
  }

  @override
  String get importEmptyClipboard =>
      'A área de transferência não tem um perfil.';

  @override
  String get importFailed => 'Falha ao importar';

  @override
  String get importProfile => 'Importar perfil da área de transferência';

  @override
  String get internalNetworks => 'Redes internas';

  @override
  String get internalNetworksHelp =>
      'CIDRs em que a rota \"gateway só fora da rede interna\" não usa o gateway, um por linha.';

  @override
  String get keyWin => 'Win/Super';

  @override
  String get language => 'Idioma';

  @override
  String languageName(String lang) {
    String _temp0 = intl.Intl.selectLogic(lang, {
      'system': 'Do sistema',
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
      'none': 'nenhum',
      'network': 'rede',
      'server': 'servidor',
      'local_decode': 'decodificação local',
      'other': '$f',
    });
    return '$_temp0';
  }

  @override
  String get loading => 'Carregando';

  @override
  String get metricBitrate => 'Taxa';

  @override
  String get metricCodec => 'Codec';

  @override
  String get metricDecode => 'Decodificação';

  @override
  String get metricFps => 'Quadros/s';

  @override
  String get metricLimiting => 'Fator limitante';

  @override
  String get metricRtt => 'Latência (RTT)';

  @override
  String get metricsPending => 'Aguardando medições...';

  @override
  String get microphone => 'Microfone';

  @override
  String get microphoneHelp =>
      'Envia o microfone deste aparelho; o do computador remoto nunca é aberto.';

  @override
  String get microphoneInUse => 'Microfone em uso pelo computador remoto';

  @override
  String get microphoneSourceHint =>
      'Em computador com o EveryDesk, escolha no programa a entrada “EveryDesk (microfone do acesso remoto)”.';

  @override
  String microphoneState(String state) {
    String _temp0 = intl.Intl.selectLogic(state, {
      'not_requested':
          'Desligado. Ligar refaz a conexão e vale também para as próximas',
      'negotiating':
          'Pronto: só abre quando um programa do computador remoto gravar',
      'negotiated': 'Em uso pelo computador remoto',
      'muted': 'Mudo: o computador remoto recebe silêncio',
      'refused_by_server': 'Recusado pelo servidor',
      'blocked_by_policy': 'Bloqueado pela política',
      'no_os_permission': 'Sem permissão: libere o microfone do EveryDesk nos ajustes do sistema',
      'unsupported_by_engine': 'Não disponível nesta plataforma',
      'failed': 'Não abriu; o app segue tentando',
      'closed': 'Encerrado',
      'other': '$state',
    });
    return '$_temp0';
  }

  @override
  String get camera => 'Câmera';

  @override
  String get cameraHelp =>
      'Programas no computador remoto (navegador, OBS) podem usar a câmera deste computador durante o acesso; ela só liga quando um deles pede, e o host também precisa permitir.';

  @override
  String get cameraUnsupported =>
      'Esta versão do EveryDesk ainda não leva a câmera ao computador remoto.';

  @override
  String get cameraDevice => 'Câmera usada';

  @override
  String get cameraAutomatic => 'A primeira disponível';

  @override
  String get cameraMissing => 'Câmera escolhida (não encontrada agora)';

  @override
  String minutes(int count) {
    return '$count min';
  }

  @override
  String modeName(String mode) {
    String _temp0 = intl.Intl.selectLogic(mode, {
      'AUTO': 'Automático',
      'PRIVATE_EXISTING': 'Minha sessão, privada (recomendado)',
      'SHARED_ASSISTANCE': 'Minha sessão, compartilhada com a tela física',
      'REMOTE_LOGIN': 'Novo login (sessão separada)',
      'VIRTUAL_HEADLESS': 'Sessão virtual sem monitor (separada)',
      'SHADOW': 'Observar sessão',
      'other': '$mode',
    });
    return '$_temp0';
  }

  @override
  String get moreActions => 'Mais ações';

  @override
  String get multimonitor => 'Usar todos os monitores';

  @override
  String get muteMic => 'Silenciar microfone';

  @override
  String get navAccess => 'Acessar';

  @override
  String get navThisComputer => 'Este computador';

  @override
  String get networkProfile => 'Perfil de rede';

  @override
  String networkProfileName(String p) {
    String _temp0 = intl.Intl.selectLogic(p, {
      'auto': 'Automático',
      'crisp_text': 'Texto nítido',
      'data_saver': 'Economia de dados',
      'smooth_video': 'Vídeo fluido',
      'low_latency': 'Baixa latência',
      'other': '$p',
    });
    return '$_temp0';
  }

  @override
  String get newConnection => 'Nova conexão';

  @override
  String get notifyFailClosedBody =>
      'A sessão foi bloqueada por segurança porque a privacidade não pôde ser confirmada.';

  @override
  String get notifyPrivateBody =>
      'Monitores físicos protegidos; a entrada local não controla esta sessão.';

  @override
  String get notifySharedBody =>
      'Pessoas diante do computador podem ver esta sessão. Para revogar, use o ícone do EveryDesk na bandeja.';

  @override
  String get offline => 'Offline';

  @override
  String get online => 'Online';

  @override
  String get openFolder => 'Abrir pasta';

  @override
  String openFolderFailed(String path) {
    return 'Não foi possível abrir o gerenciador de arquivos. Pasta: $path';
  }

  @override
  String get openSession => 'Abrir';

  @override
  String get panelAudio => 'Áudio e câmera';

  @override
  String get panelClipboard => 'Arquivos e área de transferência';

  @override
  String get panelConnection => 'Conexão';

  @override
  String get panelKeyboard => 'Teclado';

  @override
  String get panelPrivacy => 'Privacidade';

  @override
  String get password => 'Senha';

  @override
  String get passwordInVaultNote =>
      'Senhas nunca ficam no perfil: são pedidas na conexão e, se você permitir, guardadas no cofre do sistema.';

  @override
  String get pin => 'Fixar';

  @override
  String get pinCompareWarning =>
      'Compare a impressão com a exibida no host (everydeskctl status) por outro canal antes de confiar.';

  @override
  String pinExplanation(String server) {
    return 'O certificado de $server não é confiável pelas CAs deste computador. Se você confirmar, ele fica fixado e qualquer troca futura será bloqueada.';
  }

  @override
  String get pinGatewayTitle => 'Confiar no certificado do gateway?';

  @override
  String get pinHostTitle => 'Confiar no certificado do computador remoto?';

  @override
  String get pinManualBody =>
      'Cole a impressão SHA-256 conferida fora de banda.';

  @override
  String get pinManualTitle => 'Fixar impressão manualmente';

  @override
  String get policyDowngradeBody =>
      'O perfil pessoal permite fixar certificados não confiáveis e relaxa restrições de cópia. Use só fora da gestão corporativa.';

  @override
  String get policyDowngradeTitle => 'Trocar para o perfil pessoal?';

  @override
  String policyName(String p) {
    String _temp0 = intl.Intl.selectLogic(p, {
      'personal': 'Pessoal',
      'corporate': 'Corporativo',
      'other': '$p',
    });
    return '$_temp0';
  }

  @override
  String get policyProfile => 'Perfil de política';

  @override
  String get policyProfileHelp =>
      'Corporativo: sem fixação manual nem confiança no primeiro acesso.';

  @override
  String get port => 'Porta';

  @override
  String get portInvalid => 'Porta entre 1 e 65535';

  @override
  String get privacyFromHost => 'Estado informado pelo host ao Control Plane.';

  @override
  String get privacyKeptWhileReconnecting =>
      'A tela física do host continua protegida durante a reconexão.';

  @override
  String privacyStateName(String state) {
    String _temp0 = intl.Intl.selectLogic(state, {
      'LOCAL_ONLY': 'Só local: nenhuma sessão remota',
      'PREPARING': 'Preparando a proteção da tela física',
      'PRIVATE_ACTIVE': 'Privado: a tela física do host está protegida',
      'SHARED_EXPLICIT': 'Compartilhado: a tela física mostra a sessão',
      'LOCKED_DISCONNECTED': 'Desconectado com a sessão bloqueada',
      'LOCAL_RECLAIM': 'O titular está retomando no computador',
      'UNSUPPORTED': 'Modo privado não suportado neste host',
      'ERROR_FAIL_CLOSED':
          'Proteção falhou: o host bloqueou a sessão por segurança',
      'other': '$state',
    });
    return '$_temp0';
  }

  @override
  String get privacyStateUnknown => 'Aguardando o estado informado pelo host';

  @override
  String get profileExported =>
      'Perfil copiado para a área de transferência (sem senhas).';

  @override
  String get profileImported => 'Perfil importado.';

  @override
  String get profileName => 'Nome da conexão';

  @override
  String get profileRemoved => 'Perfil removido';

  @override
  String get profilesLoadFailed => 'Não foi possível carregar as conexões.';

  @override
  String get quitAction => 'Encerrar';

  @override
  String get quitAgentKept =>
      'O EveryDesk foi encerrado, mas o agente continua em execução: a senha de administrador não foi informada.';

  @override
  String get quitBody =>
      'O app fecha e o serviço para: o servidor de acesso desta sessão e o agente do EveryDesk. Este computador deixa de aceitar acesso remoto até o serviço ser iniciado de novo pelo app, ou até o computador reiniciar. Parar o agente pede a senha de administrador.';

  @override
  String get quitTitle => 'Encerrar o EveryDesk?';

  @override
  String get reconnect => 'Reconectar';

  @override
  String reconnectingAttempt(int attempt) {
    return 'Reconectando (tentativa $attempt)...';
  }

  @override
  String get refresh => 'Atualizar';

  @override
  String get releaseKey => 'Tecla para liberar a captura';

  @override
  String releaseKeyHint(String key) {
    String _temp0 = intl.Intl.selectLogic(key, {
      'rightCtrl': 'Ctrl direito alterna a captura.',
      'ctrlAltHome': 'Ctrl+Alt+Home alterna a captura.',
      'other': '$key',
    });
    return '$_temp0';
  }

  @override
  String releaseKeyName(String key) {
    String _temp0 = intl.Intl.selectLogic(key, {
      'rightCtrl': 'Ctrl direito',
      'ctrlAltHome': 'Ctrl+Alt+Home',
      'other': '$key',
    });
    return '$_temp0';
  }

  @override
  String get remediation => 'Como resolver';

  @override
  String get rememberInVault => 'Guardar no cofre do sistema';

  @override
  String get remoteAudio => 'Áudio do computador remoto';

  @override
  String remoteScreenLabel(String name) {
    return 'Tela remota de $name';
  }

  @override
  String get retry => 'Tentar novamente';

  @override
  String routeLabel(String route) {
    String _temp0 = intl.Intl.selectLogic(route, {
      'direct': 'Conexão direta',
      'via_gateway': 'Via RD Gateway',
      'other': '$route',
    });
    return '$_temp0';
  }

  @override
  String routeName(String route) {
    String _temp0 = intl.Intl.selectLogic(route, {
      'gateway_always': 'Sempre pelo gateway',
      'external_only': 'Gateway só fora da rede interna',
      'never': 'Nunca',
      'other': '$route',
    });
    return '$_temp0';
  }

  @override
  String get routePreference => 'Quando usar o gateway';

  @override
  String get save => 'Salvar';

  @override
  String get scale => 'Escala';

  @override
  String get scrollSpeed => 'Sensibilidade da rolagem';

  @override
  String get scrollSpeedHelp =>
      'Quanto a janela do computador remoto rola ao arrastar dois dedos na sessão. Em 1×, ela anda mais ou menos o mesmo que os dedos.';

  @override
  String scrollSpeedValue(double speed) {
    final intl.NumberFormat speedNumberFormat =
        intl.NumberFormat.decimalPattern(localeName);
    final String speedString = speedNumberFormat.format(speed);

    return '$speedString×';
  }

  @override
  String get searchConnections => 'Buscar conexões';

  @override
  String get sectionAbout => 'Sobre';

  @override
  String get sectionAppearance => 'Aparência';

  @override
  String get sectionAudio => 'Áudio e câmera';

  @override
  String get sectionCertificate => 'Certificado do host';

  @override
  String get sectionClipboard => 'Área de transferência';

  @override
  String get sectionControlPlane => 'Control Plane (empresa)';

  @override
  String get sectionDestination => 'Destino';

  @override
  String get sectionFileTransfer => 'Transferência de arquivos';

  @override
  String get sectionGateway => 'RD Gateway';

  @override
  String get sectionIdentity => 'Identidade no computador remoto';

  @override
  String get sectionPerformance => 'Desempenho';

  @override
  String get sectionPrivacy => 'Privacidade';

  @override
  String get sectionQuality => 'Qualidade e tela';

  @override
  String get sectionTouch => 'Toque';

  @override
  String get sendFile => 'Enviar ao computador remoto';

  @override
  String get sendFileHelp => 'Caminho completo do arquivo neste computador.';

  @override
  String get sendFileLabel => 'Arquivo para enviar';

  @override
  String get separateAck =>
      'Entendo que isto não é a minha sessão existente: abre outra sessão no computador remoto.';

  @override
  String get separateAckRequired =>
      'Confirme que entende que o modo escolhido abre uma sessão separada.';

  @override
  String get sessionMode => 'Modo de sessão';

  @override
  String get sessionModes => 'Modos de sessão';

  @override
  String get sessionModesHelp =>
      'Marque os modos que o computador oferece. Com mais de um, o app pergunta qual usar a cada conexão.';

  @override
  String get chooseModeTitle => 'Como você quer acessar?';

  @override
  String get settingsSaved => 'Configurações salvas.';

  @override
  String get settingsTitle => 'Configurações';

  @override
  String sftpDone(int bytes, String sha) {
    return 'Transferência concluída: $bytes bytes, SHA-256 $sha.';
  }

  @override
  String get sftpDownload => 'Baixar';

  @override
  String get sftpList => 'Listar';

  @override
  String get sftpLocalPath => 'Arquivo local';

  @override
  String get sftpLocalPathHelp =>
      'Para enviar, o arquivo a mandar; para baixar, o destino (padrão: ~/Downloads).';

  @override
  String get sftpRemotePath => 'Pasta remota';

  @override
  String get sftpTitle => 'Arquivos (SFTP)';

  @override
  String get sftpUpload => 'Enviar';

  @override
  String get shareConfirmNote =>
      'A confirmação final é do titular, com senha, na sessão remota.';

  @override
  String get shareControl => 'Controle';

  @override
  String get shareDuration => 'Duração';

  @override
  String get shareNeedsControlPlane =>
      'Liberar a tela física exige o estado informado pelo host via Control Plane, ainda não disponível neste cliente.';

  @override
  String get sharePhysicalScreen => 'Compartilhar com a tela física';

  @override
  String get shareRequest => 'Pedir compartilhamento com a tela física';

  @override
  String shareRequestBody(String scope, int minutes) {
    String _temp0 = intl.Intl.selectLogic(scope, {
      'control': 'ver e controlar',
      'other': 'ver',
    });
    return 'O cliente EveryDesk pediu para deixar quem está diante do computador $_temp0 esta sessão por $minutes min. Para autorizar, use o menu do EveryDesk na bandeja; sua senha será pedida.';
  }

  @override
  String shareRequested(String status) {
    return 'Pedido enviado (estado: $status).';
  }

  @override
  String get shareRequestTitle => 'Pedido de compartilhamento';

  @override
  String get shareStop => 'Encerrar compartilhamento';

  @override
  String get shareViewOnly => 'Só visualizar';

  @override
  String get showMetrics => 'Mostrar medições na sessão';

  @override
  String get showPanel => 'Mostrar painel';

  @override
  String get showPassword => 'Mostrar senha';

  @override
  String get sshCredentials => 'Credencial no cofre';

  @override
  String get sshCredentialsNote =>
      'Credenciais e política do SSH são independentes das do RDP.';

  @override
  String sshExited(String status) {
    return 'A sessão remota terminou (código $status).';
  }

  @override
  String get sshGenerateKey => 'Gerar chave Ed25519';

  @override
  String sshHostKeyBody(String host) {
    return 'Primeiro acesso a $host. Se você confirmar, a chave fica fixada e uma troca futura será recusada (ED-SSH-001).';
  }

  @override
  String get sshHostKeyCompare =>
      'Compare com `ssh-keygen -lf` no servidor, por outro canal, antes de confiar.';

  @override
  String sshHostKeyPinned(String fingerprint) {
    return 'Chave do host fixada: $fingerprint';
  }

  @override
  String get sshHostKeyTitle => 'Confiar na chave do host SSH?';

  @override
  String get sshImportKey => 'Importar chave';

  @override
  String get sshNewProfile => 'Novo perfil SSH';

  @override
  String get sshPassphrase => 'Senha da chave (só para importar)';

  @override
  String get sshPasswordRejected =>
      'O servidor recusou a senha; esta é a última tentativa.';

  @override
  String sshPasswordTitle(String name) {
    return 'Senha SSH de $name';
  }

  @override
  String get sshPickProfile =>
      'Escolha um perfil e conecte para abrir o terminal.';

  @override
  String get sshPrivateKey => 'Chave privada';

  @override
  String get sshPrivateKeyPem => 'Chave privada (OpenSSH, PKCS#8 ou PPK)';

  @override
  String get sshPublicKey => 'Chave pública para o authorized_keys';

  @override
  String get sshTerminalLabel => 'Terminal SSH remoto';

  @override
  String get sshTitle => 'Terminal SSH';

  @override
  String get sshUnavailableBody =>
      'O núcleo SSH (everydesk-ssh) ainda não está exposto pela biblioteca do cliente nesta versão.';

  @override
  String get sshUser => 'Usuário SSH';

  @override
  String stageName(String stage) {
    String _temp0 = intl.Intl.selectLogic(stage, {
      'route': 'Rota',
      'gateway': 'RD Gateway',
      'tls': 'TLS e certificado',
      'nla': 'Autenticação (NLA)',
      'channels': 'Canais',
      'session': 'Sessão',
      'other': '$stage',
    });
    return '$_temp0';
  }

  @override
  String stageStatus(String status) {
    String _temp0 = intl.Intl.selectLogic(status, {
      'pending': 'aguardando',
      'started': 'em andamento',
      'succeeded': 'ok',
      'skipped': 'não se aplica',
      'failed': 'falhou',
      'other': '$status',
    });
    return '$_temp0';
  }

  @override
  String get startupErrorBody =>
      'A biblioteca do núcleo do EveryDesk (libeverydesk_ffi) não foi carregada. Reinstale o pacote; sem ela o cliente não opera.';

  @override
  String get startupErrorTitle => 'Não foi possível iniciar';

  @override
  String get statusFromHostNote =>
      'O estado confirmado pelo host aparece quando ele estiver gerido pelo Control Plane.';

  @override
  String statusNotPrivate(String mode) {
    return 'Modo pedido: $mode';
  }

  @override
  String get statusPrivate => 'Privado: a tela física do host fica protegida';

  @override
  String get systemLogin => 'Entrar com a senha da conta do computador';

  @override
  String get systemLoginHelp =>
      'Para hosts EveryDesk com essa opção ligada. Esse login não tem NLA: a senha segue pela conexão TLS, depois de o certificado ser conferido.';

  @override
  String get textMode => 'Modo texto (IME)';

  @override
  String get textModeHelp =>
      'Para acentos compostos, idiomas asiáticos e teclados virtuais; o texto vai como Unicode.';

  @override
  String get textModeLabel => 'Digite aqui para enviar ao computador remoto';

  @override
  String get theme => 'Tema';

  @override
  String themeName(String t) {
    String _temp0 = intl.Intl.selectLogic(t, {
      'system': 'Do sistema',
      'light': 'Claro',
      'dark': 'Escuro',
      'highContrast': 'Alto contraste',
      'other': '$t',
    });
    return '$_temp0';
  }

  @override
  String get transferAllowed => 'Extensões permitidas';

  @override
  String get transferAllowedHelp =>
      'Separadas por vírgula, sem ponto. Vazio: todas as que não estiverem bloqueadas.';

  @override
  String get transferBlocked => 'Extensões bloqueadas';

  @override
  String get transferBlockedHelp =>
      'Executáveis e scripts vêm bloqueados por padrão.';

  @override
  String get transferFolder => 'Pasta de troca';

  @override
  String get transferFolderHelp =>
      'No computador remoto ela aparece como a unidade “EveryDesk”. O que o host gravar nela chega aqui, conferido pela política.';

  @override
  String get transferMaxMb => 'Tamanho máximo por arquivo (MB)';

  @override
  String get transferReceive => 'Receber arquivos do computador remoto';

  @override
  String get transferSend => 'Enviar arquivos ao computador remoto';

  @override
  String transferViolation(String violation) {
    String _temp0 = intl.Intl.selectLogic(violation, {
      'direction_blocked': 'a política não permite essa direção',
      'extension_blocked': 'extensão bloqueada pela política',
      'too_large': 'acima do tamanho máximo da política',
      'not_regular_file': 'só arquivos comuns, sem links nem dispositivos',
      'other': 'recusado pela política',
    });
    return '$_temp0';
  }

  @override
  String get trayAgentStopped => 'Serviço parado: sem acesso remoto';

  @override
  String get trayAgentUnavailable => 'Agente do EveryDesk indisponível';

  @override
  String get trayOpen => 'Abrir o EveryDesk';

  @override
  String get trayQuit => 'Encerrar o EveryDesk';

  @override
  String get trayRevoke => 'Revogar o compartilhamento agora';

  @override
  String get trayShare => 'Compartilhar com a tela física…';

  @override
  String trayShareControl(int minutes) {
    return 'Permitir interação local — $minutes min';
  }

  @override
  String trayShareViewOnly(int minutes) {
    return 'Somente visualizar — $minutes min';
  }

  @override
  String get trayStartService => 'Iniciar o serviço do EveryDesk';

  @override
  String get trustAndPin => 'Confiar e fixar';

  @override
  String get unmuteMic => 'Ativar microfone';

  @override
  String get unpin => 'Remover fixação';

  @override
  String get useAccountPassword => 'Entrar com a senha da conta';

  @override
  String get useAccountPasswordHelp =>
      'Marca “Entrar com a senha da conta do computador” nesta conexão e conecta de novo.';

  @override
  String get useGateway => 'Usar RD Gateway';

  @override
  String get useGatewayHelp =>
      'Para acessar pela Internet sem expor a porta RDP.';

  @override
  String get viaGateway => 'Via RD Gateway';

  @override
  String get videoCopyP50 => 'Conversão do quadro (p50)';

  @override
  String get videoCopyP95 => 'Conversão do quadro (p95)';

  @override
  String get videoDiagnostics => 'Diagnóstico de vídeo';

  @override
  String get videoPathFallback =>
      'Caminho: cópia da superfície (sem textura nativa)';

  @override
  String get videoPathTexture => 'Caminho: textura nativa com buffer duplo';

  @override
  String get videoRasterP95 => 'Rasterização com upload (p95)';

  @override
  String get viewOnly => 'Somente visualização';

  @override
  String get viewOnlyHelp =>
      'Teclado e mouse não vão ao host; o imposto pela política não pode ser desligado.';

  @override
  String get vpnPrefixes => 'Prefixos de interface VPN';

  @override
  String get vpnPrefixesHelp =>
      'Interfaces com esses prefixos contam como rede interna (ex.: wg, tun).';

  @override
  String get waitingFirstFrame => 'Aguardando o primeiro quadro';

  @override
  String get warningSeparateSession =>
      'Isto NÃO é a sua sessão existente: o computador remoto abre outra sessão, separada da que está na tela física.';

  @override
  String get warningShadow =>
      'Modo de observação: a sessão é vista por outra pessoa.';

  @override
  String get warningSharedVisible =>
      'Sua sessão existente ficará visível na tela física do computador remoto enquanto o compartilhamento durar.';

  @override
  String get width => 'Largura';

  @override
  String get recentAccesses => 'Últimos acessos';

  @override
  String get savedHosts => 'Computadores salvos';

  @override
  String lastAccessAt(String when) {
    return 'Último acesso: $when';
  }

  @override
  String get touchMode => 'Toque direto';

  @override
  String get trackpadMode => 'Trackpad';

  @override
  String get touchModeHelp =>
      'Toque: clique · Toque longo: botão direito · Toque longo e arraste: arrastar · Um dedo: mover a imagem ampliada · Dois dedos: rolar · Pinça: zoom';

  @override
  String get trackpadModeHelp =>
      'Um dedo: mover o ponteiro · Toque: clique · Toque longo ou toque com dois dedos: botão direito · Toque longo e arraste: arrastar · Dois dedos: rolar · Pinça: zoom';

  @override
  String get showKeyboard => 'Teclado';

  @override
  String get extraKeys => 'Teclas extras';

  @override
  String get extraKeysHelp =>
      'Ctrl, Alt, Shift e Win: um toque vale para a próxima tecla ou clique; dois toques travam até tocar de novo.';

  @override
  String modifierOnce(String key) {
    return '$key: próxima tecla';
  }

  @override
  String modifierLocked(String key) {
    return '$key: travada';
  }

  @override
  String get remoteScreens => 'Telas do computador';

  @override
  String get allScreens => 'Todas as telas';

  @override
  String screenNumber(int number) {
    return 'Tela $number';
  }

  @override
  String primaryScreen(int number) {
    return 'Tela $number (principal)';
  }

  @override
  String get nextScreen => 'Próxima tela';

  @override
  String get fitToScreen => 'Ajustar à tela';

  @override
  String get sessionPanel => 'Painel da sessão';

  @override
  String get hideToolbar => 'Esconder a barra';

  @override
  String get showToolbar => 'Mostrar a barra';

  @override
  String get moveToolbar => 'Arraste para mover a barra';

  @override
  String get gestureHelp => 'Gestos';

  @override
  String hostRefused(String name) {
    return '$name recusou a conexão. Confira se esta conta tem permissão de acesso remoto nesse computador.';
  }

  @override
  String hostRefusedMode(String name) {
    return '$name recusou a conexão. Confira, nesse computador, se o acesso remoto está ligado para o modo escolhido e se não há uma sessão aberta no outro modo, nem outra pessoa usando o monitor.';
  }

  @override
  String get sessionOpenNotice => 'Sessão remota aberta';

  @override
  String get sessionOpenNoticeText =>
      'O EveryDesk continua conectado. Toque para voltar.';
}
