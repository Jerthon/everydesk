import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:intl/intl.dart' as intl;

import 'host_localizations_en.dart';
import 'host_localizations_es.dart';
import 'host_localizations_pt.dart';

// ignore_for_file: type=lint

/// Callers can lookup localized strings with an instance of HostLocalizations
/// returned by `HostLocalizations.of(context)`.
///
/// Applications need to include `HostLocalizations.delegate()` in their app's
/// `localizationDelegates` list, and the locales they support in the app's
/// `supportedLocales` list. For example:
///
/// ```dart
/// import 'l10n/host_localizations.dart';
///
/// return MaterialApp(
///   localizationsDelegates: HostLocalizations.localizationsDelegates,
///   supportedLocales: HostLocalizations.supportedLocales,
///   home: MyApplicationHome(),
/// );
/// ```
///
/// ## Update pubspec.yaml
///
/// Please make sure to update your pubspec.yaml to include the following
/// packages:
///
/// ```yaml
/// dependencies:
///   # Internationalization support.
///   flutter_localizations:
///     sdk: flutter
///   intl: any # Use the pinned version from flutter_localizations
///
///   # Rest of dependencies
/// ```
///
/// ## iOS Applications
///
/// iOS applications define key application metadata, including supported
/// locales, in an Info.plist file that is built into the application bundle.
/// To configure the locales supported by your app, you’ll need to edit this
/// file.
///
/// First, open your project’s ios/Runner.xcworkspace Xcode workspace file.
/// Then, in the Project Navigator, open the Info.plist file under the Runner
/// project’s Runner folder.
///
/// Next, select the Information Property List item, select Add Item from the
/// Editor menu, then select Localizations from the pop-up menu.
///
/// Select and expand the newly-created Localizations item then, for each
/// locale your application supports, add a new item and select the locale
/// you wish to add from the pop-up menu in the Value field. This list should
/// be consistent with the languages listed in the HostLocalizations.supportedLocales
/// property.
abstract class HostLocalizations {
  HostLocalizations(String locale)
    : localeName = intl.Intl.canonicalizedLocale(locale.toString());

  final String localeName;

  static HostLocalizations of(BuildContext context) {
    return Localizations.of<HostLocalizations>(context, HostLocalizations)!;
  }

  static const LocalizationsDelegate<HostLocalizations> delegate =
      _HostLocalizationsDelegate();

  /// A list of this localizations delegate along with the default localizations
  /// delegates.
  ///
  /// Returns a list of localizations delegates containing this delegate along with
  /// GlobalMaterialLocalizations.delegate, GlobalCupertinoLocalizations.delegate,
  /// and GlobalWidgetsLocalizations.delegate.
  ///
  /// Additional delegates can be added by appending to this list in
  /// MaterialApp. This list does not have to be used at all if a custom list
  /// of delegates is preferred or required.
  static const List<LocalizationsDelegate<dynamic>> localizationsDelegates =
      <LocalizationsDelegate<dynamic>>[
        delegate,
        GlobalMaterialLocalizations.delegate,
        GlobalCupertinoLocalizations.delegate,
        GlobalWidgetsLocalizations.delegate,
      ];

  /// A list of this localizations delegate's supported locales.
  static const List<Locale> supportedLocales = <Locale>[
    Locale('pt'),
    Locale('en'),
    Locale('es'),
  ];

  /// No description provided for @appTitle.
  ///
  /// In pt, this message translates to:
  /// **'EveryDesk'**
  String get appTitle;

  /// No description provided for @appSubtitle.
  ///
  /// In pt, this message translates to:
  /// **'Este computador'**
  String get appSubtitle;

  /// No description provided for @accountPasswordConfirm.
  ///
  /// In pt, this message translates to:
  /// **'Confirmar senha'**
  String get accountPasswordConfirm;

  /// No description provided for @accountPasswordConfirmed.
  ///
  /// In pt, this message translates to:
  /// **'Senha confirmada.'**
  String get accountPasswordConfirmed;

  /// No description provided for @accountPasswordField.
  ///
  /// In pt, this message translates to:
  /// **'Senha desta conta'**
  String get accountPasswordField;

  /// No description provided for @accountPasswordHelp.
  ///
  /// In pt, this message translates to:
  /// **'O mstsc entra com o usuário e a senha desta conta. O EveryDesk guarda só o hash da senha, que vem do login e do desbloqueio da tela. Confirme aqui se ainda não digitou a senha desde que criou o endpoint, ou se trocou a senha nas configurações do sistema.'**
  String get accountPasswordHelp;

  /// No description provided for @accountPasswordMissing.
  ///
  /// In pt, this message translates to:
  /// **'Senha da conta ainda não confirmada'**
  String get accountPasswordMissing;

  /// No description provided for @accountPasswordRefused.
  ///
  /// In pt, this message translates to:
  /// **'O sistema recusou a senha.'**
  String get accountPasswordRefused;

  /// No description provided for @accountPasswordStored.
  ///
  /// In pt, this message translates to:
  /// **'Senha da conta confirmada'**
  String get accountPasswordStored;

  /// No description provided for @accountPasswordTitle.
  ///
  /// In pt, this message translates to:
  /// **'Senha da conta para o acesso remoto'**
  String get accountPasswordTitle;

  /// No description provided for @acknowledgementAccept.
  ///
  /// In pt, this message translates to:
  /// **'Li e aceito; o agente registra quem aceitou, quando e o texto exibido.'**
  String get acknowledgementAccept;

  /// No description provided for @acknowledgementText.
  ///
  /// In pt, this message translates to:
  /// **'Ao habilitar o acesso não assistido, este computador poderá ser acessado remotamente sem ninguém presente, pelos usuários, redes e horários definidos aqui. Durante o acesso a tela física fica protegida e bloqueada, e cada conexão é registrada na auditoria. Você pode revogar a qualquer momento, e a revogação encerra as sessões em curso.'**
  String get acknowledgementText;

  /// No description provided for @acknowledgementTitle.
  ///
  /// In pt, this message translates to:
  /// **'Aceite do acesso não assistido'**
  String get acknowledgementTitle;

  /// No description provided for @addWindow.
  ///
  /// In pt, this message translates to:
  /// **'Adicionar janela de horário'**
  String get addWindow;

  /// No description provided for @agentStoppedHelp.
  ///
  /// In pt, this message translates to:
  /// **'Com o agente parado, este computador não aceita acesso remoto. Iniciar pede a senha de administrador.'**
  String get agentStoppedHelp;

  /// No description provided for @apply.
  ///
  /// In pt, this message translates to:
  /// **'Aplicar'**
  String get apply;

  /// No description provided for @assistedHelp.
  ///
  /// In pt, this message translates to:
  /// **'Libere a tela física para alguém acompanhar a sua sessão remota. A liberação é temporária, exige a sua senha (polkit) e pode ser revogada a qualquer momento.'**
  String get assistedHelp;

  /// No description provided for @assistedTitle.
  ///
  /// In pt, this message translates to:
  /// **'Acesso assistido (compartilhar a minha sessão)'**
  String get assistedTitle;

  /// No description provided for @auditAll.
  ///
  /// In pt, this message translates to:
  /// **'Todos os usuários (administrador)'**
  String get auditAll;

  /// No description provided for @auditEmpty.
  ///
  /// In pt, this message translates to:
  /// **'Nenhum evento registrado.'**
  String get auditEmpty;

  /// No description provided for @auditHelp.
  ///
  /// In pt, this message translates to:
  /// **'Por padrão você vê só os seus eventos; ver todos exige autenticação de administrador.'**
  String get auditHelp;

  /// No description provided for @auditTitle.
  ///
  /// In pt, this message translates to:
  /// **'Registro de auditoria'**
  String get auditTitle;

  /// No description provided for @backend.
  ///
  /// In pt, this message translates to:
  /// **'Backend'**
  String get backend;

  /// No description provided for @backendName.
  ///
  /// In pt, this message translates to:
  /// **'{backend, select, everydesk{EveryDesk} krdp{KRdp} grd{GNOME Remote Desktop} xrdp{xrdp} windows_native{Windows} other{{backend}}}'**
  String backendName(String backend);

  /// No description provided for @backendsTitle.
  ///
  /// In pt, this message translates to:
  /// **'Backends e modos'**
  String get backendsTitle;

  /// No description provided for @bindAddress.
  ///
  /// In pt, this message translates to:
  /// **'IP de escuta'**
  String get bindAddress;

  /// No description provided for @bindAddressHelp.
  ///
  /// In pt, this message translates to:
  /// **'* para todos; restrinja a origem pelo firewall'**
  String get bindAddressHelp;

  /// No description provided for @bindInvalid.
  ///
  /// In pt, this message translates to:
  /// **'Use * para todos os endereços, ou um IP deste computador.'**
  String get bindInvalid;

  /// No description provided for @cancel.
  ///
  /// In pt, this message translates to:
  /// **'Cancelar'**
  String get cancel;

  /// No description provided for @capabilityStatus.
  ///
  /// In pt, this message translates to:
  /// **'{status, select, SUPPORTED{suportado} PARTIAL{parcial} UNSUPPORTED{não suportado} other{{status}}}'**
  String capabilityStatus(String status);

  /// No description provided for @certificateFingerprint.
  ///
  /// In pt, this message translates to:
  /// **'Impressão SHA-256 do certificado'**
  String get certificateFingerprint;

  /// No description provided for @clearSearch.
  ///
  /// In pt, this message translates to:
  /// **'Limpar a pesquisa'**
  String get clearSearch;

  /// No description provided for @confirm.
  ///
  /// In pt, this message translates to:
  /// **'Confirmar'**
  String get confirm;

  /// No description provided for @connectivityTitle.
  ///
  /// In pt, this message translates to:
  /// **'Teste de conectividade'**
  String get connectivityTitle;

  /// No description provided for @copy.
  ///
  /// In pt, this message translates to:
  /// **'Copiar'**
  String get copy;

  /// No description provided for @cpDeviceId.
  ///
  /// In pt, this message translates to:
  /// **'Dispositivo: {id}'**
  String cpDeviceId(String id);

  /// No description provided for @cpEnroll.
  ///
  /// In pt, this message translates to:
  /// **'Registrar'**
  String get cpEnroll;

  /// No description provided for @cpEnrolledAt.
  ///
  /// In pt, this message translates to:
  /// **'Registrado em {url}'**
  String cpEnrolledAt(String url);

  /// No description provided for @cpEnrollHostIntro.
  ///
  /// In pt, this message translates to:
  /// **'Registre este host no Control Plane com o token de uso único do administrador. A chave do host nasce aqui e só a pública vai ao servidor.'**
  String get cpEnrollHostIntro;

  /// No description provided for @cpLastHeartbeat.
  ///
  /// In pt, this message translates to:
  /// **'Último contato: {when}'**
  String cpLastHeartbeat(String when);

  /// No description provided for @cpPolicyVersion.
  ///
  /// In pt, this message translates to:
  /// **'Política na versão {version}'**
  String cpPolicyVersion(String version);

  /// No description provided for @cpRevoked.
  ///
  /// In pt, this message translates to:
  /// **'Dispositivo revogado no Control Plane'**
  String get cpRevoked;

  /// No description provided for @cpToken.
  ///
  /// In pt, this message translates to:
  /// **'Token de uso único'**
  String get cpToken;

  /// No description provided for @cpTokenHelp.
  ///
  /// In pt, this message translates to:
  /// **'Vale para um único registro; não é guardado.'**
  String get cpTokenHelp;

  /// No description provided for @cpUrl.
  ///
  /// In pt, this message translates to:
  /// **'Endereço do Control Plane'**
  String get cpUrl;

  /// No description provided for @create.
  ///
  /// In pt, this message translates to:
  /// **'Criar'**
  String get create;

  /// No description provided for @currentUserAdded.
  ///
  /// In pt, this message translates to:
  /// **'Seu usuário ({name}) foi incluído entre os titulares permitidos.'**
  String currentUserAdded(String name);

  /// No description provided for @curtain.
  ///
  /// In pt, this message translates to:
  /// **'Cortina: {mechanism, select, SeatSwitch{troca de sessão no seat (greeter na tela física)} CompositorOutputs{saídas físicas desligadas pelo compositor} other{{mechanism}}}'**
  String curtain(String mechanism);

  /// No description provided for @devicesTitle.
  ///
  /// In pt, this message translates to:
  /// **'Dispositivo e Control Plane'**
  String get devicesTitle;

  /// No description provided for @disabled.
  ///
  /// In pt, this message translates to:
  /// **'desativado'**
  String get disabled;

  /// No description provided for @done.
  ///
  /// In pt, this message translates to:
  /// **'Concluído'**
  String get done;

  /// No description provided for @enabled.
  ///
  /// In pt, this message translates to:
  /// **'ativado'**
  String get enabled;

  /// No description provided for @endpointCreated.
  ///
  /// In pt, this message translates to:
  /// **'Endpoint criado'**
  String get endpointCreated;

  /// No description provided for @endpointId.
  ///
  /// In pt, this message translates to:
  /// **'Identificador'**
  String get endpointId;

  /// No description provided for @endpointIdHelp.
  ///
  /// In pt, this message translates to:
  /// **'Letras minúsculas sem acento, números, - e _.'**
  String get endpointIdHelp;

  /// No description provided for @endpointIdRequired.
  ///
  /// In pt, this message translates to:
  /// **'Informe um identificador.'**
  String get endpointIdRequired;

  /// No description provided for @endpointIdTaken.
  ///
  /// In pt, this message translates to:
  /// **'Já existe um endpoint com esse identificador.'**
  String get endpointIdTaken;

  /// No description provided for @endpointsHelp.
  ///
  /// In pt, this message translates to:
  /// **'Cada endpoint é um IP e uma porta. O do backend EveryDesk pode oferecer mais de um modo, e quem conecta escolhe qual usar; nos outros backends, o endpoint tem um modo só. Modos fora de PRIVATE_EXISTING abrem outra sessão ou deixam a tela física visível.'**
  String get endpointsHelp;

  /// No description provided for @endpointsTitle.
  ///
  /// In pt, this message translates to:
  /// **'Endpoints'**
  String get endpointsTitle;

  /// No description provided for @enrolled.
  ///
  /// In pt, this message translates to:
  /// **'Host registrado.'**
  String get enrolled;

  /// No description provided for @errorAccessDenied.
  ///
  /// In pt, this message translates to:
  /// **'Ação não autorizada: o polkit recusou ou a autenticação foi cancelada.'**
  String get errorAccessDenied;

  /// No description provided for @errorAgentMissing.
  ///
  /// In pt, this message translates to:
  /// **'O agente do EveryDesk não está em execução. Inicie-o no cartão Serviço, em Status.'**
  String get errorAgentMissing;

  /// No description provided for @everydeskCreated.
  ///
  /// In pt, this message translates to:
  /// **'Quem acessa entra com o usuário e a senha desta conta.'**
  String get everydeskCreated;

  /// No description provided for @everydeskLoginHelp.
  ///
  /// In pt, this message translates to:
  /// **'Quem acessa entra com o usuário e a senha desta conta, com NLA, pelo mstsc ou pelo app EveryDesk. Não há senha de suporte.'**
  String get everydeskLoginHelp;

  /// No description provided for @explicitOptIn.
  ///
  /// In pt, this message translates to:
  /// **'Confirmo que este endpoint não atende a sessão existente com a tela protegida.'**
  String get explicitOptIn;

  /// No description provided for @featureName.
  ///
  /// In pt, this message translates to:
  /// **'{feature, select, AUDIO_OUT{Áudio remoto} AUDIO_IN{Microfone do cliente} CLIPBOARD_TEXT{Clipboard de texto} DYNAMIC_RESOLUTION{Resolução dinâmica} MULTIMONITOR{Vários monitores} SHARED_ASSISTANCE_IN_PLACE{Compartilhar sem reconectar} SHARED_ASSISTANCE_RECONNECT{Compartilhar com reconexão} other{{feature}}}'**
  String featureName(String feature);

  /// No description provided for @firewallManaged.
  ///
  /// In pt, this message translates to:
  /// **'Firewall gerido pelo agente ({rules} regras)'**
  String firewallManaged(int rules);

  /// No description provided for @firewallTitle.
  ///
  /// In pt, this message translates to:
  /// **'Firewall'**
  String get firewallTitle;

  /// No description provided for @firewallUnmanaged.
  ///
  /// In pt, this message translates to:
  /// **'Firewall fora da gestão do agente: a restrição de origem vale só na autorização.'**
  String get firewallUnmanaged;

  /// No description provided for @groupId.
  ///
  /// In pt, this message translates to:
  /// **'Grupo {id}'**
  String groupId(int id);

  /// No description provided for @handoffState.
  ///
  /// In pt, this message translates to:
  /// **'{state, select, LOCAL_ACTIVE{Em uso no computador} LOCAL_LOCKED{Bloqueada no computador} PREPARE_HANDOFF{Preparando o acesso} PRIVATE_REMOTE_ACTIVE{Acesso remoto privado} PRIVATE_DISCONNECTED{Remota, desconectada} SHARED_ASSISTANCE{Assistência compartilhada} LOCAL_RECLAIM{Retomada no computador} FAIL_CLOSED{Bloqueada por segurança} other{{state}}}'**
  String handoffState(String state);

  /// No description provided for @hostCaptureNever.
  ///
  /// In pt, this message translates to:
  /// **'O microfone e a câmera físicos deste computador nunca vão para quem acessa.'**
  String get hostCaptureNever;

  /// No description provided for @installedVersion.
  ///
  /// In pt, this message translates to:
  /// **'EveryDesk {version}'**
  String installedVersion(String version);

  /// No description provided for @listening.
  ///
  /// In pt, this message translates to:
  /// **'escutando'**
  String get listening;

  /// No description provided for @logindAdminHelp.
  ///
  /// In pt, this message translates to:
  /// **'Como administrador: crie /etc/systemd/logind.conf.d/50-everydesk.conf com [Login] e IdleAction=ignore, e rode systemctl kill -s HUP systemd-logind.'**
  String get logindAdminHelp;

  /// No description provided for @logindSuspends.
  ///
  /// In pt, this message translates to:
  /// **'O sistema suspende por inatividade (IdleAction={action})'**
  String logindSuspends(String action);

  /// No description provided for @matrixChannelError.
  ///
  /// In pt, this message translates to:
  /// **'Última consulta ao canal falhou: {error}'**
  String matrixChannelError(String error);

  /// No description provided for @matrixEntries.
  ///
  /// In pt, this message translates to:
  /// **'{count} combinações na matriz de compatibilidade'**
  String matrixEntries(int count);

  /// No description provided for @matrixFromChannel.
  ///
  /// In pt, this message translates to:
  /// **'Matriz de compatibilidade {serial}, do canal da organização, com {count, plural, =1{1 combinação conhecida} other{{count} combinações conhecidas}}'**
  String matrixFromChannel(String serial, int count);

  /// No description provided for @matrixFromPackage.
  ///
  /// In pt, this message translates to:
  /// **'Matriz de compatibilidade {serial}, do pacote, com {count, plural, =1{1 combinação conhecida} other{{count} combinações conhecidas}}'**
  String matrixFromPackage(String serial, int count);

  /// No description provided for @matrixHelp.
  ///
  /// In pt, this message translates to:
  /// **'A matriz lista o que já se sabe que falha em cada combinação de sistema e servidor RDP. Ela vem no pacote; com um canal configurado pela organização, chega assinada por ele.'**
  String get matrixHelp;

  /// No description provided for @matrixNone.
  ///
  /// In pt, this message translates to:
  /// **'Sem matriz de compatibilidade: valem só as sondas deste computador'**
  String get matrixNone;

  /// No description provided for @matrixOutcome.
  ///
  /// In pt, this message translates to:
  /// **'{outcome, select, up_to_date{A matriz já é a mais nova ({serial}).} installed{Matriz {serial} instalada.} rolled_back{De volta à matriz {serial}.} other{{outcome} {serial}}}'**
  String matrixOutcome(String outcome, String serial);

  /// No description provided for @matrixUnavailable.
  ///
  /// In pt, this message translates to:
  /// **'Matriz de compatibilidade indisponível: valem só as sondas deste computador ({error}).'**
  String matrixUnavailable(String error);

  /// No description provided for @mediaAudioOut.
  ///
  /// In pt, this message translates to:
  /// **'Som deste computador'**
  String get mediaAudioOut;

  /// No description provided for @mediaAudioOutHelp.
  ///
  /// In pt, this message translates to:
  /// **'O que toca aqui sai no computador de quem acessa.'**
  String get mediaAudioOutHelp;

  /// No description provided for @mediaBlockedByPolicy.
  ///
  /// In pt, this message translates to:
  /// **'Bloqueado pela política deste computador.'**
  String get mediaBlockedByPolicy;

  /// No description provided for @mediaCamera.
  ///
  /// In pt, this message translates to:
  /// **'Câmera de quem acessa'**
  String get mediaCamera;

  /// No description provided for @mediaCameraHelp.
  ///
  /// In pt, this message translates to:
  /// **'Navegadores, OBS e outros programas daqui que usam câmeras do PipeWire veem a câmera de quem acessa, quando ela também está ligada no app do outro lado.'**
  String get mediaCameraHelp;

  /// No description provided for @mediaHelp.
  ///
  /// In pt, this message translates to:
  /// **'Recursos de cada servidor nesta versão; o que a política proíbe não chega a quem acessa.'**
  String get mediaHelp;

  /// No description provided for @mediaMicrophoneIn.
  ///
  /// In pt, this message translates to:
  /// **'Microfone de quem acessa'**
  String get mediaMicrophoneIn;

  /// No description provided for @mediaMicrophoneInHelp.
  ///
  /// In pt, this message translates to:
  /// **'Os programas daqui ouvem o microfone de quem acessa, se ele também o ligar no app dele.'**
  String get mediaMicrophoneInHelp;

  /// No description provided for @mediaNeedsAgent.
  ///
  /// In pt, this message translates to:
  /// **'O agente em execução não tem estas opções; reinicie o serviço em Status.'**
  String get mediaNeedsAgent;

  /// No description provided for @mediaTitle.
  ///
  /// In pt, this message translates to:
  /// **'O que cada servidor oferece'**
  String get mediaTitle;

  /// No description provided for @minutes.
  ///
  /// In pt, this message translates to:
  /// **'{count} min'**
  String minutes(int count);

  /// No description provided for @modeName.
  ///
  /// In pt, this message translates to:
  /// **'{mode, select, AUTO{Automático} PRIVATE_EXISTING{Sessão existente, privada} SHARED_ASSISTANCE{Sessão existente, compartilhada} REMOTE_LOGIN{Novo login (sessão separada)} VIRTUAL_HEADLESS{Sessão virtual sem monitor} SHADOW{Observação} other{{mode}}}'**
  String modeName(String mode);

  /// No description provided for @navAccess.
  ///
  /// In pt, this message translates to:
  /// **'Autorizações'**
  String get navAccess;

  /// No description provided for @navAudit.
  ///
  /// In pt, this message translates to:
  /// **'Registros'**
  String get navAudit;

  /// No description provided for @navConnectivity.
  ///
  /// In pt, this message translates to:
  /// **'Conectividade'**
  String get navConnectivity;

  /// No description provided for @navMedia.
  ///
  /// In pt, this message translates to:
  /// **'Mídia'**
  String get navMedia;

  /// No description provided for @navPower.
  ///
  /// In pt, this message translates to:
  /// **'Energia'**
  String get navPower;

  /// No description provided for @navSessions.
  ///
  /// In pt, this message translates to:
  /// **'Sessões'**
  String get navSessions;

  /// No description provided for @navStatus.
  ///
  /// In pt, this message translates to:
  /// **'Status'**
  String get navStatus;

  /// No description provided for @newEndpoint.
  ///
  /// In pt, this message translates to:
  /// **'Novo endpoint'**
  String get newEndpoint;

  /// No description provided for @noBackends.
  ///
  /// In pt, this message translates to:
  /// **'Nenhum backend RDP detectado.'**
  String get noBackends;

  /// No description provided for @noCurtain.
  ///
  /// In pt, this message translates to:
  /// **'Sem mecanismo de cortina: modo privado indisponível'**
  String get noCurtain;

  /// No description provided for @noEndpoints.
  ///
  /// In pt, this message translates to:
  /// **'Nenhum endpoint provisionado.'**
  String get noEndpoints;

  /// No description provided for @noOwnSession.
  ///
  /// In pt, this message translates to:
  /// **'Sessão gráfica própria não identificada (XDG_SESSION_ID ausente).'**
  String get noOwnSession;

  /// No description provided for @noSessions.
  ///
  /// In pt, this message translates to:
  /// **'Nenhuma sessão gráfica no momento.'**
  String get noSessions;

  /// No description provided for @notListening.
  ///
  /// In pt, this message translates to:
  /// **'não escuta'**
  String get notListening;

  /// No description provided for @port.
  ///
  /// In pt, this message translates to:
  /// **'Porta'**
  String get port;

  /// No description provided for @portInvalid.
  ///
  /// In pt, this message translates to:
  /// **'Use uma porta de 1 a 65535.'**
  String get portInvalid;

  /// No description provided for @portTaken.
  ///
  /// In pt, this message translates to:
  /// **'Porta já usada pelo endpoint {id}.'**
  String portTaken(String id);

  /// No description provided for @powerFailed.
  ///
  /// In pt, this message translates to:
  /// **'Não foi possível mudar a configuração de energia.'**
  String get powerFailed;

  /// No description provided for @powerHelp.
  ///
  /// In pt, this message translates to:
  /// **'Para aceitar acesso remoto, este computador precisa estar ligado e acordado. Estas opções valem para esta conta, com o computador na tomada; na bateria, o sistema segue como está.'**
  String get powerHelp;

  /// No description provided for @powerHours.
  ///
  /// In pt, this message translates to:
  /// **'{hours, plural, =1{Após 1 hora} other{Após {hours} horas}}'**
  String powerHours(int hours);

  /// No description provided for @powerIdleLabel.
  ///
  /// In pt, this message translates to:
  /// **'Suspender quando ninguém usa'**
  String get powerIdleLabel;

  /// No description provided for @powerIdleNeverHelp.
  ///
  /// In pt, this message translates to:
  /// **'O computador fica acordado esperando o acesso remoto.'**
  String get powerIdleNeverHelp;

  /// No description provided for @powerIdleUnsupported.
  ///
  /// In pt, this message translates to:
  /// **'Este ambiente gráfico não é configurado pelo EveryDesk; use as configurações de energia do sistema.'**
  String get powerIdleUnsupported;

  /// No description provided for @powerIdleWarning.
  ///
  /// In pt, this message translates to:
  /// **'Suspenso, o computador não aceita acesso remoto até alguém acordá-lo.'**
  String get powerIdleWarning;

  /// No description provided for @powerLidAdmin.
  ///
  /// In pt, this message translates to:
  /// **'Neste ambiente gráfico, a ação da tampa é do sistema (logind), e só o administrador a muda.'**
  String get powerLidAdmin;

  /// No description provided for @powerLidChoice.
  ///
  /// In pt, this message translates to:
  /// **'{choice, select, nothing{Não fazer nada} lock{Bloquear a tela} suspend{Suspender} other{{choice}}}'**
  String powerLidChoice(String choice);

  /// No description provided for @powerLidLabel.
  ///
  /// In pt, this message translates to:
  /// **'Ao fechar a tampa'**
  String get powerLidLabel;

  /// No description provided for @powerMinutes.
  ///
  /// In pt, this message translates to:
  /// **'Após {minutes} min'**
  String powerMinutes(int minutes);

  /// No description provided for @powerNever.
  ///
  /// In pt, this message translates to:
  /// **'Nunca'**
  String get powerNever;

  /// No description provided for @powerRecommended.
  ///
  /// In pt, this message translates to:
  /// **'Usar o recomendado para acesso remoto'**
  String get powerRecommended;

  /// No description provided for @powerSystemDefault.
  ///
  /// In pt, this message translates to:
  /// **'Padrão do sistema'**
  String get powerSystemDefault;

  /// No description provided for @powerTitle.
  ///
  /// In pt, this message translates to:
  /// **'Energia na tomada'**
  String get powerTitle;

  /// No description provided for @principalAdd.
  ///
  /// In pt, this message translates to:
  /// **'Adicionar'**
  String get principalAdd;

  /// No description provided for @principalAlready.
  ///
  /// In pt, this message translates to:
  /// **'{name} já está na lista.'**
  String principalAlready(String name);

  /// No description provided for @principalGid.
  ///
  /// In pt, this message translates to:
  /// **'GID {id}'**
  String principalGid(int id);

  /// No description provided for @principalGroup.
  ///
  /// In pt, this message translates to:
  /// **'Grupo'**
  String get principalGroup;

  /// No description provided for @principalNameOrId.
  ///
  /// In pt, this message translates to:
  /// **'Nome ou número (UID/GID)'**
  String get principalNameOrId;

  /// No description provided for @principalNotFound.
  ///
  /// In pt, this message translates to:
  /// **'Conta ou grupo não encontrado: {name}'**
  String principalNotFound(String name);

  /// No description provided for @principalRemove.
  ///
  /// In pt, this message translates to:
  /// **'Remover {name}'**
  String principalRemove(String name);

  /// No description provided for @principalsCount.
  ///
  /// In pt, this message translates to:
  /// **'{users, plural, =0{nenhum usuário} =1{1 usuário} other{{users} usuários}} · {groups, plural, =0{nenhum grupo} =1{1 grupo} other{{groups} grupos}}'**
  String principalsCount(int users, int groups);

  /// No description provided for @principalsEmpty.
  ///
  /// In pt, this message translates to:
  /// **'Nenhum usuário ou grupo permitido. Sem titular, o acesso não assistido não liga.'**
  String get principalsEmpty;

  /// No description provided for @principalsHelp.
  ///
  /// In pt, this message translates to:
  /// **'Quem pode acessar sem ninguém presente. Contas e grupos de domínio são resolvidos pelo SSSD.'**
  String get principalsHelp;

  /// No description provided for @principalsNoMatch.
  ///
  /// In pt, this message translates to:
  /// **'Nenhum resultado para \"{query}\".'**
  String principalsNoMatch(String query);

  /// No description provided for @principalsSearch.
  ///
  /// In pt, this message translates to:
  /// **'Pesquisar usuário ou grupo'**
  String get principalsSearch;

  /// No description provided for @principalsTitle.
  ///
  /// In pt, this message translates to:
  /// **'Usuários e grupos permitidos'**
  String get principalsTitle;

  /// No description provided for @principalUid.
  ///
  /// In pt, this message translates to:
  /// **'UID {id}'**
  String principalUid(int id);

  /// No description provided for @principalUser.
  ///
  /// In pt, this message translates to:
  /// **'Usuário'**
  String get principalUser;

  /// No description provided for @principalYou.
  ///
  /// In pt, this message translates to:
  /// **'você'**
  String get principalYou;

  /// No description provided for @privacyStateName.
  ///
  /// In pt, this message translates to:
  /// **'{state, select, LOCAL_ONLY{Só local} PREPARING{Preparando a proteção} PRIVATE_ACTIVE{Privado: tela física protegida} SHARED_EXPLICIT{Compartilhado com a tela física} LOCKED_DISCONNECTED{Desconectado e bloqueado} LOCAL_RECLAIM{Retomada presencial} UNSUPPORTED{Modo privado não suportado} ERROR_FAIL_CLOSED{Falha fechada: sessão bloqueada} other{{state}}}'**
  String privacyStateName(String state);

  /// No description provided for @provisionAccountPasswordHelp.
  ///
  /// In pt, this message translates to:
  /// **'Informe a senha agora para quem acessa já entrar com ela. Em branco, ela é confirmada no próximo login ou desbloqueio da tela.'**
  String get provisionAccountPasswordHelp;

  /// No description provided for @provisionAccountPasswordStoredHelp.
  ///
  /// In pt, this message translates to:
  /// **'Senha já confirmada. Informe só se a trocou nas configurações do sistema.'**
  String get provisionAccountPasswordStoredHelp;

  /// No description provided for @publiclyExposed.
  ///
  /// In pt, this message translates to:
  /// **'EXPOSTO publicamente'**
  String get publiclyExposed;

  /// No description provided for @refresh.
  ///
  /// In pt, this message translates to:
  /// **'Atualizar'**
  String get refresh;

  /// No description provided for @remediation.
  ///
  /// In pt, this message translates to:
  /// **'Como resolver'**
  String get remediation;

  /// No description provided for @remediationTitle.
  ///
  /// In pt, this message translates to:
  /// **'Pendências e correções'**
  String get remediationTitle;

  /// No description provided for @remoteMediaHelp.
  ///
  /// In pt, this message translates to:
  /// **'Valem para o servidor do EveryDesk desta conta, a partir da próxima conexão. A Área de trabalho remota do KDE, a do GNOME e o xrdp seguem as configurações deles.'**
  String get remoteMediaHelp;

  /// No description provided for @remoteMediaTitle.
  ///
  /// In pt, this message translates to:
  /// **'Som, microfone e câmera no acesso remoto'**
  String get remoteMediaTitle;

  /// No description provided for @remove.
  ///
  /// In pt, this message translates to:
  /// **'Remover'**
  String get remove;

  /// No description provided for @removeEndpointBody.
  ///
  /// In pt, this message translates to:
  /// **'Remover o endpoint {id}? O backend volta à configuração anterior.'**
  String removeEndpointBody(String id);

  /// No description provided for @removeEndpointTitle.
  ///
  /// In pt, this message translates to:
  /// **'Remover endpoint'**
  String get removeEndpointTitle;

  /// No description provided for @revokeShare.
  ///
  /// In pt, this message translates to:
  /// **'Revogar compartilhamento'**
  String get revokeShare;

  /// No description provided for @rollbackMatrix.
  ///
  /// In pt, this message translates to:
  /// **'Voltar à matriz anterior'**
  String get rollbackMatrix;

  /// No description provided for @save.
  ///
  /// In pt, this message translates to:
  /// **'Salvar'**
  String get save;

  /// No description provided for @saved.
  ///
  /// In pt, this message translates to:
  /// **'Configuração salva.'**
  String get saved;

  /// No description provided for @serviceAction.
  ///
  /// In pt, this message translates to:
  /// **'{action, select, start{Iniciar} stop{Parar} restart{Reiniciar} other{{action}}}'**
  String serviceAction(String action);

  /// No description provided for @serviceFailed.
  ///
  /// In pt, this message translates to:
  /// **'O systemd recusou a ação: {message}'**
  String serviceFailed(String message);

  /// No description provided for @serviceName.
  ///
  /// In pt, this message translates to:
  /// **'{unit, select, agent{Agente do EveryDesk} server{Servidor de acesso desta sessão} other{{unit}}}'**
  String serviceName(String unit);

  /// No description provided for @serviceSince.
  ///
  /// In pt, this message translates to:
  /// **'desde {when}'**
  String serviceSince(String when);

  /// No description provided for @serviceState.
  ///
  /// In pt, this message translates to:
  /// **'{state, select, active{Em execução} reloading{Em execução} activating{Iniciando…} deactivating{Parando…} failed{Falhou} inactive{Parado} missing{Não instalado} other{Estado desconhecido}}'**
  String serviceState(String state);

  /// No description provided for @serviceStopBody.
  ///
  /// In pt, this message translates to:
  /// **'{unit, select, agent{Este computador deixa de aceitar acesso remoto, e o acesso não assistido para de valer até o agente voltar. Ele volta ao reiniciar o computador ou pelo botão Iniciar. Parar pede a senha de administrador.} other{Quem estiver conectado por esta sessão cai, e ela deixa de aceitar conexões até o servidor voltar pelo botão Iniciar ou no próximo login.}}'**
  String serviceStopBody(String unit);

  /// No description provided for @serviceStopTitle.
  ///
  /// In pt, this message translates to:
  /// **'{unit, select, agent{Parar o agente do EveryDesk?} other{Parar o servidor de acesso desta sessão?}}'**
  String serviceStopTitle(String unit);

  /// No description provided for @serviceTitle.
  ///
  /// In pt, this message translates to:
  /// **'Serviço'**
  String get serviceTitle;

  /// No description provided for @sessionEndpoint.
  ///
  /// In pt, this message translates to:
  /// **'endpoint {id}'**
  String sessionEndpoint(String id);

  /// No description provided for @sessionLabel.
  ///
  /// In pt, this message translates to:
  /// **'Sessão {id}'**
  String sessionLabel(String id);

  /// No description provided for @sessionMode.
  ///
  /// In pt, this message translates to:
  /// **'Modo de sessão'**
  String get sessionMode;

  /// No description provided for @sessionModes.
  ///
  /// In pt, this message translates to:
  /// **'Modos de sessão'**
  String get sessionModes;

  /// No description provided for @sessionModesHelp.
  ///
  /// In pt, this message translates to:
  /// **'Marque um ou os dois. Com os dois, quem conecta pelo app EveryDesk escolhe o modo; os outros clientes RDP entram no privado.'**
  String get sessionModesHelp;

  /// No description provided for @sessionsTitle.
  ///
  /// In pt, this message translates to:
  /// **'Sessões'**
  String get sessionsTitle;

  /// No description provided for @shareControl.
  ///
  /// In pt, this message translates to:
  /// **'Controle'**
  String get shareControl;

  /// No description provided for @shareDuration.
  ///
  /// In pt, this message translates to:
  /// **'Duração'**
  String get shareDuration;

  /// No description provided for @shareGranted.
  ///
  /// In pt, this message translates to:
  /// **'Compartilhamento liberado.'**
  String get shareGranted;

  /// No description provided for @shareMySession.
  ///
  /// In pt, this message translates to:
  /// **'Compartilhar a minha sessão'**
  String get shareMySession;

  /// No description provided for @shareRevoked.
  ///
  /// In pt, this message translates to:
  /// **'Compartilhamento revogado.'**
  String get shareRevoked;

  /// No description provided for @shareViewOnly.
  ///
  /// In pt, this message translates to:
  /// **'Só visualizar'**
  String get shareViewOnly;

  /// No description provided for @sourceNetworks.
  ///
  /// In pt, this message translates to:
  /// **'Redes de origem (CIDR)'**
  String get sourceNetworks;

  /// No description provided for @sourceNetworksHelp.
  ///
  /// In pt, this message translates to:
  /// **'Uma por linha; vazio aceita só redes locais e VPN. O agente aplica no firewall.'**
  String get sourceNetworksHelp;

  /// No description provided for @systemLogin.
  ///
  /// In pt, this message translates to:
  /// **'Permitir entrar com a senha da conta deste computador'**
  String get systemLogin;

  /// No description provided for @systemLoginCreated.
  ///
  /// In pt, this message translates to:
  /// **'No app de quem vai acessar, ligue \"Entrar com a senha da conta do computador\" no perfil desta conexão e use o usuário e a senha da conta.'**
  String get systemLoginCreated;

  /// No description provided for @systemLoginHelp.
  ///
  /// In pt, this message translates to:
  /// **'O titular entra com a senha que já usa aqui. O servidor passa a aceitar só TLS, sem NLA, inclusive para a senha aleatória de suporte, que continua valendo.'**
  String get systemLoginHelp;

  /// No description provided for @testPorts.
  ///
  /// In pt, this message translates to:
  /// **'Testar portas locais'**
  String get testPorts;

  /// No description provided for @timeWindows.
  ///
  /// In pt, this message translates to:
  /// **'Janelas de horário'**
  String get timeWindows;

  /// No description provided for @transportPassword.
  ///
  /// In pt, this message translates to:
  /// **'Senha de transporte (NLA)'**
  String get transportPassword;

  /// No description provided for @transportPasswordOnce.
  ///
  /// In pt, this message translates to:
  /// **'Anote agora: ela não será exibida de novo e não é a senha da sua conta.'**
  String get transportPasswordOnce;

  /// No description provided for @unattendedEnabled.
  ///
  /// In pt, this message translates to:
  /// **'Habilitar acesso não assistido'**
  String get unattendedEnabled;

  /// No description provided for @unattendedEnabledHelp.
  ///
  /// In pt, this message translates to:
  /// **'Sem habilitar, o agente recusa qualquer acesso remoto.'**
  String get unattendedEnabledHelp;

  /// No description provided for @unattendedNotReadable.
  ///
  /// In pt, this message translates to:
  /// **'Não foi possível ler a configuração gravada no agente. Para não substituí-la sem mostrar, o app não salva daqui; use `sudo everydeskctl unattended enable`.'**
  String get unattendedNotReadable;

  /// No description provided for @unattendedTitle.
  ///
  /// In pt, this message translates to:
  /// **'Acesso não assistido'**
  String get unattendedTitle;

  /// No description provided for @unmanagedListeners.
  ///
  /// In pt, this message translates to:
  /// **'Portas RDP fora do produto: {ports}'**
  String unmanagedListeners(String ports);

  /// No description provided for @updateMatrix.
  ///
  /// In pt, this message translates to:
  /// **'Procurar matriz nova'**
  String get updateMatrix;

  /// No description provided for @updatesViaSystem.
  ///
  /// In pt, this message translates to:
  /// **'O EveryDesk se atualiza pelo gerenciador de pacotes do sistema (Discover, Software, apt ou dnf), junto com os outros programas.'**
  String get updatesViaSystem;

  /// No description provided for @userId.
  ///
  /// In pt, this message translates to:
  /// **'Usuário {id}'**
  String userId(int id);

  /// No description provided for @versionTitle.
  ///
  /// In pt, this message translates to:
  /// **'Versão e atualizações'**
  String get versionTitle;

  /// No description provided for @versionUnknown.
  ///
  /// In pt, this message translates to:
  /// **'fora do pacote (desenvolvimento)'**
  String get versionUnknown;

  /// No description provided for @virtualMonitorTitle.
  ///
  /// In pt, this message translates to:
  /// **'Monitor virtual e cortina'**
  String get virtualMonitorTitle;

  /// No description provided for @vpnDown.
  ///
  /// In pt, this message translates to:
  /// **'inativa'**
  String get vpnDown;

  /// No description provided for @vpnTitle.
  ///
  /// In pt, this message translates to:
  /// **'VPN'**
  String get vpnTitle;

  /// No description provided for @vpnUp.
  ///
  /// In pt, this message translates to:
  /// **'ativa'**
  String get vpnUp;

  /// No description provided for @wakeOnLanHelp.
  ///
  /// In pt, this message translates to:
  /// **'O computador suspenso ou desligado acorda com um pacote enviado pela rede. Vale a partir da próxima vez que a conexão ligar, e a BIOS também precisa permitir.'**
  String get wakeOnLanHelp;

  /// No description provided for @wakeOnLanNone.
  ///
  /// In pt, this message translates to:
  /// **'Nenhuma conexão cabeada ativa.'**
  String get wakeOnLanNone;

  /// No description provided for @wakeOnLanTitle.
  ///
  /// In pt, this message translates to:
  /// **'Acordar pela rede (Wake-on-LAN)'**
  String get wakeOnLanTitle;

  /// No description provided for @warningSeparateSession.
  ///
  /// In pt, this message translates to:
  /// **'Isto NÃO atende a sessão existente: abre outra sessão no host.'**
  String get warningSeparateSession;

  /// No description provided for @warningSharedVisible.
  ///
  /// In pt, this message translates to:
  /// **'A sessão existente fica visível na tela física do host.'**
  String get warningSharedVisible;

  /// No description provided for @weekday.
  ///
  /// In pt, this message translates to:
  /// **'{day, select, mon{seg} tue{ter} wed{qua} thu{qui} fri{sex} sat{sáb} sun{dom} other{{day}}}'**
  String weekday(String day);

  /// No description provided for @windowEnd.
  ///
  /// In pt, this message translates to:
  /// **'Fim (HH:MM)'**
  String get windowEnd;

  /// No description provided for @windowStart.
  ///
  /// In pt, this message translates to:
  /// **'Início (HH:MM)'**
  String get windowStart;
}

class _HostLocalizationsDelegate
    extends LocalizationsDelegate<HostLocalizations> {
  const _HostLocalizationsDelegate();

  @override
  Future<HostLocalizations> load(Locale locale) {
    return SynchronousFuture<HostLocalizations>(
      lookupHostLocalizations(locale),
    );
  }

  @override
  bool isSupported(Locale locale) =>
      <String>['en', 'es', 'pt'].contains(locale.languageCode);

  @override
  bool shouldReload(_HostLocalizationsDelegate old) => false;
}

HostLocalizations lookupHostLocalizations(Locale locale) {
  // Lookup logic when only language code is specified.
  switch (locale.languageCode) {
    case 'en':
      return HostLocalizationsEn();
    case 'es':
      return HostLocalizationsEs();
    case 'pt':
      return HostLocalizationsPt();
  }

  throw FlutterError(
    'HostLocalizations.delegate failed to load unsupported locale "$locale". This is likely '
    'an issue with the localizations generation tool. Please file an issue '
    'on GitHub with a reproducible sample app and the gen-l10n configuration '
    'that was used.',
  );
}
