import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:intl/intl.dart' as intl;

import 'app_localizations_en.dart';
import 'app_localizations_es.dart';
import 'app_localizations_pt.dart';

// ignore_for_file: type=lint

/// Callers can lookup localized strings with an instance of AppLocalizations
/// returned by `AppLocalizations.of(context)`.
///
/// Applications need to include `AppLocalizations.delegate()` in their app's
/// `localizationDelegates` list, and the locales they support in the app's
/// `supportedLocales` list. For example:
///
/// ```dart
/// import 'l10n/app_localizations.dart';
///
/// return MaterialApp(
///   localizationsDelegates: AppLocalizations.localizationsDelegates,
///   supportedLocales: AppLocalizations.supportedLocales,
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
/// be consistent with the languages listed in the AppLocalizations.supportedLocales
/// property.
abstract class AppLocalizations {
  AppLocalizations(String locale)
    : localeName = intl.Intl.canonicalizedLocale(locale.toString());

  final String localeName;

  static AppLocalizations of(BuildContext context) {
    return Localizations.of<AppLocalizations>(context, AppLocalizations)!;
  }

  static const LocalizationsDelegate<AppLocalizations> delegate =
      _AppLocalizationsDelegate();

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

  /// No description provided for @adjustingResolution.
  ///
  /// In pt, this message translates to:
  /// **'Ajustando a resolução para {width}×{height}…'**
  String adjustingResolution(int width, int height);

  /// No description provided for @audioDevicesNote.
  ///
  /// In pt, this message translates to:
  /// **'A escolha de microfone e alto-falante e os medidores dependem do motor de áudio; nesta versão o sistema usa os dispositivos padrão.'**
  String get audioDevicesNote;

  /// No description provided for @audioOutput.
  ///
  /// In pt, this message translates to:
  /// **'Saída de áudio'**
  String get audioOutput;

  /// No description provided for @audioOutputName.
  ///
  /// In pt, this message translates to:
  /// **'{value, select, local{Neste aparelho} remote{No computador remoto} off{Desligada} other{{value}}}'**
  String audioOutputName(String value);

  /// No description provided for @autoReconnect.
  ///
  /// In pt, this message translates to:
  /// **'Reconectar automaticamente'**
  String get autoReconnect;

  /// No description provided for @autoReconnectHelp.
  ///
  /// In pt, this message translates to:
  /// **'Após queda de rede, tenta retomar a mesma sessão por até 15 s.'**
  String get autoReconnectHelp;

  /// No description provided for @back.
  ///
  /// In pt, this message translates to:
  /// **'Voltar'**
  String get back;

  /// No description provided for @badgeAuto.
  ///
  /// In pt, this message translates to:
  /// **'Automático'**
  String get badgeAuto;

  /// No description provided for @badgePrivateExisting.
  ///
  /// In pt, this message translates to:
  /// **'Sua sessão, privada'**
  String get badgePrivateExisting;

  /// No description provided for @badgeSeparate.
  ///
  /// In pt, this message translates to:
  /// **'Sessão separada'**
  String get badgeSeparate;

  /// No description provided for @badgeShadow.
  ///
  /// In pt, this message translates to:
  /// **'Observação'**
  String get badgeShadow;

  /// No description provided for @badgeShared.
  ///
  /// In pt, this message translates to:
  /// **'Compartilhada'**
  String get badgeShared;

  /// No description provided for @cancel.
  ///
  /// In pt, this message translates to:
  /// **'Cancelar'**
  String get cancel;

  /// No description provided for @captureOff.
  ///
  /// In pt, this message translates to:
  /// **'Captura de atalhos desligada'**
  String get captureOff;

  /// No description provided for @captureOn.
  ///
  /// In pt, this message translates to:
  /// **'Captura de atalhos ligada'**
  String get captureOn;

  /// No description provided for @captureShortcuts.
  ///
  /// In pt, this message translates to:
  /// **'Capturar atalhos do sistema'**
  String get captureShortcuts;

  /// No description provided for @captureShortcutsHelp.
  ///
  /// In pt, this message translates to:
  /// **'Super, Alt+Tab e similares vão para o computador remoto quando a janela da sessão está em foco.'**
  String get captureShortcutsHelp;

  /// No description provided for @certificatePinned.
  ///
  /// In pt, this message translates to:
  /// **'Certificado fixado'**
  String get certificatePinned;

  /// No description provided for @certificatePinnedValue.
  ///
  /// In pt, this message translates to:
  /// **'Impressão fixada'**
  String get certificatePinnedValue;

  /// No description provided for @certificatePresented.
  ///
  /// In pt, this message translates to:
  /// **'Impressão apresentada pelo servidor'**
  String get certificatePresented;

  /// No description provided for @certIssuer.
  ///
  /// In pt, this message translates to:
  /// **'Emissor'**
  String get certIssuer;

  /// No description provided for @certPolicyHelp.
  ///
  /// In pt, this message translates to:
  /// **'A cadeia é validada pelas CAs do sistema; sem confiança, a conexão pede fixação ou é recusada conforme a política.'**
  String get certPolicyHelp;

  /// No description provided for @certPolicyName.
  ///
  /// In pt, this message translates to:
  /// **'{kind, select, system_ca{CAs do sistema} enterprise_ca{CA corporativa} pinned{Certificado fixado} other{{kind}}}'**
  String certPolicyName(String kind);

  /// No description provided for @certSubject.
  ///
  /// In pt, this message translates to:
  /// **'Titular'**
  String get certSubject;

  /// No description provided for @certValidity.
  ///
  /// In pt, this message translates to:
  /// **'Validade'**
  String get certValidity;

  /// No description provided for @change.
  ///
  /// In pt, this message translates to:
  /// **'Alterar'**
  String get change;

  /// No description provided for @channelState.
  ///
  /// In pt, this message translates to:
  /// **'{state, select, not_requested{Não solicitado} negotiating{Negociando} negotiated{Ativo} refused_by_server{Recusado pelo servidor} blocked_by_policy{Bloqueado pela política} no_os_permission{Sem permissão do sistema} unsupported_by_engine{Não suportado por este motor} failed{Falhou} closed{Encerrado} other{{state}}}'**
  String channelState(String state);

  /// No description provided for @clearHistory.
  ///
  /// In pt, this message translates to:
  /// **'Limpar histórico'**
  String get clearHistory;

  /// No description provided for @clearHistoryBody.
  ///
  /// In pt, this message translates to:
  /// **'Remove todos os registros do histórico pessoal deste dispositivo.'**
  String get clearHistoryBody;

  /// No description provided for @clearHistoryTitle.
  ///
  /// In pt, this message translates to:
  /// **'Limpar o histórico?'**
  String get clearHistoryTitle;

  /// No description provided for @clientName.
  ///
  /// In pt, this message translates to:
  /// **'Nome do cliente'**
  String get clientName;

  /// No description provided for @clientNameHelp.
  ///
  /// In pt, this message translates to:
  /// **'Enviado ao servidor no handshake; não use o nome da máquina nem o seu.'**
  String get clientNameHelp;

  /// No description provided for @clipboard.
  ///
  /// In pt, this message translates to:
  /// **'Área de transferência'**
  String get clipboard;

  /// No description provided for @clipboardDirections.
  ///
  /// In pt, this message translates to:
  /// **'{direction, select, both{Copiar e colar nos dois sentidos.} to_host{Só deste computador para o remoto.} from_host{Só do computador remoto para este.} other{Bloqueada pela política ou sem suporte neste motor.}}'**
  String clipboardDirections(String direction);

  /// No description provided for @clipboardFromHost.
  ///
  /// In pt, this message translates to:
  /// **'Copiar do computador remoto para este'**
  String get clipboardFromHost;

  /// No description provided for @clipboardPolicyNote.
  ///
  /// In pt, this message translates to:
  /// **'A política pode restringir as direções permitidas.'**
  String get clipboardPolicyNote;

  /// No description provided for @clipboardToHost.
  ///
  /// In pt, this message translates to:
  /// **'Copiar deste computador para o remoto'**
  String get clipboardToHost;

  /// No description provided for @clipboardTooLarge.
  ///
  /// In pt, this message translates to:
  /// **'O texto copiado passa de 4 MB e não foi enviado ao computador remoto.'**
  String get clipboardTooLarge;

  /// No description provided for @close.
  ///
  /// In pt, this message translates to:
  /// **'Fechar'**
  String get close;

  /// No description provided for @closeWithSessionsAction.
  ///
  /// In pt, this message translates to:
  /// **'Desconectar e fechar'**
  String get closeWithSessionsAction;

  /// No description provided for @closeWithSessionsBody.
  ///
  /// In pt, this message translates to:
  /// **'{count, plural, =1{Há 1 conexão aberta.} other{Há {count} conexões abertas.}} Fechar a janela desconecta e deixa o EveryDesk na bandeja.'**
  String closeWithSessionsBody(int count);

  /// No description provided for @closeWithSessionsTitle.
  ///
  /// In pt, this message translates to:
  /// **'Fechar a janela?'**
  String get closeWithSessionsTitle;

  /// No description provided for @connect.
  ///
  /// In pt, this message translates to:
  /// **'Conectar'**
  String get connect;

  /// No description provided for @connectFailed.
  ///
  /// In pt, this message translates to:
  /// **'Falha ao conectar'**
  String get connectFailed;

  /// No description provided for @connecting.
  ///
  /// In pt, this message translates to:
  /// **'Conectando'**
  String get connecting;

  /// No description provided for @connectingTo.
  ///
  /// In pt, this message translates to:
  /// **'Conectando a {name}'**
  String connectingTo(String name);

  /// No description provided for @connectionPhase.
  ///
  /// In pt, this message translates to:
  /// **'{phase, select, connecting{Conectando…} connected{Conectada} reconnecting{Reconectando…} failed{Falhou} closed{Encerrada} other{{phase}}}'**
  String connectionPhase(String phase);

  /// No description provided for @continueAction.
  ///
  /// In pt, this message translates to:
  /// **'Continuar'**
  String get continueAction;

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

  /// No description provided for @cpDeviceName.
  ///
  /// In pt, this message translates to:
  /// **'Nome deste dispositivo (opcional)'**
  String get cpDeviceName;

  /// No description provided for @cpDeviceNameHelp.
  ///
  /// In pt, this message translates to:
  /// **'Aparece para o administrador; evite dados pessoais.'**
  String get cpDeviceNameHelp;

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

  /// No description provided for @cpEnrollIntro.
  ///
  /// In pt, this message translates to:
  /// **'Para acessar computadores da empresa, registre este dispositivo com o token de uso único fornecido pelo administrador. A chave do dispositivo nasce aqui e fica no cofre do sistema.'**
  String get cpEnrollIntro;

  /// No description provided for @cpErrorKind.
  ///
  /// In pt, this message translates to:
  /// **'{kind, select, login_required{Entre no Control Plane para continuar.} login_expired{O código de login expirou; comece de novo.} login_denied{O provedor de identidade recusou o login.} no_native_client{O Control Plane não publica cliente para o app; fale com o administrador.} not_enrolled{Este dispositivo ainda não foi registrado no Control Plane.} insecure_url{O endereço do Control Plane precisa usar https.} refused{O Control Plane recusou o pedido.} network{Sem resposta do Control Plane; verifique a rede.} protocol{Resposta inesperada do Control Plane.} missing_pin{O Control Plane não informou o certificado do host; a conexão foi recusada.} vault{Cofre do sistema indisponível.} other{{kind}}}'**
  String cpErrorKind(String kind);

  /// No description provided for @cpHostsTitle.
  ///
  /// In pt, this message translates to:
  /// **'Computadores da empresa'**
  String get cpHostsTitle;

  /// No description provided for @cpHostUnavailable.
  ///
  /// In pt, this message translates to:
  /// **'Nenhum acesso disponível agora. O administrador vê o motivo no console, na página do host.'**
  String get cpHostUnavailable;

  /// No description provided for @cpLoggedIn.
  ///
  /// In pt, this message translates to:
  /// **'Sessão iniciada. Os computadores liberados para você aparecem em Acessar.'**
  String get cpLoggedIn;

  /// No description provided for @cpLoggedOut.
  ///
  /// In pt, this message translates to:
  /// **'Sessão do Control Plane encerrada neste dispositivo.'**
  String get cpLoggedOut;

  /// No description provided for @cpLoginAction.
  ///
  /// In pt, this message translates to:
  /// **'Entrar'**
  String get cpLoginAction;

  /// No description provided for @cpLoginCodeLabel.
  ///
  /// In pt, this message translates to:
  /// **'Código de verificação'**
  String get cpLoginCodeLabel;

  /// No description provided for @cpLoginNeeded.
  ///
  /// In pt, this message translates to:
  /// **'Entre no Control Plane para ver os computadores liberados para você.'**
  String get cpLoginNeeded;

  /// No description provided for @cpLoginStep1.
  ///
  /// In pt, this message translates to:
  /// **'1. Abra este endereço em qualquer navegador:'**
  String get cpLoginStep1;

  /// No description provided for @cpLoginStep2.
  ///
  /// In pt, this message translates to:
  /// **'2. Quando o navegador pedir, digite este código e faça o login da empresa (com MFA):'**
  String get cpLoginStep2;

  /// No description provided for @cpLoginTitle.
  ///
  /// In pt, this message translates to:
  /// **'Entrar no Control Plane'**
  String get cpLoginTitle;

  /// No description provided for @cpLoginWaiting.
  ///
  /// In pt, this message translates to:
  /// **'Aguardando a confirmação no navegador...'**
  String get cpLoginWaiting;

  /// No description provided for @cpLogout.
  ///
  /// In pt, this message translates to:
  /// **'Sair do Control Plane'**
  String get cpLogout;

  /// No description provided for @cpNoHosts.
  ///
  /// In pt, this message translates to:
  /// **'Nenhum computador liberado para você.'**
  String get cpNoHosts;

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

  /// No description provided for @cpUrlHelp.
  ///
  /// In pt, this message translates to:
  /// **'https://cp.empresa.exemplo'**
  String get cpUrlHelp;

  /// No description provided for @credentialFor.
  ///
  /// In pt, this message translates to:
  /// **'Credencial para {name}. A senha não é exibida nem registrada.'**
  String credentialFor(String name);

  /// No description provided for @credentialsForgotten.
  ///
  /// In pt, this message translates to:
  /// **'Credencial removida do cofre.'**
  String get credentialsForgotten;

  /// No description provided for @delete.
  ///
  /// In pt, this message translates to:
  /// **'Excluir'**
  String get delete;

  /// No description provided for @deleteProfileBody.
  ///
  /// In pt, this message translates to:
  /// **'Excluir \"{name}\" e as credenciais guardadas no cofre?'**
  String deleteProfileBody(String name);

  /// No description provided for @deleteProfileTitle.
  ///
  /// In pt, this message translates to:
  /// **'Excluir conexão'**
  String get deleteProfileTitle;

  /// No description provided for @disconnect.
  ///
  /// In pt, this message translates to:
  /// **'Desconectar'**
  String get disconnect;

  /// No description provided for @disconnectBody.
  ///
  /// In pt, this message translates to:
  /// **'A sessão remota continua protegida no host: a tela física segue bloqueada.'**
  String get disconnectBody;

  /// No description provided for @disconnectTitle.
  ///
  /// In pt, this message translates to:
  /// **'Desconectar?'**
  String get disconnectTitle;

  /// No description provided for @doNotTrust.
  ///
  /// In pt, this message translates to:
  /// **'Não confiar'**
  String get doNotTrust;

  /// No description provided for @dynamicResolution.
  ///
  /// In pt, this message translates to:
  /// **'Ajustar resolução ao tamanho da janela'**
  String get dynamicResolution;

  /// No description provided for @edit.
  ///
  /// In pt, this message translates to:
  /// **'Editar'**
  String get edit;

  /// No description provided for @editConnection.
  ///
  /// In pt, this message translates to:
  /// **'Editar conexão'**
  String get editConnection;

  /// No description provided for @emptyProfilesBody.
  ///
  /// In pt, this message translates to:
  /// **'Cadastre o primeiro computador para acessar a sua sessão de qualquer lugar.'**
  String get emptyProfilesBody;

  /// No description provided for @emptyProfilesTitle.
  ///
  /// In pt, this message translates to:
  /// **'Nenhuma conexão cadastrada'**
  String get emptyProfilesTitle;

  /// No description provided for @engineInfo.
  ///
  /// In pt, this message translates to:
  /// **'Motor RDP: {engine}'**
  String engineInfo(String engine);

  /// No description provided for @errorUnknown.
  ///
  /// In pt, this message translates to:
  /// **'Erro desconhecido.'**
  String get errorUnknown;

  /// No description provided for @exitFullscreen.
  ///
  /// In pt, this message translates to:
  /// **'Sair da tela cheia'**
  String get exitFullscreen;

  /// No description provided for @exportProfile.
  ///
  /// In pt, this message translates to:
  /// **'Copiar perfil (JSON)'**
  String get exportProfile;

  /// No description provided for @fieldRequired.
  ///
  /// In pt, this message translates to:
  /// **'Campo obrigatório'**
  String get fieldRequired;

  /// No description provided for @fileReadFailed.
  ///
  /// In pt, this message translates to:
  /// **'Não foi possível ler o arquivo: {detail}'**
  String fileReadFailed(String detail);

  /// No description provided for @fileReceived.
  ///
  /// In pt, this message translates to:
  /// **'Arquivo recebido do computador remoto: {bytes} bytes, na pasta de troca.'**
  String fileReceived(int bytes);

  /// No description provided for @fileRefused.
  ///
  /// In pt, this message translates to:
  /// **'Arquivo recusado: {reason}.'**
  String fileRefused(String reason);

  /// No description provided for @fileRemoved.
  ///
  /// In pt, this message translates to:
  /// **'Arquivo do computador remoto removido da pasta de troca: {reason}.'**
  String fileRemoved(String reason);

  /// No description provided for @fileSent.
  ///
  /// In pt, this message translates to:
  /// **'Arquivo enviado: {bytes} bytes, SHA-256 {sha}. Ele está na unidade “EveryDesk” do computador remoto.'**
  String fileSent(int bytes, String sha);

  /// No description provided for @filesOff.
  ///
  /// In pt, this message translates to:
  /// **'Transferência de arquivos desligada nesta sessão. No perfil pessoal, ligue em Configurações; precisa do motor FreeRDP.'**
  String get filesOff;

  /// No description provided for @filesReceiveOnly.
  ///
  /// In pt, this message translates to:
  /// **'Envio desligado pela política: só chegam arquivos do computador remoto.'**
  String get filesReceiveOnly;

  /// No description provided for @fileTransferCorporate.
  ///
  /// In pt, this message translates to:
  /// **'No perfil corporativo a transferência de arquivos fica desligada.'**
  String get fileTransferCorporate;

  /// No description provided for @fileTransferHelp.
  ///
  /// In pt, this message translates to:
  /// **'Cada sessão ganha uma pasta de troca, que aparece no computador remoto como a unidade “EveryDesk” (só com o motor FreeRDP). Sua pasta pessoal nunca é compartilhada. Vale a partir da próxima conexão.'**
  String get fileTransferHelp;

  /// No description provided for @fingerprintInvalid.
  ///
  /// In pt, this message translates to:
  /// **'A impressão SHA-256 deve ter 64 dígitos hexadecimais.'**
  String get fingerprintInvalid;

  /// No description provided for @fingerprintSha256.
  ///
  /// In pt, this message translates to:
  /// **'Impressão SHA-256'**
  String get fingerprintSha256;

  /// No description provided for @forgetGatewayPassword.
  ///
  /// In pt, this message translates to:
  /// **'Esquecer senha do gateway'**
  String get forgetGatewayPassword;

  /// No description provided for @forgetHostPassword.
  ///
  /// In pt, this message translates to:
  /// **'Esquecer senha do computador remoto'**
  String get forgetHostPassword;

  /// No description provided for @fullscreen.
  ///
  /// In pt, this message translates to:
  /// **'Tela cheia'**
  String get fullscreen;

  /// No description provided for @gatewayAccount.
  ///
  /// In pt, this message translates to:
  /// **'Conta do gateway'**
  String get gatewayAccount;

  /// No description provided for @gatewayAccountHelp.
  ///
  /// In pt, this message translates to:
  /// **'Identidade separada da conta do computador remoto.'**
  String get gatewayAccountHelp;

  /// No description provided for @gatewayAccountTitle.
  ///
  /// In pt, this message translates to:
  /// **'Conta do gateway'**
  String get gatewayAccountTitle;

  /// No description provided for @gatewayHost.
  ///
  /// In pt, this message translates to:
  /// **'Endereço do RD Gateway'**
  String get gatewayHost;

  /// No description provided for @gatewayReuse.
  ///
  /// In pt, this message translates to:
  /// **'Usar a mesma conta do computador remoto'**
  String get gatewayReuse;

  /// No description provided for @gatewayReuseHelp.
  ///
  /// In pt, this message translates to:
  /// **'Só quando o gateway e o host confiam no mesmo domínio.'**
  String get gatewayReuseHelp;

  /// No description provided for @gatewayTransport.
  ///
  /// In pt, this message translates to:
  /// **'Transporte do gateway'**
  String get gatewayTransport;

  /// No description provided for @gatewayTransportName.
  ///
  /// In pt, this message translates to:
  /// **'{t, select, auto{Automático} http{HTTP} websocket{WebSocket} other{{t}}}'**
  String gatewayTransportName(String t);

  /// No description provided for @height.
  ///
  /// In pt, this message translates to:
  /// **'Altura'**
  String get height;

  /// No description provided for @hidePanel.
  ///
  /// In pt, this message translates to:
  /// **'Ocultar painel'**
  String get hidePanel;

  /// No description provided for @hidePassword.
  ///
  /// In pt, this message translates to:
  /// **'Ocultar senha'**
  String get hidePassword;

  /// No description provided for @historyEmpty.
  ///
  /// In pt, this message translates to:
  /// **'Nenhum registro ainda.'**
  String get historyEmpty;

  /// No description provided for @historyEvent.
  ///
  /// In pt, this message translates to:
  /// **'{event, select, connect_requested{Conexão solicitada} session_established{Sessão estabelecida} session_ended{Sessão encerrada} stage_failed{Falha na conexão} certificate_pinned{Certificado fixado} certificate_rejected{Certificado recusado} reconnect_gave_up{Reconexão abandonada} vault_unavailable{Cofre indisponível} session_expired{Sessão expirada} session_idle{Sessão encerrada por inatividade} file_sent{Arquivo enviado} file_received{Arquivo recebido} file_refused{Arquivo recusado} other{{event}}}'**
  String historyEvent(String event);

  /// No description provided for @historyRetentionNote.
  ///
  /// In pt, this message translates to:
  /// **'O histórico fica só neste dispositivo, sem senhas nem conteúdo de tela, e é apagado após 90 dias.'**
  String get historyRetentionNote;

  /// No description provided for @historyTitle.
  ///
  /// In pt, this message translates to:
  /// **'Histórico'**
  String get historyTitle;

  /// No description provided for @hostAccount.
  ///
  /// In pt, this message translates to:
  /// **'Conta do computador remoto'**
  String get hostAccount;

  /// No description provided for @hostAccountHelp.
  ///
  /// In pt, this message translates to:
  /// **'usuario, DOMINIO\\usuario ou usuario@dominio'**
  String get hostAccountHelp;

  /// No description provided for @hostAccountTitle.
  ///
  /// In pt, this message translates to:
  /// **'Conta do computador remoto'**
  String get hostAccountTitle;

  /// No description provided for @hostAddress.
  ///
  /// In pt, this message translates to:
  /// **'Endereço (nome ou IP)'**
  String get hostAddress;

  /// No description provided for @hostAddressHelp.
  ///
  /// In pt, this message translates to:
  /// **'Use o FQDN que consta no certificado do host.'**
  String get hostAddressHelp;

  /// No description provided for @hostKind.
  ///
  /// In pt, this message translates to:
  /// **'Tipo de computador'**
  String get hostKind;

  /// No description provided for @hostKindLinux.
  ///
  /// In pt, this message translates to:
  /// **'Linux com EveryDesk Agent'**
  String get hostKindLinux;

  /// No description provided for @hostKindOther.
  ///
  /// In pt, this message translates to:
  /// **'Windows ou outro'**
  String get hostKindOther;

  /// No description provided for @identityDomainUser.
  ///
  /// In pt, this message translates to:
  /// **'Domínio {domain}, usuário {user}'**
  String identityDomainUser(String domain, String user);

  /// No description provided for @identityUserOnly.
  ///
  /// In pt, this message translates to:
  /// **'Usuário {user}, sem domínio'**
  String identityUserOnly(String user);

  /// No description provided for @importEmptyClipboard.
  ///
  /// In pt, this message translates to:
  /// **'A área de transferência não tem um perfil.'**
  String get importEmptyClipboard;

  /// No description provided for @importFailed.
  ///
  /// In pt, this message translates to:
  /// **'Falha ao importar'**
  String get importFailed;

  /// No description provided for @importProfile.
  ///
  /// In pt, this message translates to:
  /// **'Importar perfil da área de transferência'**
  String get importProfile;

  /// No description provided for @internalNetworks.
  ///
  /// In pt, this message translates to:
  /// **'Redes internas'**
  String get internalNetworks;

  /// No description provided for @internalNetworksHelp.
  ///
  /// In pt, this message translates to:
  /// **'CIDRs em que a rota \"gateway só fora da rede interna\" não usa o gateway, um por linha.'**
  String get internalNetworksHelp;

  /// No description provided for @keyWin.
  ///
  /// In pt, this message translates to:
  /// **'Win/Super'**
  String get keyWin;

  /// No description provided for @language.
  ///
  /// In pt, this message translates to:
  /// **'Idioma'**
  String get language;

  /// No description provided for @languageName.
  ///
  /// In pt, this message translates to:
  /// **'{lang, select, system{Do sistema} pt{Português (Brasil)} en{English} es{Español} other{{lang}}}'**
  String languageName(String lang);

  /// No description provided for @limitingFactor.
  ///
  /// In pt, this message translates to:
  /// **'{f, select, none{nenhum} network{rede} server{servidor} local_decode{decodificação local} other{{f}}}'**
  String limitingFactor(String f);

  /// No description provided for @loading.
  ///
  /// In pt, this message translates to:
  /// **'Carregando'**
  String get loading;

  /// No description provided for @metricBitrate.
  ///
  /// In pt, this message translates to:
  /// **'Taxa'**
  String get metricBitrate;

  /// No description provided for @metricCodec.
  ///
  /// In pt, this message translates to:
  /// **'Codec'**
  String get metricCodec;

  /// No description provided for @metricDecode.
  ///
  /// In pt, this message translates to:
  /// **'Decodificação'**
  String get metricDecode;

  /// No description provided for @metricFps.
  ///
  /// In pt, this message translates to:
  /// **'Quadros/s'**
  String get metricFps;

  /// No description provided for @metricLimiting.
  ///
  /// In pt, this message translates to:
  /// **'Fator limitante'**
  String get metricLimiting;

  /// No description provided for @metricRtt.
  ///
  /// In pt, this message translates to:
  /// **'Latência (RTT)'**
  String get metricRtt;

  /// No description provided for @metricsPending.
  ///
  /// In pt, this message translates to:
  /// **'Aguardando medições...'**
  String get metricsPending;

  /// No description provided for @microphone.
  ///
  /// In pt, this message translates to:
  /// **'Microfone'**
  String get microphone;

  /// No description provided for @microphoneHelp.
  ///
  /// In pt, this message translates to:
  /// **'Envia o microfone deste aparelho; o do computador remoto nunca é aberto.'**
  String get microphoneHelp;

  /// No description provided for @microphoneInUse.
  ///
  /// In pt, this message translates to:
  /// **'Microfone em uso pelo computador remoto'**
  String get microphoneInUse;

  /// No description provided for @microphoneSourceHint.
  ///
  /// In pt, this message translates to:
  /// **'Em computador com o EveryDesk, escolha no programa a entrada “EveryDesk (microfone do acesso remoto)”.'**
  String get microphoneSourceHint;

  /// No description provided for @microphoneState.
  ///
  /// In pt, this message translates to:
  /// **'{state, select, not_requested{Desligado. Ligar refaz a conexão e vale também para as próximas} negotiating{Pronto: só abre quando um programa do computador remoto gravar} negotiated{Em uso pelo computador remoto} muted{Mudo: o computador remoto recebe silêncio} refused_by_server{Recusado pelo servidor} blocked_by_policy{Bloqueado pela política} no_os_permission{Sem permissão: libere o microfone do EveryDesk nos ajustes do sistema} unsupported_by_engine{Não disponível nesta plataforma} failed{Não abriu; o app segue tentando} closed{Encerrado} other{{state}}}'**
  String microphoneState(String state);

  /// No description provided for @camera.
  ///
  /// In pt, this message translates to:
  /// **'Câmera'**
  String get camera;

  /// No description provided for @cameraHelp.
  ///
  /// In pt, this message translates to:
  /// **'Programas no computador remoto (navegador, OBS) podem usar a câmera deste computador durante o acesso; ela só liga quando um deles pede, e o host também precisa permitir.'**
  String get cameraHelp;

  /// No description provided for @cameraUnsupported.
  ///
  /// In pt, this message translates to:
  /// **'Esta versão do EveryDesk ainda não leva a câmera ao computador remoto.'**
  String get cameraUnsupported;

  /// No description provided for @cameraDevice.
  ///
  /// In pt, this message translates to:
  /// **'Câmera usada'**
  String get cameraDevice;

  /// No description provided for @cameraAutomatic.
  ///
  /// In pt, this message translates to:
  /// **'A primeira disponível'**
  String get cameraAutomatic;

  /// No description provided for @cameraMissing.
  ///
  /// In pt, this message translates to:
  /// **'Câmera escolhida (não encontrada agora)'**
  String get cameraMissing;

  /// No description provided for @minutes.
  ///
  /// In pt, this message translates to:
  /// **'{count} min'**
  String minutes(int count);

  /// No description provided for @modeName.
  ///
  /// In pt, this message translates to:
  /// **'{mode, select, AUTO{Automático} PRIVATE_EXISTING{Minha sessão, privada (recomendado)} SHARED_ASSISTANCE{Minha sessão, compartilhada com a tela física} REMOTE_LOGIN{Novo login (sessão separada)} VIRTUAL_HEADLESS{Sessão virtual sem monitor (separada)} SHADOW{Observar sessão} other{{mode}}}'**
  String modeName(String mode);

  /// No description provided for @moreActions.
  ///
  /// In pt, this message translates to:
  /// **'Mais ações'**
  String get moreActions;

  /// No description provided for @multimonitor.
  ///
  /// In pt, this message translates to:
  /// **'Usar todos os monitores'**
  String get multimonitor;

  /// No description provided for @muteMic.
  ///
  /// In pt, this message translates to:
  /// **'Silenciar microfone'**
  String get muteMic;

  /// No description provided for @navAccess.
  ///
  /// In pt, this message translates to:
  /// **'Acessar'**
  String get navAccess;

  /// No description provided for @navThisComputer.
  ///
  /// In pt, this message translates to:
  /// **'Este computador'**
  String get navThisComputer;

  /// No description provided for @networkProfile.
  ///
  /// In pt, this message translates to:
  /// **'Perfil de rede'**
  String get networkProfile;

  /// No description provided for @networkProfileName.
  ///
  /// In pt, this message translates to:
  /// **'{p, select, auto{Automático} crisp_text{Texto nítido} data_saver{Economia de dados} smooth_video{Vídeo fluido} low_latency{Baixa latência} other{{p}}}'**
  String networkProfileName(String p);

  /// No description provided for @newConnection.
  ///
  /// In pt, this message translates to:
  /// **'Nova conexão'**
  String get newConnection;

  /// No description provided for @notifyFailClosedBody.
  ///
  /// In pt, this message translates to:
  /// **'A sessão foi bloqueada por segurança porque a privacidade não pôde ser confirmada.'**
  String get notifyFailClosedBody;

  /// No description provided for @notifyPrivateBody.
  ///
  /// In pt, this message translates to:
  /// **'Monitores físicos protegidos; a entrada local não controla esta sessão.'**
  String get notifyPrivateBody;

  /// No description provided for @notifySharedBody.
  ///
  /// In pt, this message translates to:
  /// **'Pessoas diante do computador podem ver esta sessão. Para revogar, use o ícone do EveryDesk na bandeja.'**
  String get notifySharedBody;

  /// No description provided for @offline.
  ///
  /// In pt, this message translates to:
  /// **'Offline'**
  String get offline;

  /// No description provided for @online.
  ///
  /// In pt, this message translates to:
  /// **'Online'**
  String get online;

  /// No description provided for @openFolder.
  ///
  /// In pt, this message translates to:
  /// **'Abrir pasta'**
  String get openFolder;

  /// No description provided for @openFolderFailed.
  ///
  /// In pt, this message translates to:
  /// **'Não foi possível abrir o gerenciador de arquivos. Pasta: {path}'**
  String openFolderFailed(String path);

  /// No description provided for @openSession.
  ///
  /// In pt, this message translates to:
  /// **'Abrir'**
  String get openSession;

  /// No description provided for @panelAudio.
  ///
  /// In pt, this message translates to:
  /// **'Áudio e câmera'**
  String get panelAudio;

  /// No description provided for @panelClipboard.
  ///
  /// In pt, this message translates to:
  /// **'Arquivos e área de transferência'**
  String get panelClipboard;

  /// No description provided for @panelConnection.
  ///
  /// In pt, this message translates to:
  /// **'Conexão'**
  String get panelConnection;

  /// No description provided for @panelKeyboard.
  ///
  /// In pt, this message translates to:
  /// **'Teclado'**
  String get panelKeyboard;

  /// No description provided for @panelPrivacy.
  ///
  /// In pt, this message translates to:
  /// **'Privacidade'**
  String get panelPrivacy;

  /// No description provided for @password.
  ///
  /// In pt, this message translates to:
  /// **'Senha'**
  String get password;

  /// No description provided for @passwordInVaultNote.
  ///
  /// In pt, this message translates to:
  /// **'Senhas nunca ficam no perfil: são pedidas na conexão e, se você permitir, guardadas no cofre do sistema.'**
  String get passwordInVaultNote;

  /// No description provided for @pin.
  ///
  /// In pt, this message translates to:
  /// **'Fixar'**
  String get pin;

  /// No description provided for @pinCompareWarning.
  ///
  /// In pt, this message translates to:
  /// **'Compare a impressão com a exibida no host (everydeskctl status) por outro canal antes de confiar.'**
  String get pinCompareWarning;

  /// No description provided for @pinExplanation.
  ///
  /// In pt, this message translates to:
  /// **'O certificado de {server} não é confiável pelas CAs deste computador. Se você confirmar, ele fica fixado e qualquer troca futura será bloqueada.'**
  String pinExplanation(String server);

  /// No description provided for @pinGatewayTitle.
  ///
  /// In pt, this message translates to:
  /// **'Confiar no certificado do gateway?'**
  String get pinGatewayTitle;

  /// No description provided for @pinHostTitle.
  ///
  /// In pt, this message translates to:
  /// **'Confiar no certificado do computador remoto?'**
  String get pinHostTitle;

  /// No description provided for @pinManualBody.
  ///
  /// In pt, this message translates to:
  /// **'Cole a impressão SHA-256 conferida fora de banda.'**
  String get pinManualBody;

  /// No description provided for @pinManualTitle.
  ///
  /// In pt, this message translates to:
  /// **'Fixar impressão manualmente'**
  String get pinManualTitle;

  /// No description provided for @policyDowngradeBody.
  ///
  /// In pt, this message translates to:
  /// **'O perfil pessoal permite fixar certificados não confiáveis e relaxa restrições de cópia. Use só fora da gestão corporativa.'**
  String get policyDowngradeBody;

  /// No description provided for @policyDowngradeTitle.
  ///
  /// In pt, this message translates to:
  /// **'Trocar para o perfil pessoal?'**
  String get policyDowngradeTitle;

  /// No description provided for @policyName.
  ///
  /// In pt, this message translates to:
  /// **'{p, select, personal{Pessoal} corporate{Corporativo} other{{p}}}'**
  String policyName(String p);

  /// No description provided for @policyProfile.
  ///
  /// In pt, this message translates to:
  /// **'Perfil de política'**
  String get policyProfile;

  /// No description provided for @policyProfileHelp.
  ///
  /// In pt, this message translates to:
  /// **'Corporativo: sem fixação manual nem confiança no primeiro acesso.'**
  String get policyProfileHelp;

  /// No description provided for @port.
  ///
  /// In pt, this message translates to:
  /// **'Porta'**
  String get port;

  /// No description provided for @portInvalid.
  ///
  /// In pt, this message translates to:
  /// **'Porta entre 1 e 65535'**
  String get portInvalid;

  /// No description provided for @privacyFromHost.
  ///
  /// In pt, this message translates to:
  /// **'Estado informado pelo host ao Control Plane.'**
  String get privacyFromHost;

  /// No description provided for @privacyKeptWhileReconnecting.
  ///
  /// In pt, this message translates to:
  /// **'A tela física do host continua protegida durante a reconexão.'**
  String get privacyKeptWhileReconnecting;

  /// No description provided for @privacyStateName.
  ///
  /// In pt, this message translates to:
  /// **'{state, select, LOCAL_ONLY{Só local: nenhuma sessão remota} PREPARING{Preparando a proteção da tela física} PRIVATE_ACTIVE{Privado: a tela física do host está protegida} SHARED_EXPLICIT{Compartilhado: a tela física mostra a sessão} LOCKED_DISCONNECTED{Desconectado com a sessão bloqueada} LOCAL_RECLAIM{O titular está retomando no computador} UNSUPPORTED{Modo privado não suportado neste host} ERROR_FAIL_CLOSED{Proteção falhou: o host bloqueou a sessão por segurança} other{{state}}}'**
  String privacyStateName(String state);

  /// No description provided for @privacyStateUnknown.
  ///
  /// In pt, this message translates to:
  /// **'Aguardando o estado informado pelo host'**
  String get privacyStateUnknown;

  /// No description provided for @profileExported.
  ///
  /// In pt, this message translates to:
  /// **'Perfil copiado para a área de transferência (sem senhas).'**
  String get profileExported;

  /// No description provided for @profileImported.
  ///
  /// In pt, this message translates to:
  /// **'Perfil importado.'**
  String get profileImported;

  /// No description provided for @profileName.
  ///
  /// In pt, this message translates to:
  /// **'Nome da conexão'**
  String get profileName;

  /// No description provided for @profileRemoved.
  ///
  /// In pt, this message translates to:
  /// **'Perfil removido'**
  String get profileRemoved;

  /// No description provided for @profilesLoadFailed.
  ///
  /// In pt, this message translates to:
  /// **'Não foi possível carregar as conexões.'**
  String get profilesLoadFailed;

  /// No description provided for @quitAction.
  ///
  /// In pt, this message translates to:
  /// **'Encerrar'**
  String get quitAction;

  /// No description provided for @quitAgentKept.
  ///
  /// In pt, this message translates to:
  /// **'O EveryDesk foi encerrado, mas o agente continua em execução: a senha de administrador não foi informada.'**
  String get quitAgentKept;

  /// No description provided for @quitBody.
  ///
  /// In pt, this message translates to:
  /// **'O app fecha e o serviço para: o servidor de acesso desta sessão e o agente do EveryDesk. Este computador deixa de aceitar acesso remoto até o serviço ser iniciado de novo pelo app, ou até o computador reiniciar. Parar o agente pede a senha de administrador.'**
  String get quitBody;

  /// No description provided for @quitTitle.
  ///
  /// In pt, this message translates to:
  /// **'Encerrar o EveryDesk?'**
  String get quitTitle;

  /// No description provided for @reconnect.
  ///
  /// In pt, this message translates to:
  /// **'Reconectar'**
  String get reconnect;

  /// No description provided for @reconnectingAttempt.
  ///
  /// In pt, this message translates to:
  /// **'Reconectando (tentativa {attempt})...'**
  String reconnectingAttempt(int attempt);

  /// No description provided for @refresh.
  ///
  /// In pt, this message translates to:
  /// **'Atualizar'**
  String get refresh;

  /// No description provided for @releaseKey.
  ///
  /// In pt, this message translates to:
  /// **'Tecla para liberar a captura'**
  String get releaseKey;

  /// No description provided for @releaseKeyHint.
  ///
  /// In pt, this message translates to:
  /// **'{key, select, rightCtrl{Ctrl direito alterna a captura.} ctrlAltHome{Ctrl+Alt+Home alterna a captura.} other{{key}}}'**
  String releaseKeyHint(String key);

  /// No description provided for @releaseKeyName.
  ///
  /// In pt, this message translates to:
  /// **'{key, select, rightCtrl{Ctrl direito} ctrlAltHome{Ctrl+Alt+Home} other{{key}}}'**
  String releaseKeyName(String key);

  /// No description provided for @remediation.
  ///
  /// In pt, this message translates to:
  /// **'Como resolver'**
  String get remediation;

  /// No description provided for @rememberInVault.
  ///
  /// In pt, this message translates to:
  /// **'Guardar no cofre do sistema'**
  String get rememberInVault;

  /// No description provided for @remoteAudio.
  ///
  /// In pt, this message translates to:
  /// **'Áudio do computador remoto'**
  String get remoteAudio;

  /// No description provided for @remoteScreenLabel.
  ///
  /// In pt, this message translates to:
  /// **'Tela remota de {name}'**
  String remoteScreenLabel(String name);

  /// No description provided for @retry.
  ///
  /// In pt, this message translates to:
  /// **'Tentar novamente'**
  String get retry;

  /// No description provided for @routeLabel.
  ///
  /// In pt, this message translates to:
  /// **'{route, select, direct{Conexão direta} via_gateway{Via RD Gateway} other{{route}}}'**
  String routeLabel(String route);

  /// No description provided for @routeName.
  ///
  /// In pt, this message translates to:
  /// **'{route, select, gateway_always{Sempre pelo gateway} external_only{Gateway só fora da rede interna} never{Nunca} other{{route}}}'**
  String routeName(String route);

  /// No description provided for @routePreference.
  ///
  /// In pt, this message translates to:
  /// **'Quando usar o gateway'**
  String get routePreference;

  /// No description provided for @save.
  ///
  /// In pt, this message translates to:
  /// **'Salvar'**
  String get save;

  /// No description provided for @scale.
  ///
  /// In pt, this message translates to:
  /// **'Escala'**
  String get scale;

  /// No description provided for @scrollSpeed.
  ///
  /// In pt, this message translates to:
  /// **'Sensibilidade da rolagem'**
  String get scrollSpeed;

  /// No description provided for @scrollSpeedHelp.
  ///
  /// In pt, this message translates to:
  /// **'Quanto a janela do computador remoto rola ao arrastar dois dedos na sessão. Em 1×, ela anda mais ou menos o mesmo que os dedos.'**
  String get scrollSpeedHelp;

  /// No description provided for @scrollSpeedValue.
  ///
  /// In pt, this message translates to:
  /// **'{speed}×'**
  String scrollSpeedValue(double speed);

  /// No description provided for @searchConnections.
  ///
  /// In pt, this message translates to:
  /// **'Buscar conexões'**
  String get searchConnections;

  /// No description provided for @sectionAbout.
  ///
  /// In pt, this message translates to:
  /// **'Sobre'**
  String get sectionAbout;

  /// No description provided for @sectionAppearance.
  ///
  /// In pt, this message translates to:
  /// **'Aparência'**
  String get sectionAppearance;

  /// No description provided for @sectionAudio.
  ///
  /// In pt, this message translates to:
  /// **'Áudio e câmera'**
  String get sectionAudio;

  /// No description provided for @sectionCertificate.
  ///
  /// In pt, this message translates to:
  /// **'Certificado do host'**
  String get sectionCertificate;

  /// No description provided for @sectionClipboard.
  ///
  /// In pt, this message translates to:
  /// **'Área de transferência'**
  String get sectionClipboard;

  /// No description provided for @sectionControlPlane.
  ///
  /// In pt, this message translates to:
  /// **'Control Plane (empresa)'**
  String get sectionControlPlane;

  /// No description provided for @sectionDestination.
  ///
  /// In pt, this message translates to:
  /// **'Destino'**
  String get sectionDestination;

  /// No description provided for @sectionFileTransfer.
  ///
  /// In pt, this message translates to:
  /// **'Transferência de arquivos'**
  String get sectionFileTransfer;

  /// No description provided for @sectionGateway.
  ///
  /// In pt, this message translates to:
  /// **'RD Gateway'**
  String get sectionGateway;

  /// No description provided for @sectionIdentity.
  ///
  /// In pt, this message translates to:
  /// **'Identidade no computador remoto'**
  String get sectionIdentity;

  /// No description provided for @sectionPerformance.
  ///
  /// In pt, this message translates to:
  /// **'Desempenho'**
  String get sectionPerformance;

  /// No description provided for @sectionPrivacy.
  ///
  /// In pt, this message translates to:
  /// **'Privacidade'**
  String get sectionPrivacy;

  /// No description provided for @sectionQuality.
  ///
  /// In pt, this message translates to:
  /// **'Qualidade e tela'**
  String get sectionQuality;

  /// No description provided for @sectionTouch.
  ///
  /// In pt, this message translates to:
  /// **'Toque'**
  String get sectionTouch;

  /// No description provided for @sendFile.
  ///
  /// In pt, this message translates to:
  /// **'Enviar ao computador remoto'**
  String get sendFile;

  /// No description provided for @sendFileHelp.
  ///
  /// In pt, this message translates to:
  /// **'Caminho completo do arquivo neste computador.'**
  String get sendFileHelp;

  /// No description provided for @sendFileLabel.
  ///
  /// In pt, this message translates to:
  /// **'Arquivo para enviar'**
  String get sendFileLabel;

  /// No description provided for @separateAck.
  ///
  /// In pt, this message translates to:
  /// **'Entendo que isto não é a minha sessão existente: abre outra sessão no computador remoto.'**
  String get separateAck;

  /// No description provided for @separateAckRequired.
  ///
  /// In pt, this message translates to:
  /// **'Confirme que entende que o modo escolhido abre uma sessão separada.'**
  String get separateAckRequired;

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
  /// **'Marque os modos que o computador oferece. Com mais de um, o app pergunta qual usar a cada conexão.'**
  String get sessionModesHelp;

  /// No description provided for @chooseModeTitle.
  ///
  /// In pt, this message translates to:
  /// **'Como você quer acessar?'**
  String get chooseModeTitle;

  /// No description provided for @settingsSaved.
  ///
  /// In pt, this message translates to:
  /// **'Configurações salvas.'**
  String get settingsSaved;

  /// No description provided for @settingsTitle.
  ///
  /// In pt, this message translates to:
  /// **'Configurações'**
  String get settingsTitle;

  /// No description provided for @sftpDone.
  ///
  /// In pt, this message translates to:
  /// **'Transferência concluída: {bytes} bytes, SHA-256 {sha}.'**
  String sftpDone(int bytes, String sha);

  /// No description provided for @sftpDownload.
  ///
  /// In pt, this message translates to:
  /// **'Baixar'**
  String get sftpDownload;

  /// No description provided for @sftpList.
  ///
  /// In pt, this message translates to:
  /// **'Listar'**
  String get sftpList;

  /// No description provided for @sftpLocalPath.
  ///
  /// In pt, this message translates to:
  /// **'Arquivo local'**
  String get sftpLocalPath;

  /// No description provided for @sftpLocalPathHelp.
  ///
  /// In pt, this message translates to:
  /// **'Para enviar, o arquivo a mandar; para baixar, o destino (padrão: ~/Downloads).'**
  String get sftpLocalPathHelp;

  /// No description provided for @sftpRemotePath.
  ///
  /// In pt, this message translates to:
  /// **'Pasta remota'**
  String get sftpRemotePath;

  /// No description provided for @sftpTitle.
  ///
  /// In pt, this message translates to:
  /// **'Arquivos (SFTP)'**
  String get sftpTitle;

  /// No description provided for @sftpUpload.
  ///
  /// In pt, this message translates to:
  /// **'Enviar'**
  String get sftpUpload;

  /// No description provided for @shareConfirmNote.
  ///
  /// In pt, this message translates to:
  /// **'A confirmação final é do titular, com senha, na sessão remota.'**
  String get shareConfirmNote;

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

  /// No description provided for @shareNeedsControlPlane.
  ///
  /// In pt, this message translates to:
  /// **'Liberar a tela física exige o estado informado pelo host via Control Plane, ainda não disponível neste cliente.'**
  String get shareNeedsControlPlane;

  /// No description provided for @sharePhysicalScreen.
  ///
  /// In pt, this message translates to:
  /// **'Compartilhar com a tela física'**
  String get sharePhysicalScreen;

  /// No description provided for @shareRequest.
  ///
  /// In pt, this message translates to:
  /// **'Pedir compartilhamento com a tela física'**
  String get shareRequest;

  /// No description provided for @shareRequestBody.
  ///
  /// In pt, this message translates to:
  /// **'O cliente EveryDesk pediu para deixar quem está diante do computador {scope, select, control{ver e controlar} other{ver}} esta sessão por {minutes} min. Para autorizar, use o menu do EveryDesk na bandeja; sua senha será pedida.'**
  String shareRequestBody(String scope, int minutes);

  /// No description provided for @shareRequested.
  ///
  /// In pt, this message translates to:
  /// **'Pedido enviado (estado: {status}).'**
  String shareRequested(String status);

  /// No description provided for @shareRequestTitle.
  ///
  /// In pt, this message translates to:
  /// **'Pedido de compartilhamento'**
  String get shareRequestTitle;

  /// No description provided for @shareStop.
  ///
  /// In pt, this message translates to:
  /// **'Encerrar compartilhamento'**
  String get shareStop;

  /// No description provided for @shareViewOnly.
  ///
  /// In pt, this message translates to:
  /// **'Só visualizar'**
  String get shareViewOnly;

  /// No description provided for @showMetrics.
  ///
  /// In pt, this message translates to:
  /// **'Mostrar medições na sessão'**
  String get showMetrics;

  /// No description provided for @showPanel.
  ///
  /// In pt, this message translates to:
  /// **'Mostrar painel'**
  String get showPanel;

  /// No description provided for @showPassword.
  ///
  /// In pt, this message translates to:
  /// **'Mostrar senha'**
  String get showPassword;

  /// No description provided for @sshCredentials.
  ///
  /// In pt, this message translates to:
  /// **'Credencial no cofre'**
  String get sshCredentials;

  /// No description provided for @sshCredentialsNote.
  ///
  /// In pt, this message translates to:
  /// **'Credenciais e política do SSH são independentes das do RDP.'**
  String get sshCredentialsNote;

  /// No description provided for @sshExited.
  ///
  /// In pt, this message translates to:
  /// **'A sessão remota terminou (código {status}).'**
  String sshExited(String status);

  /// No description provided for @sshGenerateKey.
  ///
  /// In pt, this message translates to:
  /// **'Gerar chave Ed25519'**
  String get sshGenerateKey;

  /// No description provided for @sshHostKeyBody.
  ///
  /// In pt, this message translates to:
  /// **'Primeiro acesso a {host}. Se você confirmar, a chave fica fixada e uma troca futura será recusada (ED-SSH-001).'**
  String sshHostKeyBody(String host);

  /// No description provided for @sshHostKeyCompare.
  ///
  /// In pt, this message translates to:
  /// **'Compare com `ssh-keygen -lf` no servidor, por outro canal, antes de confiar.'**
  String get sshHostKeyCompare;

  /// No description provided for @sshHostKeyPinned.
  ///
  /// In pt, this message translates to:
  /// **'Chave do host fixada: {fingerprint}'**
  String sshHostKeyPinned(String fingerprint);

  /// No description provided for @sshHostKeyTitle.
  ///
  /// In pt, this message translates to:
  /// **'Confiar na chave do host SSH?'**
  String get sshHostKeyTitle;

  /// No description provided for @sshImportKey.
  ///
  /// In pt, this message translates to:
  /// **'Importar chave'**
  String get sshImportKey;

  /// No description provided for @sshNewProfile.
  ///
  /// In pt, this message translates to:
  /// **'Novo perfil SSH'**
  String get sshNewProfile;

  /// No description provided for @sshPassphrase.
  ///
  /// In pt, this message translates to:
  /// **'Senha da chave (só para importar)'**
  String get sshPassphrase;

  /// No description provided for @sshPasswordRejected.
  ///
  /// In pt, this message translates to:
  /// **'O servidor recusou a senha; esta é a última tentativa.'**
  String get sshPasswordRejected;

  /// No description provided for @sshPasswordTitle.
  ///
  /// In pt, this message translates to:
  /// **'Senha SSH de {name}'**
  String sshPasswordTitle(String name);

  /// No description provided for @sshPickProfile.
  ///
  /// In pt, this message translates to:
  /// **'Escolha um perfil e conecte para abrir o terminal.'**
  String get sshPickProfile;

  /// No description provided for @sshPrivateKey.
  ///
  /// In pt, this message translates to:
  /// **'Chave privada'**
  String get sshPrivateKey;

  /// No description provided for @sshPrivateKeyPem.
  ///
  /// In pt, this message translates to:
  /// **'Chave privada (OpenSSH, PKCS#8 ou PPK)'**
  String get sshPrivateKeyPem;

  /// No description provided for @sshPublicKey.
  ///
  /// In pt, this message translates to:
  /// **'Chave pública para o authorized_keys'**
  String get sshPublicKey;

  /// No description provided for @sshTerminalLabel.
  ///
  /// In pt, this message translates to:
  /// **'Terminal SSH remoto'**
  String get sshTerminalLabel;

  /// No description provided for @sshTitle.
  ///
  /// In pt, this message translates to:
  /// **'Terminal SSH'**
  String get sshTitle;

  /// No description provided for @sshUnavailableBody.
  ///
  /// In pt, this message translates to:
  /// **'O núcleo SSH (everydesk-ssh) ainda não está exposto pela biblioteca do cliente nesta versão.'**
  String get sshUnavailableBody;

  /// No description provided for @sshUser.
  ///
  /// In pt, this message translates to:
  /// **'Usuário SSH'**
  String get sshUser;

  /// No description provided for @stageName.
  ///
  /// In pt, this message translates to:
  /// **'{stage, select, route{Rota} gateway{RD Gateway} tls{TLS e certificado} nla{Autenticação (NLA)} channels{Canais} session{Sessão} other{{stage}}}'**
  String stageName(String stage);

  /// No description provided for @stageStatus.
  ///
  /// In pt, this message translates to:
  /// **'{status, select, pending{aguardando} started{em andamento} succeeded{ok} skipped{não se aplica} failed{falhou} other{{status}}}'**
  String stageStatus(String status);

  /// No description provided for @startupErrorBody.
  ///
  /// In pt, this message translates to:
  /// **'A biblioteca do núcleo do EveryDesk (libeverydesk_ffi) não foi carregada. Reinstale o pacote; sem ela o cliente não opera.'**
  String get startupErrorBody;

  /// No description provided for @startupErrorTitle.
  ///
  /// In pt, this message translates to:
  /// **'Não foi possível iniciar'**
  String get startupErrorTitle;

  /// No description provided for @statusFromHostNote.
  ///
  /// In pt, this message translates to:
  /// **'O estado confirmado pelo host aparece quando ele estiver gerido pelo Control Plane.'**
  String get statusFromHostNote;

  /// No description provided for @statusNotPrivate.
  ///
  /// In pt, this message translates to:
  /// **'Modo pedido: {mode}'**
  String statusNotPrivate(String mode);

  /// No description provided for @statusPrivate.
  ///
  /// In pt, this message translates to:
  /// **'Privado: a tela física do host fica protegida'**
  String get statusPrivate;

  /// No description provided for @systemLogin.
  ///
  /// In pt, this message translates to:
  /// **'Entrar com a senha da conta do computador'**
  String get systemLogin;

  /// No description provided for @systemLoginHelp.
  ///
  /// In pt, this message translates to:
  /// **'Para hosts EveryDesk com essa opção ligada. Esse login não tem NLA: a senha segue pela conexão TLS, depois de o certificado ser conferido.'**
  String get systemLoginHelp;

  /// No description provided for @textMode.
  ///
  /// In pt, this message translates to:
  /// **'Modo texto (IME)'**
  String get textMode;

  /// No description provided for @textModeHelp.
  ///
  /// In pt, this message translates to:
  /// **'Para acentos compostos, idiomas asiáticos e teclados virtuais; o texto vai como Unicode.'**
  String get textModeHelp;

  /// No description provided for @textModeLabel.
  ///
  /// In pt, this message translates to:
  /// **'Digite aqui para enviar ao computador remoto'**
  String get textModeLabel;

  /// No description provided for @theme.
  ///
  /// In pt, this message translates to:
  /// **'Tema'**
  String get theme;

  /// No description provided for @themeName.
  ///
  /// In pt, this message translates to:
  /// **'{t, select, system{Do sistema} light{Claro} dark{Escuro} highContrast{Alto contraste} other{{t}}}'**
  String themeName(String t);

  /// No description provided for @transferAllowed.
  ///
  /// In pt, this message translates to:
  /// **'Extensões permitidas'**
  String get transferAllowed;

  /// No description provided for @transferAllowedHelp.
  ///
  /// In pt, this message translates to:
  /// **'Separadas por vírgula, sem ponto. Vazio: todas as que não estiverem bloqueadas.'**
  String get transferAllowedHelp;

  /// No description provided for @transferBlocked.
  ///
  /// In pt, this message translates to:
  /// **'Extensões bloqueadas'**
  String get transferBlocked;

  /// No description provided for @transferBlockedHelp.
  ///
  /// In pt, this message translates to:
  /// **'Executáveis e scripts vêm bloqueados por padrão.'**
  String get transferBlockedHelp;

  /// No description provided for @transferFolder.
  ///
  /// In pt, this message translates to:
  /// **'Pasta de troca'**
  String get transferFolder;

  /// No description provided for @transferFolderHelp.
  ///
  /// In pt, this message translates to:
  /// **'No computador remoto ela aparece como a unidade “EveryDesk”. O que o host gravar nela chega aqui, conferido pela política.'**
  String get transferFolderHelp;

  /// No description provided for @transferMaxMb.
  ///
  /// In pt, this message translates to:
  /// **'Tamanho máximo por arquivo (MB)'**
  String get transferMaxMb;

  /// No description provided for @transferReceive.
  ///
  /// In pt, this message translates to:
  /// **'Receber arquivos do computador remoto'**
  String get transferReceive;

  /// No description provided for @transferSend.
  ///
  /// In pt, this message translates to:
  /// **'Enviar arquivos ao computador remoto'**
  String get transferSend;

  /// No description provided for @transferViolation.
  ///
  /// In pt, this message translates to:
  /// **'{violation, select, direction_blocked{a política não permite essa direção} extension_blocked{extensão bloqueada pela política} too_large{acima do tamanho máximo da política} not_regular_file{só arquivos comuns, sem links nem dispositivos} other{recusado pela política}}'**
  String transferViolation(String violation);

  /// No description provided for @trayAgentStopped.
  ///
  /// In pt, this message translates to:
  /// **'Serviço parado: sem acesso remoto'**
  String get trayAgentStopped;

  /// No description provided for @trayAgentUnavailable.
  ///
  /// In pt, this message translates to:
  /// **'Agente do EveryDesk indisponível'**
  String get trayAgentUnavailable;

  /// No description provided for @trayOpen.
  ///
  /// In pt, this message translates to:
  /// **'Abrir o EveryDesk'**
  String get trayOpen;

  /// No description provided for @trayQuit.
  ///
  /// In pt, this message translates to:
  /// **'Encerrar o EveryDesk'**
  String get trayQuit;

  /// No description provided for @trayRevoke.
  ///
  /// In pt, this message translates to:
  /// **'Revogar o compartilhamento agora'**
  String get trayRevoke;

  /// No description provided for @trayShare.
  ///
  /// In pt, this message translates to:
  /// **'Compartilhar com a tela física…'**
  String get trayShare;

  /// No description provided for @trayShareControl.
  ///
  /// In pt, this message translates to:
  /// **'Permitir interação local — {minutes} min'**
  String trayShareControl(int minutes);

  /// No description provided for @trayShareViewOnly.
  ///
  /// In pt, this message translates to:
  /// **'Somente visualizar — {minutes} min'**
  String trayShareViewOnly(int minutes);

  /// No description provided for @trayStartService.
  ///
  /// In pt, this message translates to:
  /// **'Iniciar o serviço do EveryDesk'**
  String get trayStartService;

  /// No description provided for @trustAndPin.
  ///
  /// In pt, this message translates to:
  /// **'Confiar e fixar'**
  String get trustAndPin;

  /// No description provided for @unmuteMic.
  ///
  /// In pt, this message translates to:
  /// **'Ativar microfone'**
  String get unmuteMic;

  /// No description provided for @unpin.
  ///
  /// In pt, this message translates to:
  /// **'Remover fixação'**
  String get unpin;

  /// No description provided for @useAccountPassword.
  ///
  /// In pt, this message translates to:
  /// **'Entrar com a senha da conta'**
  String get useAccountPassword;

  /// No description provided for @useAccountPasswordHelp.
  ///
  /// In pt, this message translates to:
  /// **'Marca “Entrar com a senha da conta do computador” nesta conexão e conecta de novo.'**
  String get useAccountPasswordHelp;

  /// No description provided for @useGateway.
  ///
  /// In pt, this message translates to:
  /// **'Usar RD Gateway'**
  String get useGateway;

  /// No description provided for @useGatewayHelp.
  ///
  /// In pt, this message translates to:
  /// **'Para acessar pela Internet sem expor a porta RDP.'**
  String get useGatewayHelp;

  /// No description provided for @viaGateway.
  ///
  /// In pt, this message translates to:
  /// **'Via RD Gateway'**
  String get viaGateway;

  /// No description provided for @videoCopyP50.
  ///
  /// In pt, this message translates to:
  /// **'Conversão do quadro (p50)'**
  String get videoCopyP50;

  /// No description provided for @videoCopyP95.
  ///
  /// In pt, this message translates to:
  /// **'Conversão do quadro (p95)'**
  String get videoCopyP95;

  /// No description provided for @videoDiagnostics.
  ///
  /// In pt, this message translates to:
  /// **'Diagnóstico de vídeo'**
  String get videoDiagnostics;

  /// No description provided for @videoPathFallback.
  ///
  /// In pt, this message translates to:
  /// **'Caminho: cópia da superfície (sem textura nativa)'**
  String get videoPathFallback;

  /// No description provided for @videoPathTexture.
  ///
  /// In pt, this message translates to:
  /// **'Caminho: textura nativa com buffer duplo'**
  String get videoPathTexture;

  /// No description provided for @videoRasterP95.
  ///
  /// In pt, this message translates to:
  /// **'Rasterização com upload (p95)'**
  String get videoRasterP95;

  /// No description provided for @viewOnly.
  ///
  /// In pt, this message translates to:
  /// **'Somente visualização'**
  String get viewOnly;

  /// No description provided for @viewOnlyHelp.
  ///
  /// In pt, this message translates to:
  /// **'Teclado e mouse não vão ao host; o imposto pela política não pode ser desligado.'**
  String get viewOnlyHelp;

  /// No description provided for @vpnPrefixes.
  ///
  /// In pt, this message translates to:
  /// **'Prefixos de interface VPN'**
  String get vpnPrefixes;

  /// No description provided for @vpnPrefixesHelp.
  ///
  /// In pt, this message translates to:
  /// **'Interfaces com esses prefixos contam como rede interna (ex.: wg, tun).'**
  String get vpnPrefixesHelp;

  /// No description provided for @waitingFirstFrame.
  ///
  /// In pt, this message translates to:
  /// **'Aguardando o primeiro quadro'**
  String get waitingFirstFrame;

  /// No description provided for @warningSeparateSession.
  ///
  /// In pt, this message translates to:
  /// **'Isto NÃO é a sua sessão existente: o computador remoto abre outra sessão, separada da que está na tela física.'**
  String get warningSeparateSession;

  /// No description provided for @warningShadow.
  ///
  /// In pt, this message translates to:
  /// **'Modo de observação: a sessão é vista por outra pessoa.'**
  String get warningShadow;

  /// No description provided for @warningSharedVisible.
  ///
  /// In pt, this message translates to:
  /// **'Sua sessão existente ficará visível na tela física do computador remoto enquanto o compartilhamento durar.'**
  String get warningSharedVisible;

  /// No description provided for @width.
  ///
  /// In pt, this message translates to:
  /// **'Largura'**
  String get width;

  /// No description provided for @recentAccesses.
  ///
  /// In pt, this message translates to:
  /// **'Últimos acessos'**
  String get recentAccesses;

  /// No description provided for @savedHosts.
  ///
  /// In pt, this message translates to:
  /// **'Computadores salvos'**
  String get savedHosts;

  /// No description provided for @lastAccessAt.
  ///
  /// In pt, this message translates to:
  /// **'Último acesso: {when}'**
  String lastAccessAt(String when);

  /// No description provided for @touchMode.
  ///
  /// In pt, this message translates to:
  /// **'Toque direto'**
  String get touchMode;

  /// No description provided for @trackpadMode.
  ///
  /// In pt, this message translates to:
  /// **'Trackpad'**
  String get trackpadMode;

  /// No description provided for @touchModeHelp.
  ///
  /// In pt, this message translates to:
  /// **'Toque: clique · Toque longo: botão direito · Toque longo e arraste: arrastar · Um dedo: mover a imagem ampliada · Dois dedos: rolar · Pinça: zoom'**
  String get touchModeHelp;

  /// No description provided for @trackpadModeHelp.
  ///
  /// In pt, this message translates to:
  /// **'Um dedo: mover o ponteiro · Toque: clique · Toque longo ou toque com dois dedos: botão direito · Toque longo e arraste: arrastar · Dois dedos: rolar · Pinça: zoom'**
  String get trackpadModeHelp;

  /// No description provided for @showKeyboard.
  ///
  /// In pt, this message translates to:
  /// **'Teclado'**
  String get showKeyboard;

  /// No description provided for @extraKeys.
  ///
  /// In pt, this message translates to:
  /// **'Teclas extras'**
  String get extraKeys;

  /// No description provided for @extraKeysHelp.
  ///
  /// In pt, this message translates to:
  /// **'Ctrl, Alt, Shift e Win: um toque vale para a próxima tecla ou clique; dois toques travam até tocar de novo.'**
  String get extraKeysHelp;

  /// No description provided for @modifierOnce.
  ///
  /// In pt, this message translates to:
  /// **'{key}: próxima tecla'**
  String modifierOnce(String key);

  /// No description provided for @modifierLocked.
  ///
  /// In pt, this message translates to:
  /// **'{key}: travada'**
  String modifierLocked(String key);

  /// No description provided for @remoteScreens.
  ///
  /// In pt, this message translates to:
  /// **'Telas do computador'**
  String get remoteScreens;

  /// No description provided for @allScreens.
  ///
  /// In pt, this message translates to:
  /// **'Todas as telas'**
  String get allScreens;

  /// No description provided for @screenNumber.
  ///
  /// In pt, this message translates to:
  /// **'Tela {number}'**
  String screenNumber(int number);

  /// No description provided for @primaryScreen.
  ///
  /// In pt, this message translates to:
  /// **'Tela {number} (principal)'**
  String primaryScreen(int number);

  /// No description provided for @nextScreen.
  ///
  /// In pt, this message translates to:
  /// **'Próxima tela'**
  String get nextScreen;

  /// No description provided for @fitToScreen.
  ///
  /// In pt, this message translates to:
  /// **'Ajustar à tela'**
  String get fitToScreen;

  /// No description provided for @sessionPanel.
  ///
  /// In pt, this message translates to:
  /// **'Painel da sessão'**
  String get sessionPanel;

  /// No description provided for @hideToolbar.
  ///
  /// In pt, this message translates to:
  /// **'Esconder a barra'**
  String get hideToolbar;

  /// No description provided for @showToolbar.
  ///
  /// In pt, this message translates to:
  /// **'Mostrar a barra'**
  String get showToolbar;

  /// No description provided for @moveToolbar.
  ///
  /// In pt, this message translates to:
  /// **'Arraste para mover a barra'**
  String get moveToolbar;

  /// No description provided for @gestureHelp.
  ///
  /// In pt, this message translates to:
  /// **'Gestos'**
  String get gestureHelp;

  /// No description provided for @hostRefused.
  ///
  /// In pt, this message translates to:
  /// **'{name} recusou a conexão. Confira se esta conta tem permissão de acesso remoto nesse computador.'**
  String hostRefused(String name);

  /// No description provided for @hostRefusedMode.
  ///
  /// In pt, this message translates to:
  /// **'{name} recusou a conexão. Confira, nesse computador, se o acesso remoto está ligado para o modo escolhido e se não há uma sessão aberta no outro modo, nem outra pessoa usando o monitor.'**
  String hostRefusedMode(String name);

  /// No description provided for @sessionOpenNotice.
  ///
  /// In pt, this message translates to:
  /// **'Sessão remota aberta'**
  String get sessionOpenNotice;

  /// No description provided for @sessionOpenNoticeText.
  ///
  /// In pt, this message translates to:
  /// **'O EveryDesk continua conectado. Toque para voltar.'**
  String get sessionOpenNoticeText;
}

class _AppLocalizationsDelegate
    extends LocalizationsDelegate<AppLocalizations> {
  const _AppLocalizationsDelegate();

  @override
  Future<AppLocalizations> load(Locale locale) {
    return SynchronousFuture<AppLocalizations>(lookupAppLocalizations(locale));
  }

  @override
  bool isSupported(Locale locale) =>
      <String>['en', 'es', 'pt'].contains(locale.languageCode);

  @override
  bool shouldReload(_AppLocalizationsDelegate old) => false;
}

AppLocalizations lookupAppLocalizations(Locale locale) {
  // Lookup logic when only language code is specified.
  switch (locale.languageCode) {
    case 'en':
      return AppLocalizationsEn();
    case 'es':
      return AppLocalizationsEs();
    case 'pt':
      return AppLocalizationsPt();
  }

  throw FlutterError(
    'AppLocalizations.delegate failed to load unsupported locale "$locale". This is likely '
    'an issue with the localizations generation tool. Please file an issue '
    'on GitHub with a reproducible sample app and the gen-l10n configuration '
    'that was used.',
  );
}
