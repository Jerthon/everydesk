use core::fmt;
use core::time::Duration;
use std::sync::{Arc, OnceLock};

use ironrdp_async::NetworkClient;
use ironrdp_connector::sspi::credssp::{
    CredSspServer, CredentialsProxy, NStatusCode, ServerError, ServerMode, ServerState, TsRequest,
};
use ironrdp_connector::sspi::generator::{Generator, GeneratorState};
use ironrdp_connector::sspi::kerberos::ServerProperties;
use ironrdp_connector::sspi::{
    self, AuthIdentity, KerberosConfig, KerberosServerConfig, NegotiateConfig, NetworkRequest, Username,
};
use ironrdp_connector::{
    ConnectorError, ConnectorErrorKind, ConnectorResult, ServerName, Written, custom_err, general_err,
};
use ironrdp_core::{WriteBuf, other_err};
use ironrdp_pdu::PduHint;
use tracing::{debug, info};

use crate::kerberos;
use crate::ntlm::{self, NtlmRequest};

/// EveryDesk (T-191): a tolerância do relógio do Kerberos, a mesma do agentd.
const MAX_TIME_SKEW: Duration = Duration::from_secs(5 * 60);

#[derive(Debug)]
pub(crate) enum CredsspState {
    Ongoing,
    Finished,
    ServerError(sspi::Error),
}

#[derive(Clone, Copy, Debug)]
struct CredsspTsRequestHint;

const CREDSSP_TS_REQUEST_HINT: CredsspTsRequestHint = CredsspTsRequestHint;

// EveryDesk: o `TsRequest::read_length` do `sspi` dá todo erro como falta de bytes, e o leitor seguiria
// juntando o que chegasse, antes de qualquer senha, até o prazo da conexão. Aqui só a falta de bytes espera
// mais. O TsRequest é uma SEQUENCE com o comprimento em até dois bytes: o quadro não passa de 64 KiB.
impl PduHint for CredsspTsRequestHint {
    fn find_size(&self, bytes: &[u8]) -> ironrdp_core::DecodeResult<Option<(bool, usize)>> {
        let size = match bytes {
            [] | [0x30] | [0x30, 0x81] | [0x30, 0x82] | [0x30, 0x82, _] => return Ok(None),
            [0x30, short @ 0..=0x7f, ..] => 2 + usize::from(*short),
            [0x30, 0x81, length, ..] => 3 + usize::from(*length),
            [0x30, 0x82, high, low, ..] => 4 + usize::from(u16::from_be_bytes([*high, *low])),
            _ => return Err(other_err!("CredsspTsRequestHint", "TsRequest fora do formato")),
        };
        Ok(Some((true, size)))
    }
}

pub type CredsspProcessGenerator<'a> =
    Generator<'a, NetworkRequest, sspi::Result<Vec<u8>>, Result<ServerState, ServerError>>;

#[derive(Debug)]
pub struct CredsspSequence {
    server: CredSspServer<CredentialsProxyImpl>,
    state: CredsspState,
    // EveryDesk (Q12): credencial que o cliente delega no fim do CredSSP (TSCredentials).
    delegated: Option<AuthIdentity>,
    // EveryDesk (T-193): o desafio da mensagem CHALLENGE enviada, até a resposta do cliente, a conta da
    // AUTHENTICATE lida, até a chave chegar, e a chave que a conferência devolve, que o `sspi` pede ao proxy.
    server_challenge: Option<[u8; 8]>,
    authenticated_as: Option<Username>,
    verified: Arc<OnceLock<Verified>>,
    // EveryDesk (T-191): o que monta o Negotiate, se a primeira mensagem do cliente vier em SPNEGO.
    negotiate: Option<NegotiateSetup>,
    spnego: bool,
    // EveryDesk (T-191): com Kerberos, o titular, o AP-REQ lido, até a conferência voltar, e o ticket
    // conferido, que o `sspi` pede ao proxy.
    kerberos: bool,
    owner: Username,
    pending_ap_req: Option<Vec<u8>>,
    ticket: Arc<OnceLock<Ticket>>,
}

// EveryDesk (T-191)
#[derive(Debug)]
struct NegotiateSetup {
    client_computer_name: String,
    public_key: Vec<u8>,
    kerberos: bool,
    credentials: CredentialsProxyImpl,
}

impl NegotiateSetup {
    fn server(self) -> ConnectorResult<CredSspServer<CredentialsProxyImpl>> {
        let name = self.client_computer_name;
        let config = if self.kerberos {
            // O ticket é decifrado fora (`KerberosVerifier`): o servidor fica sem chave do serviço e sem KDC.
            let server_properties = ServerProperties::new(&["TERMSRV"], None, MAX_TIME_SKEW, None)
                .map_err(|e| ConnectorError::new("CredSSP", ConnectorErrorKind::Credssp(e)))?;
            let kerberos = KerberosServerConfig {
                kerberos_config: KerberosConfig {
                    kdc_url: None,
                    client_computer_name: name.clone(),
                },
                server_properties,
            };
            NegotiateConfig::new(Box::new(kerberos), None, name)
        } else {
            NegotiateConfig::new(Box::new(sspi::ntlm::NtlmConfig::new(name.clone())), None, name)
        };
        CredSspServer::new(self.public_key, self.credentials, ServerMode::Negotiate(config))
            .map_err(|e| ConnectorError::new("CredSSP", ConnectorErrorKind::Credssp(e)))
    }
}

// EveryDesk (T-193): a chave conferida e a conta como o cliente a escreveu na AUTHENTICATE.
struct Verified {
    username: Username,
    key: [u8; 16],
}

impl fmt::Debug for Verified {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verified")
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

// EveryDesk (T-191): o AP-REQ conferido, a parte cifrada do ticket dele e o cliente que ela nomeia.
struct Ticket {
    token: Vec<u8>,
    enc_part: Vec<u8>,
    client: Username,
}

impl fmt::Debug for Ticket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A parte decifrada traz a chave da sessão: fora do log.
        f.debug_struct("Ticket").field("client", &self.client).finish_non_exhaustive()
    }
}

impl Ticket {
    /// O Kerberos não usa senha no servidor: a identidade só leva a conta ao CredSSP.
    fn identity(&self) -> AuthIdentity {
        AuthIdentity {
            username: self.client.clone(),
            password: String::new().into(),
        }
    }
}

impl Verified {
    fn identity(&self, username: Username) -> AuthIdentity {
        let hex: String = self.key.iter().map(|byte| format!("{byte:02x}")).collect();
        AuthIdentity {
            username,
            password: format!("{}{hex}", sspi::NTLM_SESSION_KEY_PREFIX).into(),
        }
    }
}

// EveryDesk (T-193, T-191): o proxy só entrega ao `sspi` a chave conferida e o ticket conferido, nunca
// senha, hash ou chave do serviço.
#[derive(Debug)]
struct CredentialsProxyImpl {
    owner: Username,
    verified: Arc<OnceLock<Verified>>,
    ticket: Arc<OnceLock<Ticket>>,
}

impl CredentialsProxy for CredentialsProxyImpl {
    type AuthenticationData = AuthIdentity;

    fn auth_data_by_user(&mut self, username: &Username) -> std::io::Result<Self::AuthenticationData> {
        // EveryDesk (T-191): o cliente do Kerberos, já conferido como o titular em `set_ticket_part`.
        if let Some(ticket) = self.ticket.get()
            && ticket.client.eq_ignore_ascii_case(username)
        {
            return Ok(ticket.identity());
        }
        // EveryDesk: a conta no Windows não diferencia maiúsculas, como o NTOWFv2 e a conferência do PAM.
        if !username.account_name().eq_ignore_ascii_case(self.owner.account_name()) {
            return Err(std::io::Error::other("invalid username"));
        }
        let verified = self
            .verified
            .get()
            .ok_or_else(|| std::io::Error::other("NTLM response not verified"))?;

        // keep the original user/domain
        Ok(verified.identity(username.clone()))
    }

    // EveryDesk (T-191): no Negotiate, o `mechListMIC` é conferido com esta lista antes de o CredSSP pedir a
    // credencial pelo nome. Vazia até a conferência.
    fn auth_data(&mut self) -> Result<Vec<Self::AuthenticationData>, std::io::Error> {
        let ntlm = self
            .verified
            .get()
            .filter(|verified| verified.username.account_name().eq_ignore_ascii_case(self.owner.account_name()))
            .map(|verified| verified.identity(verified.username.clone()));
        Ok(ntlm.into_iter().chain(self.ticket.get().map(Ticket::identity)).collect())
    }

    fn verified_ticket(&mut self) -> Option<(Vec<u8>, Vec<u8>)> {
        self.ticket
            .get()
            .map(|ticket| (ticket.token.clone(), ticket.enc_part.clone()))
    }
}

pub(crate) async fn resolve_generator(
    generator: &mut CredsspProcessGenerator<'_>,
    network_client: &mut impl NetworkClient,
) -> Result<ServerState, ServerError> {
    let mut state = generator.start();

    loop {
        match state {
            GeneratorState::Suspended(request) => {
                let response = network_client.send(&request).await.map_err(|err| ServerError {
                    ts_request: None,
                    error: sspi::Error::new(sspi::ErrorKind::InternalError, err),
                })?;
                state = generator.resume(Ok(response));
            }
            GeneratorState::Completed(client_state) => break client_state,
        }
    }
}

impl CredsspSequence {
    pub fn next_pdu_hint(&self) -> ConnectorResult<Option<&dyn PduHint>> {
        match &self.state {
            CredsspState::Ongoing => Ok(Some(&CREDSSP_TS_REQUEST_HINT)),
            CredsspState::Finished => Ok(None),
            CredsspState::ServerError(err) => Err(custom_err!("Credssp server error", err.clone())),
        }
    }

    // EveryDesk (T-193, T-191): só a conta do titular; a senha não entra, a conferência é do `NtlmVerifier`
    // e, com `kerberos`, a do ticket é do `KerberosVerifier`.
    pub fn init(
        owner: Username,
        client_computer_name: ServerName,
        public_key: Vec<u8>,
        kerberos: bool,
    ) -> ConnectorResult<Self> {
        let client_computer_name = client_computer_name.into_inner();
        let verified = Arc::new(OnceLock::new());
        let ticket = Arc::new(OnceLock::new());
        let credentials = || CredentialsProxyImpl {
            owner: owner.clone(),
            verified: Arc::clone(&verified),
            ticket: Arc::clone(&ticket),
        };

        // EveryDesk (T-191): NTLM direto, até a primeira mensagem do cliente mostrar o SPNEGO.
        let server_mode = ServerMode::Ntlm(sspi::ntlm::NtlmConfig::new(client_computer_name.clone()));
        let server = CredSspServer::new(public_key.clone(), credentials(), server_mode)
            .map_err(|e| ConnectorError::new("CredSSP", ConnectorErrorKind::Credssp(e)))?;
        let negotiate = NegotiateSetup {
            client_computer_name,
            public_key,
            kerberos,
            credentials: credentials(),
        };

        let sequence = Self {
            server,
            state: CredsspState::Ongoing,
            delegated: None,
            server_challenge: None,
            authenticated_as: None,
            verified,
            negotiate: Some(negotiate),
            spnego: false,
            kerberos,
            owner,
            pending_ap_req: None,
            ticket,
        };

        Ok(sequence)
    }

    /// Returns Some(ts_request) when a TS request is received from client,
    pub fn decode_client_message(&mut self, input: &[u8]) -> ConnectorResult<Option<TsRequest>> {
        match self.state {
            CredsspState::Ongoing => {
                let message = TsRequest::from_buffer(input).map_err(|e| custom_err!("TsRequest", e))?;
                debug!(?message, "Received");
                // EveryDesk (Q12, T-195): o sspi 0.21 decifra estes campos com `split_at_mut` na assinatura,
                // sem conferir o tamanho, e entrava em pânico com um campo menor (depois do NTLM aceito).
                let encrypted = [&message.pub_key_auth, &message.auth_info];
                if encrypted.into_iter().flatten().any(|field| field.len() < sspi::ntlm::SIGNATURE_SIZE) {
                    return Err(general_err!("encrypted TsRequest field shorter than its signature"));
                }
                // EveryDesk (T-191)
                if let Some(mut setup) = self.negotiate.take()
                    && !message.nego_tokens.as_deref().is_some_and(ntlm::is_ntlm)
                {
                    if setup.kerberos && message.nego_tokens.as_deref().is_some_and(kerberos::user_to_user) {
                        info!("Kerberos user-to-user is not supported; the Negotiate goes on with NTLM");
                        setup.kerberos = false;
                        self.kerberos = false;
                    }
                    self.server = setup.server()?;
                    self.spnego = true;
                }
                Ok(Some(message))
            }
            _ => Err(general_err!(
                "attempted to feed client request to CredSSP sequence in an unexpected state"
            )),
        }
    }

    /// EveryDesk (T-193): o pedido de conferência da mensagem AUTHENTICATE do cliente, uma vez por
    /// desafio enviado. Mensagem que não se lê assim fica sem chave, e o `sspi` recusa.
    pub fn ntlm_request(&mut self, request: &TsRequest) -> Option<NtlmRequest> {
        let token = request.nego_tokens.as_deref()?;
        let message = if self.spnego {
            ntlm::spnego_response_token(token)?
        } else {
            token.to_vec()
        };
        let (user, domain, nt_response) = ntlm::authenticate_fields(&message)?;
        let server_challenge = self.server_challenge.take()?;
        // O `sspi` monta a conta assim, e o Negotiate a compara no formato.
        self.authenticated_as = Username::new(&user, (!domain.is_empty()).then_some(domain.as_str())).ok();
        Some(NtlmRequest {
            user,
            domain,
            server_challenge,
            nt_response,
        })
    }

    /// EveryDesk (T-193): a chave que a conferência devolveu para a AUTHENTICATE do último `ntlm_request`.
    pub fn set_session_key(&mut self, key: [u8; 16]) {
        if let Some(username) = self.authenticated_as.take() {
            let _ = self.verified.set(Verified { username, key });
        }
    }

    /// EveryDesk (T-191): o AP-REQ do cliente que o Negotiate vai processar nesta mensagem, para a conferência
    /// do ticket. Só com Kerberos oferecido e no SPNEGO.
    pub fn kerberos_request(&mut self, request: &TsRequest) -> Option<Vec<u8>> {
        if !self.kerberos || !self.spnego {
            return None;
        }
        let token = kerberos::ap_req(request.nego_tokens.as_deref()?)?;
        self.pending_ap_req = Some(token.clone());
        Some(token)
    }

    /// EveryDesk (T-191): a parte cifrada do ticket que a conferência devolveu para o AP-REQ do último
    /// `kerberos_request`. Sem ela, ou com o ticket de outra conta, o `sspi` recusa o AP-REQ como credencial
    /// errada.
    pub fn set_ticket_part(&mut self, enc_part: Vec<u8>) {
        let Some(token) = self.pending_ap_req.take() else {
            return;
        };
        match kerberos::ticket_client(&enc_part) {
            Some(client) if kerberos::is_owner(&self.owner, &client) => {
                info!("Kerberos ticket of the owner verified");
                let _ = self.ticket.set(Ticket { token, enc_part, client });
            }
            client => debug!(?client, "Kerberos ticket of another account"),
        }
    }

    /// EveryDesk (Q12): credencial delegada pelo cliente, presente depois que o CredSSP termina.
    pub fn take_delegated_identity(&mut self) -> Option<AuthIdentity> {
        self.delegated.take()
    }

    pub fn process_ts_request(&mut self, request: TsRequest) -> CredsspProcessGenerator<'_> {
        self.server.process(request)
    }

    pub fn handle_process_result(
        &mut self,
        result: Result<ServerState, ServerError>,
        output: &mut WriteBuf,
    ) -> ConnectorResult<Written> {
        let (ts_request, next_state) = match result {
            Ok(ServerState::ReplyNeeded(ts_request)) => (Some(ts_request), CredsspState::Ongoing),
            Ok(ServerState::Finished(id)) => {
                self.delegated = Some(id);
                (None, CredsspState::Finished)
            }
            Err(err) => (
                err.ts_request.map(|ts_request| *ts_request),
                CredsspState::ServerError(err.error),
            ),
        };

        self.state = next_state;
        if let Some(ts_request) = ts_request {
            // EveryDesk (T-193, T-191)
            if let Some(token) = ts_request.nego_tokens.as_deref() {
                let challenge = if self.spnego {
                    ntlm::spnego_response_token(token).and_then(|message| ntlm::server_challenge(&message))
                } else {
                    ntlm::server_challenge(token)
                };
                if let Some(challenge) = challenge {
                    self.server_challenge = Some(challenge);
                }
            }
            write_ts_request(&ts_request, output)
        } else {
            Ok(Written::Nothing)
        }
    }

    /// EveryDesk: a resposta à conta que não entra pelo NLA ([`crate::LogonNotGranted`]). A versão é a das
    /// outras respostas do servidor, que o cliente exige igual.
    pub fn refuse_logon_type(&mut self, output: &mut WriteBuf) -> ConnectorResult<Written> {
        let ts_request = TsRequest {
            error_code: Some(NStatusCode::LOGON_TYPE_NOT_GRANTED),
            ..TsRequest::default()
        };
        self.state = CredsspState::ServerError(sspi::Error::new(
            sspi::ErrorKind::LogonDenied,
            "logon type not granted",
        ));
        write_ts_request(&ts_request, output)
    }
}

fn write_ts_request(ts_request: &TsRequest, output: &mut WriteBuf) -> ConnectorResult<Written> {
    debug!(?ts_request, "Send");
    let length = usize::from(ts_request.buffer_len());
    let unfilled_buffer = output.unfilled_to(length);

    ts_request
        .encode_ts_request(unfilled_buffer)
        .map_err(|e| custom_err!("TsRequest", e))?;

    output.advance(length);

    Ok(Written::from_size(length)?)
}

// EveryDesk (Q12, T-195)
#[cfg(test)]
mod tests {
    use super::*;

    fn encoded(request: &TsRequest) -> Vec<u8> {
        let mut bytes = Vec::new();
        request.encode_ts_request(&mut bytes).expect("TsRequest");
        bytes
    }

    const PUBLIC_KEY: &[u8] = b"chave publica da TLS";

    fn server() -> CredsspSequence {
        let owner = Username::new("titular", None).expect("conta");
        CredsspSequence::init(owner, ServerName::new("cliente"), PUBLIC_KEY.to_vec(), false).expect("NTLM")
    }

    /// EveryDesk (T-193): o desafio da CHALLENGE na resposta do servidor, achado pela assinatura, sem
    /// abrir o SPNEGO como o servidor abre.
    fn challenge_in(reply: &[u8]) -> Option<[u8; 8]> {
        let at = reply.windows(12).position(|window| window == b"NTLMSSP\0\x02\0\0\0")?;
        reply.get(at + 24..at + 32)?.try_into().ok()
    }

    // EveryDesk (T-193, T-191): um cliente do IronRDP até a mensagem AUTHENTICATE, que o servidor ainda
    // não processou, em NTLM direto ou no Negotiate (SPNEGO). Devolve também o desafio que a CHALLENGE
    // do servidor levou.
    fn until_authenticate(server: &mut CredsspSequence, negotiate: bool) -> (TsRequest, [u8; 8]) {
        use ironrdp_connector::credssp::{CredsspSequence as Client, KerberosConfig};
        use ironrdp_connector::Credentials;
        use ironrdp_pdu::nego::SecurityProtocol;

        let credentials = Credentials::UsernamePassword {
            username: "titular".to_owned(),
            password: "senha".to_owned(),
        };
        // Sem KDC, o Negotiate do cliente fica no NTLM, dentro do SPNEGO.
        let kerberos = negotiate.then(|| KerberosConfig {
            kdc_proxy_url: None,
            hostname: "cliente".to_owned(),
        });
        let (mut client, mut request) = Client::init(
            credentials,
            Some("DOMINIO"),
            SecurityProtocol::HYBRID_EX,
            ServerName::new("everydesk"),
            PUBLIC_KEY.to_vec(),
            kerberos,
        )
        .expect("cliente");
        let mut challenge = None;

        loop {
            let state = client.process_ts_request(request).resolve_to_result().expect("cliente");
            let mut buf = WriteBuf::new();
            let written = client.handle_process_result(state, &mut buf).expect("cliente");
            let message = server
                .decode_client_message(&buf.filled()[..written.size().expect("mensagem")])
                .expect("mensagem do cliente")
                .expect("TsRequest");
            let token = message.nego_tokens.clone().expect("token");
            let inner = if negotiate {
                ntlm::spnego_response_token(&token)
            } else {
                Some(token)
            };
            if inner.as_deref().and_then(ntlm::authenticate_fields).is_some() {
                assert_eq!(server.spnego, negotiate);
                return (message, challenge.expect("CHALLENGE antes da AUTHENTICATE"));
            }
            assert_eq!(server.ntlm_request(&message), None);
            let result = server.process_ts_request(message).resolve_to_result();
            let mut buf = WriteBuf::new();
            let written = server.handle_process_result(result, &mut buf).expect("resposta");
            let reply = &buf.filled()[..written.size().expect("resposta")];
            challenge = challenge_in(reply).or(challenge);
            request = client.decode_server_message(reply).expect("resposta").expect("TsRequest");
        }
    }

    #[test]
    fn authenticate_goes_to_the_verifier_with_the_challenge_sent() {
        for negotiate in [false, true] {
            let mut server = server();
            let (authenticate, challenge) = until_authenticate(&mut server, negotiate);
            let request = server.ntlm_request(&authenticate).expect("pedido de conferência");
            assert_eq!(request.user, "titular");
            assert_eq!(request.domain, "DOMINIO");
            assert_eq!(request.server_challenge, challenge, "Negotiate: {negotiate}");
            assert!(request.nt_response.len() > 16 + 28, "resposta NTLMv2 com blob");
            // A resposta NTLMv2 não aparece no log.
            assert!(!format!("{request:?}").contains("nt_response"));
            // Uma conferência por desafio enviado.
            assert_eq!(server.ntlm_request(&authenticate), None);
        }
    }

    #[test]
    fn without_the_right_key_the_ntlm_is_refused() {
        for negotiate in [false, true] {
            for key in [None, Some([0; 16])] {
                let mut server = server();
                let (authenticate, _) = until_authenticate(&mut server, negotiate);
                assert!(server.ntlm_request(&authenticate).is_some());
                if let Some(key) = key {
                    server.set_session_key(key);
                }
                let error = server
                    .process_ts_request(authenticate)
                    .resolve_to_result()
                    .expect_err("NTLM sem a chave conferida");
                // No Negotiate, sem chave a recusa vem já da conferência do `mechListMIC`, que fica sem
                // credencial.
                let expected = if negotiate && key.is_none() {
                    sspi::ErrorKind::NoCredentials
                } else {
                    sspi::ErrorKind::LogonDenied
                };
                assert_eq!(error.error.error_type, expected, "Negotiate: {negotiate}, chave: {key:?}");
                // O cliente recebe a recusa no TsRequest, como com senha errada.
                let ts_request = error.ts_request.as_deref().expect("TsRequest da recusa");
                assert_ne!(ts_request.error_code, None);
            }
        }
    }

    /// A conta que não entra pelo NLA recebe o código do Windows para conta sem direito de logon remoto, na
    /// versão das outras respostas, e não a recusa da senha.
    #[test]
    fn account_not_granted_gets_the_logon_type_status() {
        for negotiate in [false, true] {
            let mut server = server();
            let (authenticate, _) = until_authenticate(&mut server, negotiate);
            assert!(server.ntlm_request(&authenticate).is_some());
            let mut buf = WriteBuf::new();
            let written = server.refuse_logon_type(&mut buf).unwrap();
            let reply = TsRequest::from_buffer(&buf[..written.size().unwrap()]).unwrap();
            assert_eq!(reply.error_code, Some(NStatusCode::LOGON_TYPE_NOT_GRANTED));
            assert_eq!(reply.version, TsRequest::default().version);
            assert_eq!(reply.nego_tokens, None);
            assert!(server.next_pdu_hint().is_err());
        }
    }

    /// O Windows põe o NegoEx antes do NTLM na lista, com um token do NegoEx (T-191). O servidor escolhe
    /// o NTLM sem responder ao token, o cliente o começa na mensagem seguinte, e a conferência leva o
    /// desafio da CHALLENGE que veio depois.
    #[test]
    fn ntlm_after_the_client_first_choice_goes_to_the_verifier() {
        use ironrdp_connector::credssp::CredsspSequence as Client;
        use ironrdp_connector::Credentials;
        use ironrdp_pdu::nego::SecurityProtocol;
        use picky_krb::constants::gss_api::ACCEPT_INCOMPLETE;
        use picky_krb::gss_api::NegTokenTarg1;

        use crate::ntlm::tests::der;

        const SPNEGO: [u8; 8] = [0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
        const NEGOEX: [u8; 12] = [0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x1e];
        const NTLM: [u8; 12] = [0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a];

        fn reply(server: &mut CredsspSequence, request: &TsRequest) -> TsRequest {
            let message = server
                .decode_client_message(&encoded(request))
                .expect("TsRequest")
                .expect("mensagem");
            assert_eq!(server.ntlm_request(&message), None);
            let result = server.process_ts_request(message).resolve_to_result();
            let mut buf = WriteBuf::new();
            let written = server.handle_process_result(result, &mut buf).expect("resposta");
            TsRequest::from_buffer(&buf.filled()[..written.size().expect("resposta")]).expect("TsRequest")
        }
        let response = |message: &[u8]| der(0xa1, &der(0x30, &der(0xa2, &der(0x04, message))));

        // As mensagens NTLM vêm de um cliente do IronRDP em NTLM direto; o envelope é do teste.
        let credentials = Credentials::UsernamePassword {
            username: "titular".to_owned(),
            password: "senha".to_owned(),
        };
        let (mut client, start) = Client::init(
            credentials,
            Some("DOMINIO"),
            SecurityProtocol::HYBRID_EX,
            ServerName::new("everydesk"),
            PUBLIC_KEY.to_vec(),
            None,
        )
        .expect("cliente");
        let mut client_step = |request: TsRequest| {
            let state = client.process_ts_request(request).resolve_to_result().expect("cliente");
            let mut buf = WriteBuf::new();
            let written = client.handle_process_result(state, &mut buf).expect("cliente");
            TsRequest::from_buffer(&buf.filled()[..written.size().expect("mensagem")]).expect("TsRequest")
        };
        let negotiate = client_step(start);
        let mut server = server();

        let mech_types = der(0xa0, &der(0x30, &[NEGOEX, NTLM].concat()));
        let mech_token = der(0xa2, &der(0x04, b"NEGOEXTS"));
        let init = der(
            0x60,
            &[&SPNEGO[..], &der(0xa0, &der(0x30, &[mech_types, mech_token].concat()))].concat(),
        );
        let choice = reply(
            &mut server,
            &TsRequest {
                version: negotiate.version,
                nego_tokens: Some(init),
                ..TsRequest::default()
            },
        );
        assert!(server.spnego);
        let choice: NegTokenTarg1 =
            picky_asn1_der::from_bytes(choice.nego_tokens.as_deref().expect("SPNEGO")).expect("NegTokenResp");
        let choice = choice.0;
        let mech = choice.supported_mech.0.expect("mecanismo escolhido").0;
        let mech: String = (&mech.0).into();
        assert_eq!(mech, "1.3.6.1.4.1.311.2.2.10");
        assert_eq!(choice.neg_result.0.map(|result| result.0.0), Some(ACCEPT_INCOMPLETE.to_vec()));
        assert!(choice.response_token.0.is_none());
        assert_eq!(server.server_challenge, None);

        let negotiate_message = negotiate.nego_tokens.clone().expect("NEGOTIATE");
        let challenge_reply = reply(
            &mut server,
            &TsRequest {
                version: negotiate.version,
                nego_tokens: Some(response(&negotiate_message)),
                ..TsRequest::default()
            },
        );
        let challenge_message =
            ntlm::spnego_response_token(challenge_reply.nego_tokens.as_deref().expect("SPNEGO")).expect("CHALLENGE");
        let challenge = ntlm::server_challenge(&challenge_message).expect("desafio");
        assert_eq!(server.server_challenge, Some(challenge));

        let authenticate = client_step(TsRequest {
            version: challenge_reply.version,
            nego_tokens: Some(challenge_message),
            ..TsRequest::default()
        });
        let authenticate_message = authenticate.nego_tokens.clone().expect("AUTHENTICATE");
        let wrapped = TsRequest {
            nego_tokens: Some(response(&authenticate_message)),
            ..authenticate
        };
        let message = server
            .decode_client_message(&encoded(&wrapped))
            .expect("TsRequest")
            .expect("mensagem");
        let request = server.ntlm_request(&message).expect("pedido de conferência");
        assert_eq!(request.user, "titular");
        assert_eq!(request.domain, "DOMINIO");
        assert_eq!(request.server_challenge, challenge);
    }

    /// O picky-krb 0.12 entrava em pânico com o conteúdo do NegTokenInit inválido, antes da autenticação
    /// (achado pelo fuzzing do CredSSP, T-191); a cópia do `sspi` o lê sem o `unwrap`.
    #[test]
    fn malformed_spnego_is_an_error_not_a_panic() {
        let mut server = server();
        // APPLICATION 0 com um INTEGER no lugar do OID do SPNEGO e do NegTokenInit.
        let request = TsRequest {
            nego_tokens: Some(vec![0x60, 0x03, 0x02, 0x01, 0x00]),
            ..TsRequest::default()
        };
        let request = server
            .decode_client_message(&encoded(&request))
            .expect("TsRequest")
            .expect("mensagem");
        assert!(server.spnego);
        assert!(server.process_ts_request(request).resolve_to_result().is_err());
    }

    #[test]
    fn the_first_message_chooses_ntlm_or_negotiate() {
        let negotiate = |token: &[u8]| {
            let mut server = server();
            let request = TsRequest {
                nego_tokens: Some(token.to_vec()),
                ..TsRequest::default()
            };
            server.decode_client_message(&encoded(&request)).expect("TsRequest");
            // Só a primeira decide.
            let other = TsRequest {
                nego_tokens: Some(b"NTLMSSP\0".to_vec()),
                ..TsRequest::default()
            };
            server.decode_client_message(&encoded(&other)).expect("TsRequest");
            server.spnego
        };
        assert!(!negotiate(b"NTLMSSP\0\x01\0\0\0"));
        assert!(negotiate(&[0x60, 0x00]));
    }

    #[test]
    fn encrypted_field_shorter_than_its_signature_is_refused() {
        let mut sequence = server();
        let short = vec![0; sspi::ntlm::SIGNATURE_SIZE - 1];
        let signed = vec![0; sspi::ntlm::SIGNATURE_SIZE];

        for field in [short.clone(), Vec::new()] {
            let pub_key_auth = TsRequest {
                pub_key_auth: Some(field.clone()),
                ..TsRequest::default()
            };
            let auth_info = TsRequest {
                auth_info: Some(field),
                ..TsRequest::default()
            };
            assert!(sequence.decode_client_message(&encoded(&pub_key_auth)).is_err());
            assert!(sequence.decode_client_message(&encoded(&auth_info)).is_err());
        }
        let request = TsRequest {
            pub_key_auth: Some(signed.clone()),
            auth_info: Some(signed),
            ..TsRequest::default()
        };
        assert!(sequence.decode_client_message(&encoded(&request)).is_ok());
    }

    /// EveryDesk: lixo depois da TLS falha logo, em vez de se acumular até o prazo da conexão.
    #[test]
    fn ts_request_hint_waits_only_for_missing_bytes() {
        let hint = CREDSSP_TS_REQUEST_HINT;
        let whole = encoded(&TsRequest {
            pub_key_auth: Some(vec![7; 300]),
            ..TsRequest::default()
        });
        assert_eq!(&whole[..2], [0x30, 0x82]);
        for cut in 0..4 {
            assert_eq!(hint.find_size(&whole[..cut]).unwrap(), None);
        }
        assert_eq!(hint.find_size(&whole[..4]).unwrap(), Some((true, whole.len())));
        assert_eq!(hint.find_size(&[0x30, 0x05]).unwrap(), Some((true, 7)));
        assert_eq!(hint.find_size(&[0x30, 0x81, 0x90]).unwrap(), Some((true, 0x93)));
        for garbage in [&[0x31, 0x05][..], &[0x30, 0x83, 1, 2, 3], &[0x30, 0x80], &[0x16, 0x03, 0x01]] {
            assert!(hint.find_size(garbage).is_err());
        }
    }
}
