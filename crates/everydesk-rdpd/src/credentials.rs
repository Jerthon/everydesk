//! Conferência do NLA (SPEC §6.18, T-193). O servidor não tem o hash NT da senha da conta: quem confere
//! a resposta NTLMv2 do cliente é o agentd, que devolve só a chave da sessão NTLM. No modo de teste, o
//! hash vem de arquivo e a conta é feita aqui, com a mesma função do agentd. Com o Kerberos da conta de
//! domínio (T-191) é igual: a chave do `TERMSRV` fica com o agentd, que devolve só a parte cifrada do
//! ticket, e no modo de teste a keytab vem de arquivo.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, bail};
use everydesk_kerberos::Keytab;
use ironrdp_server::{
    KerberosVerifier, LogonNotGranted, NtlmRequest, NtlmVerification, NtlmVerifier,
    TicketVerification,
};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::agent::Agent1Proxy;

/// MD4 da senha em UTF-16LE, em hexadecimal, o mesmo valor que o Windows guarda no SAM.
fn parse_hash(text: &str) -> anyhow::Result<Zeroizing<[u8; 16]>> {
    let text = text.trim();
    if text.len() != 32 {
        bail!("hash NT deve ter 32 dígitos hexadecimais");
    }
    let mut hash = Zeroizing::new([0u8; 16]);
    hex::decode_to_slice(text, hash.as_mut_slice())
        .context("hash NT com dígito que não é hexadecimal")?;
    Ok(hash)
}

/// Arquivo só do dono: o hash NT vale como senha no NTLM, e a chave do `TERMSRV` abre os tickets.
fn read_private(path: &Path, what: &str) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let metadata = fs::metadata(path).with_context(|| format!("{what} em {}", path.display()))?;
    if metadata.permissions().mode() & 0o077 != 0 {
        bail!(
            "{} pode ser lido por outros usuários; exige permissão 0600",
            path.display()
        );
    }
    Ok(Zeroizing::new(fs::read(path).with_context(|| {
        format!("{what} em {}", path.display())
    })?))
}

pub fn read_hash_file(path: &Path) -> anyhow::Result<Zeroizing<[u8; 16]>> {
    let bytes = read_private(path, "hash NT")?;
    parse_hash(std::str::from_utf8(&bytes).context("hash NT que não é texto")?)
}

pub fn read_keytab_file(path: &Path) -> anyhow::Result<Keytab> {
    let bytes = read_private(path, "keytab do TERMSRV")?;
    Keytab::parse(&bytes).with_context(|| format!("keytab do TERMSRV em {}", path.display()))
}

/// Conta fora do `/etc/passwd`, isto é, de domínio. Ela não tem hash NT (só conta local guarda), e o NLA
/// dela é pelo Kerberos (SPEC §6.18, passo 5).
pub fn is_domain_account(uid: u32) -> bool {
    fs::read_to_string("/etc/passwd").is_ok_and(|passwd| {
        !passwd
            .lines()
            .any(|line| line.split(':').nth(2).and_then(|f| f.parse().ok()) == Some(uid))
    })
}

/// Erro do `NtlmVerify` para a conta que não entra pelo NLA, qualquer que seja a senha.
const LOGON_NOT_GRANTED: &str = "org.everydesk.Agent1.Error.LogonNotGranted";

/// Uma conferência pelo agente espera no máximo isto. Ele espaça as de uma conta com muitas respostas
/// erradas (até 5 s, SPEC §6.2); travado, não pode prender a vez de todas as conexões nem esgotar o prazo
/// da autenticação, que contaria como falha de quem tentou. O erro não conta.
const AGENT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
pub enum Verifier {
    /// Arquivo 0600, só no modo de teste. Relido a cada conexão: senha trocada vale sem reiniciar.
    File(PathBuf),
    /// O agentd confere com o hash da conta de quem pergunta, e só com endpoint do servidor próprio
    /// habilitado: o barramento informa o UID.
    Agent,
}

impl Verifier {
    async fn session_key(
        &self,
        request: &NtlmRequest,
    ) -> anyhow::Result<Option<Zeroizing<[u8; 16]>>> {
        match self {
            Self::File(path) => {
                let hash = read_hash_file(path)?;
                Ok(everydesk_pam_client::ntlm_v2_session_key(
                    &hash,
                    &request.user,
                    &request.domain,
                    &request.server_challenge,
                    &request.nt_response,
                ))
            }
            Self::Agent => tokio::time::timeout(AGENT_TIMEOUT, agent_session_key(request))
                .await
                .context("o agente não respondeu no prazo")?,
        }
    }
}

async fn agent_session_key(request: &NtlmRequest) -> anyhow::Result<Option<Zeroizing<[u8; 16]>>> {
    // Conexão nova ao barramento a cada conferência, que é rara, para não guardar conexão que um
    // reinício do barramento derrubaria.
    let bus = zbus::Connection::system()
        .await
        .context("barramento de sistema")?;
    let reply = Agent1Proxy::new(&bus)
        .await?
        .ntlm_verify(
            &request.user,
            &request.domain,
            &request.server_challenge,
            &request.nt_response,
        )
        .await;
    match reply {
        Ok(key) => {
            let key = Zeroizing::new(key);
            let mut session_key = Zeroizing::new([0u8; 16]);
            if key.len() != session_key.len() {
                bail!("chave de sessão do agente com tamanho inválido");
            }
            session_key.copy_from_slice(&key);
            Ok(Some(session_key))
        }
        Err(zbus::fdo::Error::AuthFailed(_)) => Ok(None),
        Err(zbus::fdo::Error::ZBus(zbus::Error::MethodError(name, detail, _)))
            if name.as_str() == LOGON_NOT_GRANTED =>
        {
            tracing::warn!(
                reason = detail.as_deref().unwrap_or_default(),
                "NLA recusado: a conta não está liberada para o acesso remoto"
            );
            Err(LogonNotGranted.into())
        }
        // `anyhow!` em vez de `context`: o erro do zbus já repete a mensagem na causa.
        Err(e) => Err(anyhow::anyhow!("conferência pelo agente: {e}")),
    }
}

impl NtlmVerifier for Verifier {
    fn verify<'a>(&'a self, request: &'a NtlmRequest) -> NtlmVerification<'a> {
        Box::pin(async move {
            // O IronRDP recebe um `[u8; 16]` simples: a cópia dele é a única que não se zera aqui.
            self.session_key(request)
                .await
                .map(|key| key.map(|key| *key))
                .map_err(|e| match e.downcast::<LogonNotGranted>() {
                    Ok(not_granted) => not_granted.into(),
                    Err(e) => std::io::Error::other(format!("{e:#}")),
                })
        })
    }
}

/// Quem confere o ticket Kerberos do cliente (T-191). Ticket que não vale ou de outra conta é recusa (a
/// mesma da senha errada); keytab ilegível ou agente fora do ar é falha de conferência.
#[derive(Debug, Clone)]
pub enum TicketVerifier {
    /// Keytab 0600, só no modo de teste, relida a cada conexão. O titular é a conta do `--user`.
    File { keytab: PathBuf, owner: String },
    /// O agentd confere com a keytab que só ele tem e com a conta de quem pergunta, que o barramento
    /// informa.
    Agent,
}

impl TicketVerifier {
    async fn ticket_part(&self, token: &[u8]) -> anyhow::Result<Option<Vec<u8>>> {
        match self {
            Self::File { keytab, owner } => {
                let keytab = read_keytab_file(keytab)?;
                match everydesk_kerberos::verify(&keytab, token, OffsetDateTime::now_utc()) {
                    Ok(ticket) if ticket.is_account(owner) => Ok(Some(ticket.enc_part.to_vec())),
                    Ok(ticket) => {
                        tracing::warn!(?ticket, "ticket Kerberos de outra conta");
                        Ok(None)
                    }
                    Err(e) => {
                        tracing::info!(error = %e, "ticket Kerberos recusado");
                        Ok(None)
                    }
                }
            }
            Self::Agent => tokio::time::timeout(AGENT_TIMEOUT, agent_ticket_part(token))
                .await
                .context("o agente não respondeu no prazo")?,
        }
    }
}

async fn agent_ticket_part(token: &[u8]) -> anyhow::Result<Option<Vec<u8>>> {
    let bus = zbus::Connection::system()
        .await
        .context("barramento de sistema")?;
    match Agent1Proxy::new(&bus).await?.kerberos_verify(token).await {
        Ok(part) => Ok(Some(part)),
        Err(zbus::fdo::Error::AuthFailed(_)) => Ok(None),
        Err(e) => Err(anyhow::anyhow!("conferência pelo agente: {e}")),
    }
}

impl KerberosVerifier for TicketVerifier {
    fn verify<'a>(&'a self, token: &'a [u8]) -> TicketVerification<'a> {
        Box::pin(async move {
            self.ticket_part(token)
                .await
                .map_err(|e| std::io::Error::other(format!("{e:#}")))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;

    // MD4("senha") em UTF-16LE, conferido com `iconv -t UTF-16LE | openssl dgst -md4 -provider legacy`.
    const HASH: &str = "90eb12753d51c7c3ee2fe10fe224592f";

    fn hash_file(dir: &Path, mode: u32) -> PathBuf {
        let path = dir.join("hash");
        let mut file = fs::File::create(&path).unwrap();
        writeln!(file, "{HASH}").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn rejects_malformed_hash() {
        assert_eq!(parse_hash(&format!("{HASH}\n")).unwrap()[..2], [0x90, 0xeb]);
        assert!(parse_hash("abc").is_err());
        assert!(parse_hash(&"zz".repeat(16)).is_err());
        assert!(parse_hash(&"a".repeat(33)).is_err());
    }

    #[test]
    fn hash_file_must_be_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = hash_file(dir.path(), 0o644);
        assert!(read_hash_file(&path).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        read_hash_file(&path).unwrap();
    }

    /// Resposta que não confere é recusa (senha errada); arquivo que não se lê é falha de conferência,
    /// que não conta como tentativa de senha.
    #[tokio::test]
    async fn file_verifier_tells_refusal_from_failure() {
        let dir = tempfile::tempdir().unwrap();
        let request = NtlmRequest {
            user: "maria".to_owned(),
            domain: String::new(),
            server_challenge: [1; 8],
            nt_response: vec![7; 64],
        };
        let private = Verifier::File(hash_file(dir.path(), 0o600));
        assert_eq!(private.verify(&request).await.unwrap(), None);
        fs::set_permissions(dir.path().join("hash"), fs::Permissions::from_mode(0o640)).unwrap();
        assert!(private.verify(&request).await.is_err());
    }

    /// O NTLM de um cliente do IronRDP termina com a chave do verificador, sem hash no servidor, e entrega
    /// a senha delegada; com o hash de outra senha, o CredSSP recusa. Direto e dentro do SPNEGO, no
    /// Negotiate do cliente sem KDC, com e sem o Kerberos oferecido pelo servidor (T-191).
    #[tokio::test]
    async fn real_client_completes_the_ntlm_with_the_verified_key() {
        use ironrdp_acceptor::credssp::CredsspSequence as Server;
        use ironrdp_connector::credssp::{CredsspSequence as Client, KerberosConfig};
        use ironrdp_connector::{Credentials, ServerName};
        use ironrdp_core::WriteBuf;
        use ironrdp_pdu::nego::SecurityProtocol;

        const KEY: &[u8] = b"chave publica da TLS";
        let cases = [false, true].into_iter().flat_map(|negotiate| {
            [
                ("senha", true, negotiate),
                ("outra senha", false, negotiate),
            ]
        });
        let cases = cases.flat_map(|case| [(case, false), (case, true)]);
        for ((stored, accepted, negotiate), offered) in cases {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("hash");
            fs::write(&path, hex::encode(everydesk_pam_client::nt_hash(stored))).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            let verifier = Verifier::File(path);
            let owner = sspi::Username::new("maria", None).unwrap();
            let mut server =
                Server::init(owner, ServerName::new("cliente"), KEY.to_vec(), offered).unwrap();
            let credentials = Credentials::UsernamePassword {
                username: "maria".to_owned(),
                password: "senha".to_owned(),
            };
            let protocol = SecurityProtocol::HYBRID_EX;
            let kerberos = negotiate.then(|| KerberosConfig {
                kdc_proxy_url: None,
                hostname: "cliente".to_owned(),
            });
            let (mut client, mut request) = Client::init(
                credentials,
                None,
                protocol,
                ServerName::new("everydesk"),
                KEY.to_vec(),
                kerberos,
            )
            .unwrap();
            let mut buf = WriteBuf::new();

            let delegated = loop {
                let state = client
                    .process_ts_request(request)
                    .resolve_to_result()
                    .unwrap();
                buf.clear();
                let written = client.handle_process_result(state, &mut buf).unwrap();
                let message = &buf.filled()[..written.size().unwrap()];
                let ts_request = server.decode_client_message(message).unwrap().unwrap();
                if let Some(ntlm) = server.ntlm_request(&ts_request)
                    && let Some(key) = verifier.verify(&ntlm).await.unwrap()
                {
                    server.set_session_key(key);
                }
                let result = server.process_ts_request(ts_request).resolve_to_result();
                buf.clear();
                let written = server.handle_process_result(result, &mut buf).unwrap();
                match server.next_pdu_hint() {
                    Ok(Some(_)) => {}
                    Ok(None) => break server.take_delegated_identity(),
                    Err(_) => break None,
                }
                let reply = &buf.filled()[..written.size().unwrap()];
                request = client.decode_server_message(reply).unwrap().unwrap();
            };
            let delegated = delegated.map(|identity| identity.password.as_ref().to_string());
            assert_eq!(
                delegated,
                accepted.then(|| "senha".to_owned()),
                "hash de {stored:?}, Negotiate: {negotiate}, Kerberos oferecido: {offered}"
            );
        }
    }

    const PUBLIC_KEY: &[u8] = b"chave publica da TLS";

    fn keytab_file(dir: &Path) -> PathBuf {
        use everydesk_kerberos::testing::{KeytabEntry, keytab};
        let path = dir.join("keytab");
        fs::write(&path, keytab(&[KeytabEntry::service()])).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    /// O servidor do titular `owner`, com Kerberos, até a resposta ao primeiro token do cliente, o AP-REQ
    /// no SPNEGO como o Windows manda: o NegTokenResp, ou a recusa do `sspi`.
    async fn kerberos_answer(
        owner: &str,
        verifier: &TicketVerifier,
        ap_req: &[u8],
    ) -> std::io::Result<Result<Vec<u8>, sspi::ErrorKind>> {
        use ironrdp_acceptor::credssp::CredsspSequence as Server;
        use ironrdp_connector::ServerName;
        use sspi::credssp::{ServerState, TsRequest};

        let owner = sspi::Username::new(owner, None).unwrap();
        let mut server =
            Server::init(owner, ServerName::new("cliente"), PUBLIC_KEY.to_vec(), true).unwrap();
        let request = TsRequest {
            nego_tokens: Some(everydesk_kerberos::testing::spnego_init(ap_req)),
            ..TsRequest::default()
        };
        let mut bytes = Vec::new();
        request.encode_ts_request(&mut bytes).unwrap();
        let request = server.decode_client_message(&bytes).unwrap().unwrap();
        let token = server.kerberos_request(&request).expect("AP-REQ");
        assert_eq!(token, ap_req);
        if let Some(part) = verifier.verify(&token).await? {
            server.set_ticket_part(part);
        }
        Ok(
            match server.process_ts_request(request).resolve_to_result() {
                Ok(ServerState::ReplyNeeded(reply)) => Ok(reply.nego_tokens.expect("SPNEGO")),
                Ok(ServerState::Finished(_)) => panic!("CredSSP terminado sem pubKeyAuth"),
                Err(e) => {
                    // O cliente recebe a recusa no TsRequest, como com senha errada.
                    assert_ne!(e.ts_request.expect("TsRequest da recusa").error_code, None);
                    Err(e.error.error_type)
                }
            },
        )
    }

    /// O AP-REQ termina o Kerberos com a parte do ticket que o verificador decifrou, sem a chave do serviço
    /// no servidor: a resposta traz o AP-REP, que o cliente abre com a chave da sessão, e o servidor espera
    /// o `pubKeyAuth`. Com o titular como o SSSD o mostra, com e sem o domínio, e com a chave da sessão em
    /// AES128, a de um KDC que só permite AES128: o AP-REP e a subchave saem na cifra dela (T-191).
    #[tokio::test]
    async fn kerberos_ticket_of_the_owner_gets_the_ap_rep() {
        use everydesk_kerberos::testing::{SESSION_KEY, TicketSpec, ap_rep_subkey};

        let dir = tempfile::tempdir().unwrap();
        let now = OffsetDateTime::now_utc();
        let aes128 = [0x33; 16];
        for (owner, session_key) in [
            ("maria", &SESSION_KEY[..]),
            ("maria@everydesk.test", &SESSION_KEY),
            ("maria", &aes128),
        ] {
            let verifier = TicketVerifier::File {
                keytab: keytab_file(dir.path()),
                owner: owner.to_owned(),
            };
            let token = TicketSpec {
                session_key,
                ..TicketSpec::valid(now)
            }
            .token(now);
            let reply = kerberos_answer(owner, &verifier, &token)
                .await
                .unwrap()
                .expect("Kerberos aceito");
            let subkey = ap_rep_subkey(&reply, session_key).expect("AP-REP");
            assert_eq!(subkey.len(), session_key.len(), "{owner}");
        }
    }

    /// Ticket que não vale, de outra conta ou que a conferência não abriu é recusado como senha errada.
    /// O servidor confere a conta de novo: verificador que aceitasse outra conta não basta. Keytab que não
    /// se lê é falha de conferência (T-191).
    #[tokio::test]
    async fn kerberos_ticket_that_is_not_the_owners_is_refused() {
        use everydesk_kerberos::testing::TicketSpec;
        use time::Duration;

        let dir = tempfile::tempdir().unwrap();
        let now = OffsetDateTime::now_utc();
        let verifier = |owner: &str| TicketVerifier::File {
            keytab: keytab_file(dir.path()),
            owner: owner.to_owned(),
        };
        let other_key = [0x44; 32];
        let refused = [
            (
                "outra conta",
                TicketSpec {
                    client: "joana",
                    ..TicketSpec::valid(now)
                },
            ),
            (
                "vencido",
                TicketSpec {
                    end: now - Duration::hours(1),
                    ..TicketSpec::valid(now)
                },
            ),
            (
                "outra chave",
                TicketSpec {
                    service_key: &other_key,
                    ..TicketSpec::valid(now)
                },
            ),
        ];
        for (case, spec) in refused {
            let answer = kerberos_answer("maria", &verifier("maria"), &spec.token(now)).await;
            assert_eq!(answer.unwrap(), Err(sspi::ErrorKind::LogonDenied), "{case}");
        }
        let joana = TicketSpec {
            client: "joana",
            ..TicketSpec::valid(now)
        };
        let answer = kerberos_answer("maria", &verifier("joana"), &joana.token(now)).await;
        assert_eq!(answer.unwrap(), Err(sspi::ErrorKind::LogonDenied));

        let unreadable = verifier("maria");
        fs::set_permissions(dir.path().join("keytab"), fs::Permissions::from_mode(0o640)).unwrap();
        let token = TicketSpec::valid(now).token(now);
        assert!(unreadable.verify(&token).await.is_err());
    }
}
