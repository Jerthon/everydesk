#![no_main]

//! O CredSSP do servidor (T-195), que roda antes de a senha ser conferida. O cliente do IronRDP conversa
//! com o servidor aqui mesmo; o fuzzer escolhe a conta e a senha do cliente e muda as mensagens dele no
//! caminho, em NTLM direto ou no Negotiate (SPNEGO, T-191). A resposta NTLMv2 passa pela leitura do
//! servidor e pela conferência que o agentd faz com o hash (T-193), e o token Kerberos, quando o servidor
//! oferece o Kerberos, pela conferência com a keytab. O servidor só pode concluir com a senha certa,
//! entregando a credencial que o cliente delegou, e a conversa sem mudanças sempre conclui.

use arbitrary::Arbitrary;
use everydesk_kerberos::Keytab;
use everydesk_kerberos::testing::{KeytabEntry, keytab};
use ironrdp_acceptor::credssp::CredsspSequence as ServerSequence;
use ironrdp_connector::credssp::{CredsspSequence as ClientSequence, KerberosConfig};
use ironrdp_connector::sspi::Username;
use ironrdp_connector::{Credentials, ServerName};
use ironrdp_core::WriteBuf;
use ironrdp_pdu::nego::SecurityProtocol;
use libfuzzer_sys::fuzz_target;
use time::OffsetDateTime;

const OWNER: &str = "fuzz";
const PASSWORD: &str = "password";
/// A chave pública da TLS, que o CredSSP amarra à autenticação (`pubKeyAuth`).
const PUBLIC_KEY: &[u8] = b"chave publica da TLS";
/// NEGOTIATE, AUTHENTICATE com `pubKeyAuth` e a credencial delegada, com uma volta de folga, e mais
/// uma no Negotiate, quando o servidor escolhe o NTLM que não é o primeiro da lista do cliente.
const CLIENT_MESSAGES: usize = 5;

#[derive(Arbitrary, Debug)]
struct Case {
    /// O cliente no Negotiate: sem KDC, ele fica no NTLM, dentro do SPNEGO.
    negotiate: bool,
    /// O servidor oferece o Kerberos, como ao titular de domínio. O cliente do IronRDP pede o
    /// user-to-user, e o servidor segue no NTLM.
    kerberos: bool,
    /// Sem valor, a conta e a senha certas.
    username: Option<String>,
    domain: Option<String>,
    password: Option<String>,
    edits: Vec<Edit>,
}

#[derive(Arbitrary, Debug)]
struct Edit {
    /// Qual das mensagens do cliente muda.
    message: u8,
    change: Change,
}

#[derive(Arbitrary, Debug)]
enum Change {
    Set { at: u16, value: u8 },
    Add { at: u16, delta: u8 },
    Cut { at: u16 },
    Append(Vec<u8>),
    Replace(Vec<u8>),
}

impl Change {
    fn apply(&self, bytes: &mut Vec<u8>) {
        let len = bytes.len();
        match self {
            Change::Set { at, value } if len > 0 => bytes[usize::from(*at) % len] = *value,
            Change::Add { at, delta } if len > 0 => {
                let byte = &mut bytes[usize::from(*at) % len];
                *byte = byte.wrapping_add(*delta);
            }
            Change::Cut { at } => bytes.truncate(usize::from(*at) % (len + 1)),
            Change::Append(more) => bytes.extend_from_slice(more),
            Change::Replace(other) => other.clone_into(bytes),
            _ => {}
        }
    }
}

fuzz_target!(|case: Case| {
    let password = case.password.as_deref().unwrap_or(PASSWORD);
    let untouched = case.edits.is_empty()
        && case.username.is_none()
        && case.domain.is_none()
        && case.password.is_none();
    match exchange(&case, password) {
        Some(delegated) => {
            assert_eq!(password, PASSWORD, "o servidor aceitou a senha errada");
            assert_eq!(
                delegated, password,
                "a credencial delegada mudou no caminho"
            );
        }
        None => assert!(!untouched, "a conversa sem mudanças não concluiu"),
    }
});

/// A senha delegada, quando o servidor conclui.
fn exchange(case: &Case, password: &str) -> Option<String> {
    let credentials = Credentials::UsernamePassword {
        username: case.username.as_deref().unwrap_or(OWNER).to_owned(),
        password: password.to_owned(),
    };
    let (mut client, mut request) = ClientSequence::init(
        credentials,
        case.domain.as_deref(),
        SecurityProtocol::HYBRID_EX,
        ServerName::new("everydesk"),
        PUBLIC_KEY.to_vec(),
        case.negotiate.then(|| KerberosConfig {
            kdc_proxy_url: None,
            hostname: "cliente".to_owned(),
        }),
    )
    .ok()?;
    let owner = Username::new(OWNER, None).expect("conta válida");
    let mut server = ServerSequence::init(
        owner,
        ServerName::new("cliente"),
        PUBLIC_KEY.to_vec(),
        case.kerberos,
    )
    .expect("servidor");
    let hash = everydesk_pam_client::nt_hash(PASSWORD);
    let keytab = Keytab::parse(&keytab(&[KeytabEntry::service()])).expect("keytab de teste");
    let mut buf = WriteBuf::new();

    for message in 0..CLIENT_MESSAGES {
        let state = client
            .process_ts_request(request)
            .resolve_to_result()
            .ok()?;
        buf.clear();
        let written = client.handle_process_result(state, &mut buf).ok()?;
        let mut bytes = buf.filled()[..written.size().unwrap_or(0)].to_vec();
        for edit in case
            .edits
            .iter()
            .filter(|e| usize::from(e.message) % CLIENT_MESSAGES == message)
        {
            edit.change.apply(&mut bytes);
        }

        // O enquadramento do laço de produção (`read_by_hint`). O que sobra iria para a leitura seguinte.
        let hint = server.next_pdu_hint().ok()??;
        let size = match hint.find_size(&bytes) {
            Ok(Some((_, size))) if size <= bytes.len() => size,
            _ => return None,
        };
        let ts_request = server.decode_client_message(&bytes[..size]).ok()??;
        // O agentd, com o hash da senha certa.
        if let Some(ntlm) = server.ntlm_request(&ts_request)
            && let Some(key) = everydesk_pam_client::ntlm_v2_session_key(
                &hash,
                &ntlm.user,
                &ntlm.domain,
                &ntlm.server_challenge,
                &ntlm.nt_response,
            )
        {
            server.set_session_key(*key);
        }
        // O agentd, com a keytab do TERMSRV.
        if let Some(token) = server.kerberos_request(&ts_request)
            && let Ok(ticket) = everydesk_kerberos::verify(&keytab, &token, OffsetDateTime::now_utc())
        {
            server.set_ticket_part(ticket.enc_part.to_vec());
        }
        let result = server.process_ts_request(ts_request).resolve_to_result();
        buf.clear();
        let written = server.handle_process_result(result, &mut buf).ok()?;
        if server.next_pdu_hint().ok()?.is_none() {
            let delegated = server
                .take_delegated_identity()
                .expect("CredSSP concluído entrega a credencial delegada");
            return Some(delegated.password.as_ref().to_string());
        }

        let reply = &buf.filled()[..written.size().unwrap_or(0)];
        request = client.decode_server_message(reply).ok()??;
    }
    None
}
