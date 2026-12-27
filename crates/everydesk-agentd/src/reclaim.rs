//! Socket do gancho `pam_everydesk` (T-137): o greeter ou a tela de bloqueio avisam que a
//! autenticação presencial deu certo, e o agente encerra o transporte remoto antes de responder, para
//! a console só aparecer depois da revogação. Pelo mesmo socket chega o hash NT da senha que acabou de
//! passar pela pilha PAM, mas só quando o agente pede (titular do servidor próprio, SPEC §6.18).
//!
//! Quem conecta é identificado por SO_PEERCRED: root (worker do GDM/SDDM) ou o próprio dono da conta
//! (tela de bloqueio do KDE roda como o usuário). Assim um usuário local só consegue encerrar a própria
//! sessão remota e gravar o próprio hash, nunca os de outro.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use everydesk_audit::{AuditEvent, Severity};
use everydesk_broker::BrokerInput;
use everydesk_core::session::LogindSession;
use everydesk_core::state::HandoffState;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::OwnedWriteHalf;
use tokio::net::{UnixListener, UnixStream};
use zeroize::Zeroizing;

use crate::ntlm::{HASH_LEN, NtHash};
use crate::state::AgentState;

pub const DEFAULT_SOCKET: &str = "/run/everydesk/reclaim.sock";
/// Menor que a espera do módulo (2,5 s): o agente responde antes de o greeter desistir.
const MAX_WAIT: Duration = Duration::from_secs(2);

#[derive(Debug, PartialEq, Eq)]
pub enum Kind {
    /// `reclaim <usuário> <serviço> <tty>`, resposta `ok`.
    Reclaim,
    /// `ntlm? <usuário> <serviço>`, resposta `yes` ou `no`; depois do `yes`, o módulo manda o hash em
    /// hexadecimal e o agente responde `ok`.
    NtlmOffer,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub kind: Kind,
    pub user: String,
    pub service: String,
}

pub fn parse(line: &str) -> Option<Request> {
    let mut parts = line.trim_end_matches('\n').split(' ');
    let kind = match parts.next()? {
        "reclaim" => Kind::Reclaim,
        "ntlm?" => Kind::NtlmOffer,
        _ => return None,
    };
    let user = parts.next()?.to_owned();
    let service = parts.next()?.to_owned();
    if kind == Kind::Reclaim {
        let _tty = parts.next()?;
    }
    if parts.next().is_some() || user.is_empty() || user.len() > 256 {
        return None;
    }
    Some(Request {
        kind,
        user,
        service,
    })
}

pub fn parse_hash(line: &str) -> Option<NtHash> {
    let text = line.strip_suffix('\n').unwrap_or(line);
    let mut hash = Zeroizing::new([0u8; HASH_LEN]);
    hex::decode_to_slice(text, hash.as_mut_slice()).ok()?;
    Some(hash)
}

/// Sessão gráfica do usuário na console física que pode estar sob acesso remoto.
pub fn target(sessions: &[LogindSession], uid: u32) -> Option<String> {
    sessions
        .iter()
        .filter(|s| s.uid == uid && s.is_user_class() && s.is_graphical() && s.on_physical_seat())
        .max_by_key(|s| s.active)
        .map(|s| s.id.clone())
}

pub fn authorized(peer_uid: u32, account_uid: u32) -> bool {
    peer_uid == 0 || peer_uid == account_uid
}

fn remote_still_active(state: &AgentState, session: &str) -> bool {
    state.broker.session_status(session).is_some_and(|s| {
        matches!(
            s.handoff,
            HandoffState::PrivateRemoteActive
                | HandoffState::SharedAssistance
                | HandoffState::PrepareHandoff
        )
    })
}

async fn handle(state: Arc<AgentState>, stream: UnixStream) {
    let Ok(cred) = stream.peer_cred() else {
        return;
    };
    let (read, write) = stream.into_split();
    let mut line = String::new();
    // Limite de leitura: linha maior que isso não é do módulo e não pode consumir memória do agente.
    let mut reader = BufReader::new(read.take(512));
    if tokio::time::timeout(Duration::from_secs(1), reader.read_line(&mut line))
        .await
        .is_err()
    {
        return;
    }
    let Some(req) = parse(&line) else {
        return;
    };
    let user = req.user.clone();
    // O NSS pode ir ao SSSD ou ao LDAP: a consulta não ocupa um worker do runtime.
    let Ok(Some(uid)) = tokio::task::spawn_blocking(move || {
        nix::unistd::User::from_name(&user)
            .ok()
            .flatten()
            .map(|u| u.uid.as_raw())
    })
    .await
    else {
        return;
    };
    if !authorized(cred.uid(), uid) {
        let event = match req.kind {
            Kind::Reclaim => "reclaim_hook_refused",
            Kind::NtlmOffer => "ntlm_hash_refused",
        };
        // A conta pedida é escolha de quem conecta: o limite vale pelo UID dele.
        state.record_limited(
            AuditEvent::new("reclaim", event, Severity::Warning)
                .uid(uid)
                .field("peer_uid", cred.uid()),
            cred.uid(),
        );
        return;
    }
    match req.kind {
        Kind::Reclaim => reclaim(&state, uid, &req.service, write).await,
        Kind::NtlmOffer => {
            // O módulo manda o hash só depois do `yes`: o que já estiver no buffer não veio dele.
            if reader.buffer().is_empty() {
                receive_hash(state, uid, &req.service, reader.into_inner(), write).await;
            }
        }
    }
}

async fn reclaim(state: &AgentState, uid: u32, service: &str, mut write: OwnedWriteHalf) {
    let sessions = state.logind.sessions().await.unwrap_or_default();
    if let Some(session) = target(&sessions, uid)
        && remote_still_active(state, &session)
    {
        state
            .broker
            .send(BrokerInput::ReclaimHook {
                session_id: session.clone(),
            })
            .await;
        let deadline = tokio::time::Instant::now() + MAX_WAIT;
        while remote_still_active(state, &session) && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        state.record(
            AuditEvent::new("reclaim", "reclaim_hook", Severity::Info)
                .uid(uid)
                .session(session.clone())
                .field("service", service)
                .field("remote_ended", !remote_still_active(state, &session)),
        );
    }
    let _ = write.write_all(b"ok\n").await;
}

/// O hash só sai do processo do greeter para titular do servidor próprio: quem não tem endpoint
/// recebe `no` e o módulo nem calcula.
async fn receive_hash(
    state: Arc<AgentState>,
    uid: u32,
    service: &str,
    mut read: impl AsyncRead + Unpin,
    mut write: OwnedWriteHalf,
) {
    // A lista de contas e a selagem (perto de 1 s com o TPM) não ocupam um worker do runtime.
    let wanted = {
        let state = Arc::clone(&state);
        tokio::task::spawn_blocking(move || state.wants_ntlm_hash(uid))
            .await
            .unwrap_or(false)
    };
    let answer: &[u8] = if wanted { b"yes\n" } else { b"no\n" };
    if write.write_all(answer).await.is_err() || !wanted {
        return;
    }
    let Ok(Some(hash)) = tokio::time::timeout(Duration::from_secs(1), read_hash(&mut read)).await
    else {
        return;
    };
    let source = format!("pam:{service}");
    let stored =
        tokio::task::spawn_blocking(move || state.store_ntlm_hash(uid, &hash, &source)).await;
    if matches!(stored, Ok(Ok(()))) {
        let _ = write.write_all(b"ok\n").await;
    }
}

/// A linha do hash vai direto do socket para um buffer fixo que se zera: no buffer de um `BufReader`, ou
/// numa `String` que cresce, cópias dela ficariam na memória liberada do agente.
async fn read_hash(read: &mut (impl AsyncRead + Unpin)) -> Option<NtHash> {
    let mut line = Zeroizing::new([0u8; 2 * HASH_LEN + 1]);
    let mut filled = 0;
    while filled < line.len() {
        match read.read(&mut line[filled..]).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => filled += n,
        }
    }
    parse_hash(std::str::from_utf8(line.as_slice()).ok()?)
}

/// Socket 0666 de propósito: a tela de bloqueio roda como o usuário; a autorização é por SO_PEERCRED.
pub fn bind(path: &Path) -> std::io::Result<UnixListener> {
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    use std::os::unix::fs::PermissionsExt;
    // nosemgrep: everydesk-world-writable-mode
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    Ok(listener)
}

/// Conexões abertas ao mesmo tempo por UID. O socket é 0666 e cada conexão espera até 1 s pela linha:
/// sem teto, um usuário qualquer esgotaria os descritores do agente, e os módulos de login, desbloqueio e
/// passwd ficariam sem resposta. Root (os módulos nas telas de login e no passwd) tem um teto maior.
const PER_UID: usize = 4;
const PER_ROOT: usize = 64;

#[derive(Default)]
struct Open(std::sync::Mutex<std::collections::HashMap<u32, usize>>);

struct Slot {
    open: Arc<Open>,
    uid: u32,
}

impl Open {
    fn take(self: &Arc<Self>, uid: u32) -> Option<Slot> {
        let limit = if uid == 0 { PER_ROOT } else { PER_UID };
        let mut open = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = open.entry(uid).or_default();
        if *count >= limit {
            return None;
        }
        *count += 1;
        Some(Slot {
            open: Arc::clone(self),
            uid,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut open = self
            .open
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = open.get_mut(&self.uid) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.uid);
            }
        }
    }
}

pub fn spawn(state: Arc<AgentState>, path: PathBuf) {
    tokio::spawn(async move {
        let listener = match bind(&path) {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(error = %e, path = %path.display(), "gancho de retomada indisponível");
                return;
            }
        };
        let open = Arc::new(Open::default());
        loop {
            let stream = match listener.accept().await {
                Ok((stream, _)) => stream,
                Err(e) => {
                    // Sem descritores (EMFILE/ENFILE), o accept falha na hora de novo: girar sem pausa
                    // prenderia a CPU sem esvaziar a fila.
                    tracing::debug!(error = %e, "accept do gancho de retomada");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let Some(slot) = stream.peer_cred().ok().and_then(|c| open.take(c.uid())) else {
                continue;
            };
            let state = state.clone();
            tokio::spawn(async move {
                handle(state, stream).await;
                drop(slot);
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_user_cannot_take_every_connection() {
        let open = Arc::new(Open::default());
        let mut held: Vec<Slot> = (0..PER_UID).map(|_| open.take(1000).unwrap()).collect();
        assert!(open.take(1000).is_none());
        // Outra conta e os módulos de root seguem atendidos.
        assert!(open.take(1001).is_some());
        let root: Vec<Slot> = (0..PER_ROOT).map(|_| open.take(0).unwrap()).collect();
        assert!(open.take(0).is_none());
        held.pop();
        assert!(open.take(1000).is_some());
        drop((held, root));
        assert!(open.0.lock().unwrap().is_empty());
    }

    fn session(id: &str, uid: u32, seat: Option<&str>, active: bool) -> LogindSession {
        LogindSession {
            id: id.into(),
            uid,
            user_name: "maria".into(),
            seat: seat.map(str::to_owned),
            class: "user".into(),
            session_type: "wayland".into(),
            state: "active".into(),
            active,
            locked_hint: true,
            remote: false,
            vt: Some(2),
            leader_pid: None,
            desktop: Some("KDE".into()),
        }
    }

    #[test]
    fn parses_only_the_exact_line() {
        assert_eq!(
            parse("reclaim maria kde -\n"),
            Some(Request {
                kind: Kind::Reclaim,
                user: "maria".into(),
                service: "kde".into()
            })
        );
        assert_eq!(parse("reclaim maria kde - extra\n"), None);
        assert_eq!(parse("reclaim maria\n"), None);
        assert_eq!(parse("revoke maria kde -\n"), None);
        assert_eq!(
            parse("ntlm? maria passwd\n"),
            Some(Request {
                kind: Kind::NtlmOffer,
                user: "maria".into(),
                service: "passwd".into()
            })
        );
        assert_eq!(parse("ntlm? maria passwd -\n"), None);
        assert_eq!(parse("ntlm? maria\n"), None);
    }

    #[test]
    fn hash_line_is_exactly_32_hex_digits() {
        let hash = parse_hash("90eb12753d51c7c3ee2fe10fe224592f\n").unwrap();
        assert_eq!(hash[0], 0x90);
        assert_eq!(hash[15], 0x2f);
        assert!(parse_hash("90eb12753d51c7c3ee2fe10fe224592f").is_some());
        assert!(parse_hash("90eb12753d51c7c3ee2fe10fe224592").is_none());
        assert!(parse_hash("90eb12753d51c7c3ee2fe10fe224592f00").is_none());
        assert!(parse_hash("zzeb12753d51c7c3ee2fe10fe224592f").is_none());
        assert!(parse_hash(" 90eb12753d51c7c3ee2fe10fe224592f").is_none());
    }

    #[tokio::test]
    async fn hash_line_is_read_whole_with_its_newline() {
        let line: &[u8] = b"90eb12753d51c7c3ee2fe10fe224592f\n";
        assert_eq!(read_hash(&mut &line[..]).await.unwrap()[15], 0x2f);
        // Cortada antes do fim, ou com um dígito a mais no lugar da quebra de linha.
        assert!(read_hash(&mut &line[..20]).await.is_none());
        assert!(
            read_hash(&mut &b"90eb12753d51c7c3ee2fe10fe224592f0\n"[..])
                .await
                .is_none()
        );
    }

    #[test]
    fn peers_can_only_reclaim_their_own_account() {
        assert!(authorized(0, 1000));
        assert!(authorized(1000, 1000));
        assert!(!authorized(1001, 1000));
    }

    #[test]
    fn target_is_the_users_console_session() {
        let sessions = vec![
            session("5", 1000, None, true),
            session("2", 1000, Some("seat0"), false),
            session("3", 1001, Some("seat0"), true),
        ];
        assert_eq!(target(&sessions, 1000).as_deref(), Some("2"));
        assert_eq!(target(&sessions, 1002), None);
    }

    #[tokio::test]
    async fn socket_is_world_connectable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reclaim.sock");
        let _listener = bind(&path).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o666);
    }
}
