//! `pam_everydesk.so`: gancho opcional de retomada presencial (T-137, Q4).
//!
//! Garante a ordem "autenticação presencial → revogar o remoto → mostrar a console" quando o backend
//! não garante: depois que o greeter ou a tela de bloqueio autenticam, o módulo avisa o agente e espera,
//! por tempo limitado, o encerramento do transporte remoto. Age nas fases `account` e `setcred`, que só
//! rodam depois de autenticação bem-sucedida: o Plasma Login, ao reaproveitar a sessão já aberta do
//! usuário, chama `account` mas não `setcred` (visto em VM). Avisar duas vezes é inofensivo.
//!
//! Também entrega ao agente o hash NT da senha que acabou de passar pela pilha (`PAM_AUTHTOK`), nas
//! mesmas fases e na `password` (senha nova), credencial do NLA no servidor próprio (SPEC §6.18). Só
//! quando o agente pede: conta sem endpoint do servidor próprio recebe `no` e o hash nem é calculado.
//!
//! Nunca altera o resultado: toda função devolve `PAM_IGNORE`, inclusive em erro, pânico ou agente
//! ausente. O pior caso é a retomada seguir sem o gancho, coberta pela violação I-1 do agente.
//! Não entra em pilha PAM nenhuma sozinho: o `everydesk-pam-setup` acrescenta as linhas às pilhas do
//! greeter, da tela de bloqueio e do `passwd`.

#![allow(unsafe_code)] // ABI do PAM: ponteiros vindos da libpam; o resto do crate é Rust seguro.

use std::ffi::{CStr, c_char, c_int, c_void};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use zeroize::Zeroizing;

const PAM_IGNORE: c_int = 25;
const PAM_SUCCESS: c_int = 0;
const PAM_SERVICE: c_int = 1;
const PAM_USER: c_int = 2;
const PAM_TTY: c_int = 3;
const PAM_RHOST: c_int = 4;
const PAM_AUTHTOK: c_int = 6;
const PAM_DELETE_CRED: c_int = 0x4;
const PAM_UPDATE_AUTHTOK: c_int = 0x2000;

pub const SOCKET_PATH: &str = "/run/everydesk/reclaim.sock";
/// O greeter fica parado esse tempo no pior caso; acima disso o usuário perceberia travamento.
const WAIT: Duration = Duration::from_millis(2500);
/// Por operação do hash. Curto: o login espera, e o hash perdido volta no próximo desbloqueio.
const HASH_WAIT: Duration = Duration::from_millis(500);

unsafe extern "C" {
    fn pam_get_item(pamh: *const c_void, item_type: c_int, item: *mut *const c_void) -> c_int;
}

/// O `CStr` aponta para memória da libpam: quem chama copia antes de devolver o controle a ela.
fn raw_item<'h>(pamh: *const c_void, kind: c_int) -> Option<&'h CStr> {
    if pamh.is_null() {
        return None;
    }
    let mut value: *const c_void = std::ptr::null();
    // SAFETY: `pamh` é o handle que a libpam passou a esta chamada e `value` é um ponteiro local.
    let rc = unsafe { pam_get_item(pamh, kind, &mut value) };
    if rc != PAM_SUCCESS || value.is_null() {
        return None;
    }
    // SAFETY: para itens de texto a libpam devolve uma string C terminada em NUL que vive enquanto o handle.
    Some(unsafe { CStr::from_ptr(value.cast::<c_char>()) })
}

fn item(pamh: *const c_void, kind: c_int) -> Option<String> {
    raw_item(pamh, kind)?.to_str().ok().map(str::to_owned)
}

/// Senha que acabou de passar pela pilha; só módulos leem esse item. Senha que não é UTF-8 não tem
/// como virar o UTF-16 do NTLM e fica de fora.
fn authtok(pamh: *const c_void) -> Option<Zeroizing<String>> {
    let text = raw_item(pamh, PAM_AUTHTOK)?.to_str().ok()?;
    (!text.is_empty()).then(|| Zeroizing::new(text.to_owned()))
}

/// Campos viram tokens de uma linha: nada de espaço, quebra de linha ou texto gigante no protocolo.
pub fn token_ok(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_whitespace)
}

/// O `connect` bloqueante esperaria sem prazo com a fila do agente cheia, e um usuário local qualquer
/// consegue enchê-la (o socket é 0666): login, desbloqueio e passwd ficariam presos. Sem bloquear, o
/// AF_UNIX conecta na hora ou recusa com a fila cheia, e o módulo segue sem o agente.
fn connect(path: &str, wait: Duration) -> Option<UnixStream> {
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
    let fd = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .ok()?;
    rustix::net::connect(&fd, &SocketAddrUnix::new(path).ok()?).ok()?;
    let stream = UnixStream::from(fd);
    stream.set_nonblocking(false).ok()?;
    stream.set_read_timeout(Some(wait)).ok()?;
    stream.set_write_timeout(Some(wait)).ok()?;
    Some(stream)
}

/// Protocolo de uma linha: `reclaim <usuário> <serviço> <tty>` e resposta `ok`.
pub fn notify(path: &str, user: &str, service: &str, tty: &str, wait: Duration) -> bool {
    if !token_ok(user) || !token_ok(service) || !token_ok(tty) {
        return false;
    }
    let Some(mut stream) = connect(path, wait) else {
        return false;
    };
    if writeln!(stream, "reclaim {user} {service} {tty}").is_err() {
        return false;
    }
    let mut reply = String::new();
    BufReader::new(stream).read_line(&mut reply).is_ok() && reply.trim() == "ok"
}

fn hash_line(password: &str) -> Zeroizing<Vec<u8>> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let hash = everydesk_pam_client::nt_hash(password);
    let mut line = Zeroizing::new(Vec::with_capacity(2 * hash.len() + 1));
    for byte in hash.iter() {
        line.push(HEX[usize::from(byte >> 4)]);
        line.push(HEX[usize::from(byte & 0xf)]);
    }
    line.push(b'\n');
    line
}

/// Protocolo: `ntlm? <usuário> <serviço>`; só depois do `yes` o módulo calcula o hash e o manda em
/// hexadecimal, e o agente confirma com `ok`.
pub fn offer_hash(path: &str, user: &str, service: &str, password: &str, wait: Duration) -> bool {
    if !token_ok(user) || !token_ok(service) || password.is_empty() {
        return false;
    }
    let Some(mut stream) = connect(path, wait) else {
        return false;
    };
    let Ok(read_half) = stream.try_clone() else {
        return false;
    };
    let mut reader = BufReader::new(read_half);
    if writeln!(stream, "ntlm? {user} {service}").is_err() {
        return false;
    }
    let mut answer = String::new();
    if reader.read_line(&mut answer).is_err() || answer != "yes\n" {
        return false;
    }
    if stream.write_all(&hash_line(password)).is_err() {
        return false;
    }
    let mut reply = String::new();
    reader.read_line(&mut reply).is_ok() && reply == "ok\n"
}

fn hook(pamh: *const c_void) {
    // Login remoto (xrdp, sshd, KRdp) não é retomada presencial.
    if item(pamh, PAM_RHOST).is_some_and(|h| !h.is_empty()) {
        return;
    }
    let Some(user) = item(pamh, PAM_USER) else {
        return;
    };
    let service = item(pamh, PAM_SERVICE).unwrap_or_else(|| "desconhecido".into());
    let tty = item(pamh, PAM_TTY)
        .filter(|t| token_ok(t))
        .unwrap_or_else(|| "-".into());
    // Agente ausente, travado ou que recusou o remetente: o hash também não iria, e o login não
    // espera mais uma vez.
    if notify(SOCKET_PATH, &user, &service, &tty, WAIT)
        && let Some(password) = authtok(pamh)
    {
        let _ = offer_hash(SOCKET_PATH, &user, &service, &password, HASH_WAIT);
    }
}

/// Senha nova, já gravada pelos módulos anteriores da fase `password` (a linha do instalador fica
/// no fim da pilha do `passwd`).
fn password_changed(pamh: *const c_void) {
    let Some(user) = item(pamh, PAM_USER) else {
        return;
    };
    let service = item(pamh, PAM_SERVICE).unwrap_or_else(|| "desconhecido".into());
    if let Some(password) = authtok(pamh) {
        let _ = offer_hash(SOCKET_PATH, &user, &service, &password, HASH_WAIT);
    }
}

fn guarded_hook(pamh: *mut c_void) -> c_int {
    // Pânico não pode atravessar a fronteira C nem derrubar o greeter.
    let pamh = pamh as *const c_void;
    let _ = std::panic::catch_unwind(|| hook(pamh));
    PAM_IGNORE
}

/// # Safety
/// Chamada pela libpam com um handle válido; argumentos não usados.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_setcred(
    pamh: *mut c_void,
    flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    // No logout o DM apaga as credenciais: não é retomada.
    if flags & PAM_DELETE_CRED != 0 {
        return PAM_IGNORE;
    }
    guarded_hook(pamh)
}

/// # Safety
/// Chamada pela libpam com um handle válido; argumentos não usados.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_acct_mgmt(
    pamh: *mut c_void,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    guarded_hook(pamh)
}

/// # Safety
/// Chamada pela libpam com um handle válido; argumentos não usados.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_chauthtok(
    pamh: *mut c_void,
    flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    // A primeira passada (PAM_PRELIM_CHECK) só confere se dá para trocar; a senha nova vem na segunda.
    if flags & PAM_UPDATE_AUTHTOK != 0 {
        let pamh = pamh as *const c_void;
        let _ = std::panic::catch_unwind(|| password_changed(pamh));
    }
    PAM_IGNORE
}

/// # Safety
/// Chamada pela libpam; o módulo não participa da decisão de autenticação.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_authenticate(
    _pamh: *mut c_void,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    PAM_IGNORE
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;
    use std::thread;

    use super::*;

    #[test]
    fn tokens_reject_injection() {
        assert!(token_ok("maria@corp.example.com"));
        assert!(!token_ok("maria\nreclaim root"));
        assert!(!token_ok("maria root"));
        assert!(!token_ok(""));
        assert!(!token_ok(&"a".repeat(300)));
    }

    #[test]
    fn notify_speaks_the_line_protocol() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reclaim.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            let mut stream = stream;
            writeln!(stream, "ok").unwrap();
            line
        });
        assert!(notify(
            path.to_str().unwrap(),
            "maria",
            "kde",
            "-",
            Duration::from_secs(2)
        ));
        assert_eq!(server.join().unwrap(), "reclaim maria kde -\n");
    }

    #[test]
    fn full_agent_queue_does_not_hold_the_login() {
        use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cheio.sock");
        let addr = SocketAddrUnix::new(&path).unwrap();
        let listener = rustix::net::socket(AddressFamily::UNIX, SocketType::STREAM, None).unwrap();
        rustix::net::bind(&listener, &addr).unwrap();
        // Ninguém aceita, como no agente sem descritores: a fila enche com um punhado de conexões.
        rustix::net::listen(&listener, 1).unwrap();
        let mut held = Vec::new();
        loop {
            let fd = rustix::net::socket_with(
                AddressFamily::UNIX,
                SocketType::STREAM,
                SocketFlags::NONBLOCK,
                None,
            )
            .unwrap();
            if rustix::net::connect(&fd, &addr).is_err() {
                break;
            }
            held.push(fd);
            assert!(held.len() < 64, "a fila não encheu");
        }
        let started = std::time::Instant::now();
        let path = path.to_str().unwrap();
        assert!(!notify(path, "maria", "kde", "-", Duration::from_secs(5)));
        assert!(!offer_hash(
            path,
            "maria",
            "passwd",
            "senha",
            Duration::from_secs(5)
        ));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn missing_agent_or_silence_is_harmless() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ausente.sock");
        assert!(!notify(
            path.to_str().unwrap(),
            "maria",
            "kde",
            "-",
            Duration::from_millis(100)
        ));
        let _listener = UnixListener::bind(&path).unwrap();
        // Agente que aceita e não responde: o módulo desiste no prazo, sem travar o login.
        let started = std::time::Instant::now();
        assert!(!notify(
            path.to_str().unwrap(),
            "maria",
            "kde",
            "-",
            Duration::from_millis(200)
        ));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    /// Agente de mentira que responde `answer` à oferta e devolve o que recebeu.
    fn fake_agent(path: &std::path::Path, answer: &'static str) -> thread::JoinHandle<Vec<String>> {
        let listener = UnixListener::bind(path).unwrap();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut stream = stream;
            let mut lines = vec![String::new()];
            reader.read_line(&mut lines[0]).unwrap();
            write!(stream, "{answer}").unwrap();
            if answer == "yes\n" {
                let mut hash = String::new();
                reader.read_line(&mut hash).unwrap();
                lines.push(hash);
                writeln!(stream, "ok").unwrap();
            }
            lines
        })
    }

    #[test]
    fn hash_goes_only_after_the_agent_asks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reclaim.sock");
        let agent = fake_agent(&path, "yes\n");
        assert!(offer_hash(
            path.to_str().unwrap(),
            "maria",
            "passwd",
            "senha",
            Duration::from_secs(2)
        ));
        assert_eq!(
            agent.join().unwrap(),
            [
                "ntlm? maria passwd\n",
                // MD4 de "senha" em UTF-16LE, o mesmo do teste do `everydesk-pam-client`.
                "90eb12753d51c7c3ee2fe10fe224592f\n"
            ]
        );
    }

    #[test]
    fn account_without_own_server_endpoint_never_sees_the_hash() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reclaim.sock");
        let agent = fake_agent(&path, "no\n");
        assert!(!offer_hash(
            path.to_str().unwrap(),
            "maria",
            "kde",
            "senha",
            Duration::from_secs(2)
        ));
        assert_eq!(agent.join().unwrap(), ["ntlm? maria kde\n"]);
        // Sem agente, sem senha ou com usuário que quebraria a linha, nem conecta.
        assert!(!offer_hash(
            dir.path().join("ausente.sock").to_str().unwrap(),
            "maria",
            "kde",
            "senha",
            Duration::from_millis(100)
        ));
        assert!(!offer_hash(
            path.to_str().unwrap(),
            "maria",
            "kde",
            "",
            Duration::from_millis(100)
        ));
        assert!(!offer_hash(
            path.to_str().unwrap(),
            "maria\nreclaim root",
            "kde",
            "senha",
            Duration::from_millis(100)
        ));
    }

    #[test]
    fn null_handle_returns_ignore() {
        // SAFETY: handle nulo é tratado antes de qualquer acesso.
        let rc = unsafe { pam_sm_setcred(std::ptr::null_mut(), 0, 0, std::ptr::null()) };
        assert_eq!(rc, PAM_IGNORE);
        // SAFETY: idem.
        let rc = unsafe { pam_sm_acct_mgmt(std::ptr::null_mut(), 0, 0, std::ptr::null()) };
        assert_eq!(rc, PAM_IGNORE);
        // SAFETY: idem; logout (apagar credenciais) nem chega ao gancho.
        let rc =
            unsafe { pam_sm_setcred(std::ptr::null_mut(), PAM_DELETE_CRED, 0, std::ptr::null()) };
        assert_eq!(rc, PAM_IGNORE);
        // SAFETY: idem, nas duas passadas da troca de senha.
        let rc = unsafe { pam_sm_chauthtok(std::ptr::null_mut(), 0, 0, std::ptr::null()) };
        assert_eq!(rc, PAM_IGNORE);
        // SAFETY: idem.
        let rc = unsafe {
            pam_sm_chauthtok(
                std::ptr::null_mut(),
                PAM_UPDATE_AUTHTOK,
                0,
                std::ptr::null(),
            )
        };
        assert_eq!(rc, PAM_IGNORE);
    }
}
