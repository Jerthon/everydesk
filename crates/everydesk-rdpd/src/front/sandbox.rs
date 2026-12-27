//! Tranca da frente de rede (T-196, SPEC §6.18), antes de ela ler o primeiro byte do cliente. O
//! Landlock vai sem regra nenhuma: nenhum arquivo se abre e nenhuma porta TCP se liga ou se conecta; com
//! a ABI 6, também nada de socket abstrato nem de sinal para fora da tranca. Sem a parte de arquivos dele a
//! frente não sobe: leria a chave TLS e, pelo `/proc`, a memória do processo da sessão. O seccomp nega o que
//! o Landlock não cobre: criar socket (os barramentos são sockets de caminho, que ele não fecha), executar,
//! o `io_uring`, que passaria ao largo do filtro, mexer em outro processo do titular (memória, limites,
//! prioridade, sinais, pidfd), criar processo ou namespace e mudar modo, dono ou atributo de arquivo. Nada
//! disso barra o que já estava aberto: antes, a frente fecha o que herdou (`close_inherited`).

use anyhow::bail;
use landlock::{
    ABI, Access as _, AccessFs, AccessNet, Ruleset, RulesetAttr as _, RulesetStatus, Scope,
};
use rustix::process::{Resource, Rlimit};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch, sock_filter,
};

/// A versão conferida. Kernel mais velho fica com a parte que tiver, desde que feche os arquivos, e o
/// seccomp vale sempre.
const LANDLOCK_ABI: ABI = ABI::V6;

/// Teto de memória da frente: o que um parser do handshake juntasse sem limite para nela, antes de
/// apertar a sessão do titular. Uma conexão de verdade usa poucos MiB.
const MAX_DATA: u64 = 128 * 1024 * 1024;

/// Negadas com `EPERM`, e não com a morte do processo: biblioteca que tente uma delas recebe erro.
const DENIED: &[libc::c_long] = &[
    libc::SYS_socket,
    libc::SYS_socketpair,
    libc::SYS_connect,
    libc::SYS_bind,
    libc::SYS_listen,
    libc::SYS_accept,
    libc::SYS_accept4,
    libc::SYS_execve,
    libc::SYS_execveat,
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_process_madvise,
    libc::SYS_kcmp,
    libc::SYS_kill,
    libc::SYS_tkill,
    libc::SYS_pidfd_open,
    libc::SYS_pidfd_send_signal,
    libc::SYS_pidfd_getfd,
    libc::SYS_setpriority,
    libc::SYS_sched_setscheduler,
    libc::SYS_sched_setparam,
    libc::SYS_sched_setattr,
    libc::SYS_sched_setaffinity,
    libc::SYS_ioprio_set,
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_userfaultfd,
    libc::SYS_unshare,
    libc::SYS_setns,
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_chroot,
    libc::SYS_open_tree,
    libc::SYS_move_mount,
    libc::SYS_fsopen,
    libc::SYS_fsmount,
    libc::SYS_keyctl,
    libc::SYS_add_key,
    libc::SYS_request_key,
    // Repetem o Landlock, para valer também onde ele só cobre parte; modo, dono, datas e atributos de
    // arquivo ele não cobre em versão nenhuma.
    libc::SYS_openat,
    libc::SYS_openat2,
    libc::SYS_open_by_handle_at,
    libc::SYS_truncate,
    libc::SYS_fchmodat,
    libc::SYS_fchmodat2,
    libc::SYS_fchownat,
    libc::SYS_utimensat,
    libc::SYS_setxattr,
    libc::SYS_lsetxattr,
    libc::SYS_removexattr,
    libc::SYS_lremovexattr,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_open,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_creat,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_fork,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_vfork,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_chmod,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_chown,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_lchown,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_utime,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_utimes,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_futimesat,
];

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7;
/// Do `asm-generic/fcntl.h`; o crate `libc` não os tem.
const F_SETSIG: libc::c_int = 10;
const F_SETOWN_EX: libc::c_int = 15;
/// Bit das chamadas da ABI x32: a mesma arquitetura no seccomp, com números próprios que nenhuma regra
/// por número alcança.
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// Fecha o que a frente herdou além da entrada e das saídas padrão. O processo da sessão abre tudo com
/// `CLOEXEC`, mas uma biblioteca dele (um módulo do PAM, o PipeWire) que esquecesse um socket do
/// barramento o deixaria passar pela tranca.
#[allow(unsafe_code)]
pub fn close_inherited() -> std::io::Result<()> {
    // SAFETY: chamada no começo da frente, antes de ela abrir qualquer descritor: acima do 2, nada no
    // processo é dono de descritor, e nenhum objeto fica apontando para um descritor fechado.
    if unsafe { libc::close_range(3, libc::c_uint::MAX, 0) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Vale para a thread que chama e para as que ela criar depois: a frente se tranca antes de o
/// runtime ter outra thread.
pub fn enter() -> anyhow::Result<RulesetStatus> {
    rustix::process::setrlimit(
        Resource::Data,
        Rlimit {
            current: Some(MAX_DATA),
            maximum: Some(MAX_DATA),
        },
    )?;
    rustix::thread::set_no_new_privs(true)?;
    let landlock = Ruleset::default()
        .handle_access(AccessFs::from_all(LANDLOCK_ABI))?
        .handle_access(AccessNet::from_all(LANDLOCK_ABI))?
        .scope(Scope::from_all(LANDLOCK_ABI))?
        .create()?
        .restrict_self()?
        .ruleset;
    if landlock == RulesetStatus::NotEnforced {
        bail!("kernel sem Landlock: a frente não sobe sem a tranca dos arquivos");
    }
    seccompiler::apply_filter(&denied()?)?;
    seccompiler::apply_filter(&without_clone3_and_x32())?;
    Ok(landlock)
}

fn denied() -> anyhow::Result<BpfProgram> {
    let me = u64::from(
        rustix::process::getpid()
            .as_raw_nonzero()
            .get()
            .unsigned_abs(),
    );
    let arg = |index, op, value| SeccompCondition::new(index, SeccompCmpArgLen::Dword, op, value);
    let only = |condition: SeccompCondition| SeccompRule::new(vec![condition]);
    let mut rules: std::collections::BTreeMap<i64, Vec<SeccompRule>> =
        DENIED.iter().map(|&call| (call, Vec::new())).collect();
    // Sinal, fila de sinal e limites só no próprio processo: com o mesmo UID, o kernel deixaria a frente
    // parar a sessão ou dar a ela um segundo de CPU, e com ela o desktop do titular.
    for call in [
        libc::SYS_tgkill,
        libc::SYS_rt_sigqueueinfo,
        libc::SYS_rt_tgsigqueueinfo,
    ] {
        rules.insert(call, vec![only(arg(0, SeccompCmpOp::Ne, me)?)?]);
    }
    rules.insert(
        libc::SYS_prlimit64,
        vec![SeccompRule::new(vec![
            arg(0, SeccompCmpOp::Ne, 0)?,
            arg(0, SeccompCmpOp::Ne, me)?,
        ])?],
    );
    // Dono do descritor e sinal de E/S apontariam o SIGIO para outro processo.
    rules.insert(
        libc::SYS_fcntl,
        [libc::F_SETOWN, F_SETOWN_EX, F_SETSIG]
            .into_iter()
            .map(|cmd| only(arg(1, SeccompCmpOp::Eq, u64::from(cmd.unsigned_abs()))?))
            .collect::<Result<_, _>>()?,
    );
    // Só thread nova: processo filho escaparia do prazo e do sinal de morte junto com a sessão.
    rules.insert(
        libc::SYS_clone,
        vec![only(SeccompCondition::new(
            0,
            SeccompCmpArgLen::Qword,
            SeccompCmpOp::MaskedEq(u64::from(libc::CLONE_THREAD.unsigned_abs())),
            0,
        )?)?],
    );
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM.unsigned_abs()),
        TargetArch::try_from(std::env::consts::ARCH)?,
    )?;
    Ok(filter.try_into()?)
}

/// Filtro à parte, escrito à mão porque o `seccompiler` só compara números exatos: o `clone3` volta
/// `ENOSYS`, para a glibc criar a thread pelo `clone`, que o outro filtro confere, e a ABI x32 volta `EPERM`.
fn without_clone3_and_x32() -> BpfProgram {
    const LOAD_WORD: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
    const JUMP_EQ: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
    const JUMP_GE: u16 = 0x35; // BPF_JMP | BPF_JGE | BPF_K
    const RETURN: u16 = 0x06; // BPF_RET | BPF_K
    const NR: u32 = 0; // offsetof(struct seccomp_data, nr)
    const ARCH: u32 = 4; // offsetof(struct seccomp_data, arch)
    let step = |code, jt, jf, k| sock_filter { code, jt, jf, k };
    let clone3 = u32::try_from(libc::SYS_clone3).unwrap_or(u32::MAX);
    vec![
        step(LOAD_WORD, 0, 0, ARCH),
        step(JUMP_EQ, 0, 4, AUDIT_ARCH),
        step(LOAD_WORD, 0, 0, NR),
        step(JUMP_GE, 3, 0, X32_SYSCALL_BIT),
        step(JUMP_EQ, 0, 1, clone3),
        step(
            RETURN,
            0,
            0,
            libc::SECCOMP_RET_ERRNO | libc::ENOSYS.unsigned_abs(),
        ),
        step(RETURN, 0, 0, libc::SECCOMP_RET_ALLOW),
        step(
            RETURN,
            0,
            0,
            libc::SECCOMP_RET_ERRNO | libc::EPERM.unsigned_abs(),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::os::fd::AsRawFd as _;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::process::Command;

    use super::*;

    const DIR: &str = "EVERYDESK_FRONT_SANDBOX_DIR";
    const TCP: &str = "EVERYDESK_FRONT_SANDBOX_TCP";
    const LEAKED: &str = "EVERYDESK_FRONT_SANDBOX_LEAKED";

    fn locked_child(dir: &Path, tcp: SocketAddr, leaked: &str) {
        let leaked = format!("/proc/self/fd/{leaked}");
        assert!(
            std::fs::read_link(&leaked).is_ok(),
            "o socket herdado chega aberto"
        );
        close_inherited().unwrap();
        assert!(std::fs::read_link(&leaked).is_err());

        let landlock = enter().unwrap();

        // Kernel sem a ABI 6 (sem o escopo) ainda fecha arquivo e TCP.
        assert_ne!(landlock, RulesetStatus::NotEnforced);
        let file = dir.join("chave");
        assert_eq!(
            std::fs::read(&file).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        assert!(std::fs::read("/proc/self/status").is_err());
        assert!(std::fs::read_dir(dir).is_err());
        assert!(std::fs::write(dir.join("novo"), "x").is_err());
        assert_eq!(
            UnixStream::connect(dir.join("bus")).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            TcpStream::connect(tcp).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        assert!(UnixStream::pair().is_err());
        assert!(Command::new("/bin/true").status().is_err());
        out_of_reach(dir);
        // O que já estava aberto segue valendo: é assim que a frente fala com o cliente.
        eprintln!("saída de erro ainda aberta");
    }

    /// Outro processo do titular (aqui, o executor dos testes) e o modo dos arquivos ficam fora de alcance;
    /// a frente segue criando thread, lendo os próprios limites e mandando sinal a si mesma.
    #[allow(unsafe_code)]
    fn out_of_reach(dir: &Path) {
        use std::os::unix::fs::PermissionsExt as _;
        let parent = libc::c_long::from(rustix::process::getppid().unwrap().as_raw_nonzero().get());
        let me = libc::c_long::from(rustix::process::getpid().as_raw_nonzero().get());
        let errno = |result: libc::c_long| match result {
            -1 => std::io::Error::last_os_error().raw_os_error(),
            _ => Some(0),
        };
        let mut limit = libc::rlimit64 {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let nofile = libc::c_long::from(libc::RLIMIT_NOFILE);
        let x32_getpid = libc::c_long::from(X32_SYSCALL_BIT) | libc::SYS_getpid;
        // SAFETY: nenhuma chamada muda nada mesmo se passasse: leitura de limite, sinal 0 (só confere se o
        // processo existe), argumentos que o kernel recusaria e um `F_SETOWN` na saída de erro. O errno de
        // cada uma se lê logo depois dela.
        let cases = unsafe {
            let none = std::ptr::null::<libc::rlimit64>();
            let read = &raw mut limit;
            let (zero, stderr) = (libc::c_long::from(0), libc::c_long::from(2));
            let setown = libc::c_long::from(libc::F_SETOWN);
            let process = libc::c_long::from(libc::PRIO_PROCESS);
            [
                (
                    errno(libc::syscall(
                        libc::SYS_prlimit64,
                        parent,
                        nofile,
                        none,
                        read,
                    )),
                    libc::EPERM,
                ),
                (
                    errno(libc::syscall(libc::SYS_prlimit64, zero, nofile, none, read)),
                    0,
                ),
                (
                    errno(libc::syscall(libc::SYS_tgkill, parent, parent, zero)),
                    libc::EPERM,
                ),
                (
                    errno(libc::syscall(libc::SYS_tkill, parent, zero)),
                    libc::EPERM,
                ),
                (
                    errno(libc::syscall(libc::SYS_pidfd_open, parent, zero)),
                    libc::EPERM,
                ),
                (
                    errno(libc::syscall(libc::SYS_fcntl, stderr, setown, parent)),
                    libc::EPERM,
                ),
                (
                    errno(libc::syscall(libc::SYS_setpriority, process, zero, zero)),
                    libc::EPERM,
                ),
                (
                    errno(libc::syscall(
                        libc::SYS_clone3,
                        std::ptr::null::<u8>(),
                        zero,
                    )),
                    libc::ENOSYS,
                ),
                (errno(libc::syscall(x32_getpid)), libc::EPERM),
            ]
        };
        let tid = libc::c_long::from(rustix::thread::gettid().as_raw_nonzero().get());
        for (n, (got, expected)) in cases.into_iter().enumerate() {
            assert_eq!(got, Some(expected), "caso {n}");
        }
        // SAFETY: sinal 0 para a própria thread só confere que ela existe.
        let own = unsafe { libc::syscall(libc::SYS_tgkill, me, tid, libc::c_long::from(0)) };
        assert_eq!(errno(own), Some(0));
        assert_eq!(std::thread::spawn(|| 7).join().unwrap(), 7);
        let chmod =
            // nosemgrep: everydesk-world-writable-mode (o teste prova que a sandbox recusa)
            std::fs::set_permissions(dir.join("chave"), std::fs::Permissions::from_mode(0o666));
        assert_eq!(chmod.unwrap_err().kind(), ErrorKind::PermissionDenied);
    }

    /// A tranca não se desfaz: o teste roda de novo num processo à parte, o próprio executável de
    /// teste, e confere lá dentro. O socket de caminho faz o papel do barramento da sessão, e o arquivo,
    /// o do `$HOME`; o socket sem `CLOEXEC`, o de um barramento que uma biblioteca deixasse vazar.
    #[test]
    fn locked_front_opens_no_file_creates_no_socket_and_runs_nothing() {
        if let (Some(dir), Some(tcp), Some(leaked)) = (
            std::env::var_os(DIR),
            std::env::var(TCP).ok(),
            std::env::var(LEAKED).ok(),
        ) {
            locked_child(Path::new(&dir), tcp.parse().unwrap(), &leaked);
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("chave"), "segredo").unwrap();
        let _bus = UnixListener::bind(dir.path().join("bus")).unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let (leaked, _peer) = UnixStream::pair().unwrap();
        rustix::io::fcntl_setfd(&leaked, rustix::io::FdFlags::empty()).unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "front::sandbox::tests::locked_front_opens_no_file_creates_no_socket_and_runs_nothing",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(DIR, dir.path())
            .env(TCP, tcp.local_addr().unwrap().to_string())
            .env(LEAKED, leaked.as_raw_fd().to_string())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        assert!(stderr.contains("saída de erro ainda aberta"), "{stderr}");
    }
}
