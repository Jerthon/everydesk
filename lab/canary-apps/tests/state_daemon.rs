// Nos auxiliares de teste, unwrap é a forma de falhar o teste com o erro original.
#![allow(clippy::unwrap_used)]

use std::io::Read;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use serde_json::Value;

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn(socket: &Path) -> Daemon {
    let child = Command::new(env!("CARGO_BIN_EXE_ed-canary-state"))
        .arg("--socket")
        .arg(socket)
        .stderr(Stdio::null())
        .spawn()
        .expect("iniciando ed-canary-state");
    let daemon = Daemon(child);
    let deadline = Instant::now() + Duration::from_secs(10);
    while UnixStream::connect(socket).is_err() {
        assert!(Instant::now() < deadline, "socket não apareceu a tempo");
        sleep(Duration::from_millis(20));
    }
    daemon
}

fn query(socket: &Path) -> Value {
    let mut stream = UnixStream::connect(socket).unwrap();
    let mut text = String::new();
    stream.read_to_string(&mut text).unwrap();
    serde_json::from_str(text.trim()).unwrap()
}

#[test]
fn responde_estado_com_contador_monotonico_e_documento_estavel() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("canario.sock");
    let daemon = spawn(&socket);

    let first = query(&socket);
    sleep(Duration::from_millis(350));
    let second = query(&socket);

    assert_eq!(first["pid"], u64::from(daemon.0.id()));
    assert_eq!(first["pid"], second["pid"]);
    assert_eq!(first["starttime_ticks"], second["starttime_ticks"]);
    assert_eq!(first["doc_sha256"], second["doc_sha256"]);
    assert_eq!(first["doc_sha256"].as_str().unwrap().len(), 64);
    assert!(second["counter"].as_u64().unwrap() >= first["counter"].as_u64().unwrap() + 2);
    assert!(second["uptime_ms"].as_u64().unwrap() > first["uptime_ms"].as_u64().unwrap());

    let meta = std::fs::metadata(&socket).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
}

#[test]
fn segunda_instancia_nao_rouba_o_socket() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("canario.sock");
    let _daemon = spawn(&socket);
    let status = Command::new(env!("CARGO_BIN_EXE_ed-canary-state"))
        .arg("--socket")
        .arg(&socket)
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!status.success());
    assert!(UnixStream::connect(&socket).is_ok());
}

#[test]
fn nao_sobrescreve_arquivo_comum_no_caminho_do_socket() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nao-e-socket");
    std::fs::write(&path, b"conteudo sintetico").unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_ed-canary-state"))
        .arg("--socket")
        .arg(&path)
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!status.success());
    assert_eq!(std::fs::read(&path).unwrap(), b"conteudo sintetico");
}

#[test]
fn reaproveita_socket_orfao() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("canario.sock");
    drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
    // O filho que outro teste cria ao mesmo tempo herda o socket até o exec, e a conexão ainda seria aceita.
    while UnixStream::connect(&socket).is_ok() {
        sleep(Duration::from_millis(5));
    }
    let _daemon = spawn(&socket);
    assert!(query(&socket)["pid"].is_u64());
}
