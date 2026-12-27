//! Servidor RDP de teste como subprocesso (`crates/rdp-test-server`), para os testes de loopback
//! dos motores e da CLI, e o binário do servidor próprio (`crates/everydesk-rdpd`, ADR-027) para
//! os testes de ponta a ponta dele. Os dois ficam em workspaces próprios porque o `ironrdp-server`
//! publicado ainda usa a família antiga do IronRDP; rodar como processo separado evita conflito de
//! versões no grafo. Só existe com a feature `testing`, nunca em build de produção.

use std::io::{BufRead as _, BufReader};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

/// O que o motor IronRDP tocaria (o canal esquerdo): no build de teste, o alto-falante é este.
pub static PLAYED_SOUND: Mutex<Vec<i16>> = Mutex::new(Vec::new());

/// Credencial fixa do servidor de teste (só existe em loopback).
pub const TEST_USER: &str = "laboratorio";
pub const TEST_PASSWORD: &str = "senha-de-teste-loopback";

#[derive(Debug, Clone, Default)]
pub struct TestServerOptions {
    pub size: Option<(u16, u16)>,
    pub resize_to: Option<(u16, u16)>,
    /// Bloco redesenhado: (x, y, lado).
    pub block: Option<(u16, u16, u16)>,
    /// Cor do bloco em BGRA.
    pub color: Option<[u8; 4]>,
    pub interval_ms: Option<u64>,
    pub user: Option<String>,
    pub password: Option<String>,
    /// Manda um cursor conhecido, depois "escondido", o mesmo pelo cache e o padrão.
    pub pointer: bool,
}

#[derive(Debug)]
pub struct TestServer {
    pub addr: SocketAddr,
    /// Todas as portas, na ordem do `--listen`; a primeira é a de `addr`.
    pub ports: Vec<u16>,
    pub fingerprint: String,
    /// Inputs recebidos pelo servidor, no formato `Debug` dos eventos do IronRDP.
    pub inputs: Arc<Mutex<Vec<String>>>,
    child: Child,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl TestServer {
    pub fn inputs(&self) -> Vec<String> {
        self.inputs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// Compila (uma vez por processo) e inicia o servidor; entra em pânico com motivo claro se
/// não conseguir, porque é infraestrutura de teste.
pub fn spawn_test_server(options: &TestServerOptions) -> TestServer {
    let mut command = Command::new(binary());
    if let Some((w, h)) = options.size {
        command.args(["--size", &format!("{w}x{h}")]);
    }
    if let Some((w, h)) = options.resize_to {
        command.args(["--resize-to", &format!("{w}x{h}")]);
    }
    if let Some((x, y, side)) = options.block {
        command.args(["--block", &format!("{x},{y},{side}")]);
    }
    if let Some(color) = options.color {
        command.args(["--color", &hex::encode(color)]);
    }
    if let Some(ms) = options.interval_ms {
        command.args(["--interval-ms", &ms.to_string()]);
    }
    if let Some(user) = &options.user {
        command.args(["--user", user]);
    }
    if let Some(password) = &options.password {
        command.args(["--password", password]);
    }
    if options.pointer {
        command.arg("--pointer");
    }
    let child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap_or_else(|e| panic!("não foi possível iniciar o servidor de teste: {e}"));
    attach(child)
}

/// Acompanha um servidor já iniciado com a entrada e a saída padrão em pipe: espera
/// `READY port=<porta> [ports=<porta>,...] sha256=<impressão>` e junta as linhas `INPUT <evento>`. O `rdp-test-server`
/// e o `everydesk-rdpd --test-mode` falam esse mesmo protocolo.
pub fn attach(mut child: Child) -> TestServer {
    let stdout = child.stdout.take().expect("stdout do servidor de teste");
    let inputs = Arc::new(Mutex::new(Vec::new()));
    let (ready_tx, ready_rx) = mpsc::channel();
    let sink = Arc::clone(&inputs);
    std::thread::spawn(move || {
        let mut ready = Some(ready_tx);
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if let Some(rest) = line.strip_prefix("READY ") {
                if let Some(tx) = ready.take() {
                    let _ = tx.send(rest.to_owned());
                }
            } else if let Some(event) = line.strip_prefix("INPUT ") {
                sink.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(event.to_owned());
            }
        }
    });
    let ready = ready_rx
        .recv_timeout(Duration::from_secs(60))
        .expect("servidor de teste não ficou pronto");
    let mut port = None;
    let mut ports = Vec::new();
    let mut fingerprint = None;
    for field in ready.split_whitespace() {
        if let Some(value) = field.strip_prefix("port=") {
            port = value.parse().ok();
        } else if let Some(value) = field.strip_prefix("ports=") {
            ports = value.split(',').filter_map(|p| p.parse().ok()).collect();
        } else if let Some(value) = field.strip_prefix("sha256=") {
            fingerprint = Some(value.to_owned());
        }
    }
    let port: u16 = port.expect("porta do servidor de teste");
    if ports.is_empty() {
        ports.push(port);
    }
    TestServer {
        addr: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        ports,
        fingerprint: fingerprint.expect("impressão do servidor de teste"),
        inputs,
        child,
    }
}

fn binary() -> PathBuf {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY
        .get_or_init(|| build_side_workspace("rdp-test-server", "EVERYDESK_RDP_TEST_SERVER", &[]))
        .clone()
}

/// Binário do `everydesk-rdpd`, compilado uma vez por processo.
pub fn rdpd_binary() -> PathBuf {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY
        .get_or_init(|| {
            build_side_workspace(
                "everydesk-rdpd",
                "EVERYDESK_RDPD",
                &["--no-default-features"],
            )
        })
        .clone()
}

/// Compila `crates/<name>` (workspace próprio, binário de mesmo nome) num diretório de destino
/// separado, para não disputar o lock nem o cache do workspace principal. A variável `env_override`
/// aponta para um binário pronto (CI). O `everydesk-rdpd` compila sem a captura, que exige os -devel do
/// PipeWire: a tela sintética basta aqui, e o binário completo vem por `EVERYDESK_RDPD`.
fn build_side_workspace(name: &str, env_override: &str, cargo_args: &[&str]) -> PathBuf {
    if let Some(path) = std::env::var_os(env_override) {
        return PathBuf::from(path);
    }
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("raiz do repositório");
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map_or_else(|| root.join("target"), PathBuf::from)
        .join(name);
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let status = Command::new(cargo)
        .args(["build", "--quiet"])
        .args(cargo_args)
        .arg("--manifest-path")
        .arg(root.join("crates").join(name).join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target)
        .status()
        .unwrap_or_else(|e| panic!("cargo para compilar {name}: {e}"));
    assert!(status.success(), "falha ao compilar crates/{name}");
    target.join("debug").join(name)
}
