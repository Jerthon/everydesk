//! Canário de estado: simula trabalho não salvo na sessão protegida.
//! Se a sessão for recriada durante o handoff, PID, starttime ou documento mudam.

use std::io::Write;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::Parser;
use serde::Serialize;
use sha2::{Digest, Sha256};

const SOCKET_NAME: &str = "everydesk-canary-state.sock";
const TICK: Duration = Duration::from_millis(100);

#[derive(Debug, Parser)]
#[command(
    about = "Canário de estado: documento não salvo e contador em memória servidos por socket Unix"
)]
struct Args {
    /// Caminho do socket (padrão: $XDG_RUNTIME_DIR/everydesk-canary-state.sock)
    #[arg(long)]
    socket: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
struct StateReport {
    pid: u32,
    starttime_ticks: u64,
    uptime_ms: u64,
    counter: u64,
    doc_sha256: String,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let socket_path = match args.socket {
        Some(path) => path,
        None => {
            let runtime = std::env::var_os("XDG_RUNTIME_DIR")
                .context("XDG_RUNTIME_DIR ausente; informe --socket")?;
            PathBuf::from(runtime).join(SOCKET_NAME)
        }
    };

    let started = Instant::now();
    let pid = std::process::id();
    let starttime_ticks = own_starttime()?;
    let document = synthetic_document(pid, starttime_ticks);
    let counter = Arc::new(AtomicU64::new(0));
    spawn_ticker(Arc::clone(&counter));

    let listener = bind_socket(&socket_path)?;
    eprintln!(
        "{}",
        serde_json::json!({
            "event": "start",
            "pid": pid,
            "starttime_ticks": starttime_ticks,
            "socket": socket_path,
        })
    );

    for stream in listener.incoming() {
        let report = StateReport {
            pid,
            starttime_ticks,
            uptime_ms: started.elapsed().as_millis() as u64,
            counter: counter.load(Ordering::Relaxed),
            // Recalculado a cada consulta para provar que o documento continua
            // íntegro na memória, e não apenas que o hash foi guardado.
            doc_sha256: hex::encode(Sha256::digest(document.as_bytes())),
        };
        if let Err(err) = stream
            .map_err(anyhow::Error::from)
            .and_then(|s| reply(s, &report))
        {
            eprintln!("falha ao atender cliente: {err:#}");
        }
    }
    Ok(())
}

fn reply(mut stream: UnixStream, report: &StateReport) -> Result<()> {
    // Um cliente travado não pode bloquear o laço de atendimento.
    stream.set_write_timeout(Some(Duration::from_secs(1)))?;
    let mut line = serde_json::to_vec(report)?;
    line.push(b'\n');
    stream.write_all(&line)?;
    Ok(())
}

fn spawn_ticker(counter: Arc<AtomicU64>) {
    thread::spawn(move || {
        // Prazo absoluto: o atraso de cada sleep não se acumula no contador.
        let mut deadline = Instant::now();
        loop {
            deadline += TICK;
            thread::sleep(deadline.saturating_duration_since(Instant::now()));
            counter.fetch_add(1, Ordering::Relaxed);
        }
    });
}

fn own_starttime() -> Result<u64> {
    let stat = std::fs::read_to_string("/proc/self/stat").context("lendo /proc/self/stat")?;
    // O comm pode conter espaços e parênteses; os campos só são confiáveis após o último ')'.
    let rest = stat
        .rsplit_once(')')
        .map(|(_, rest)| rest)
        .context("formato inesperado de /proc/self/stat")?;
    let field = rest
        .split_whitespace()
        .nth(19)
        .context("campo 22 (starttime) ausente")?;
    field.parse().context("starttime inválido")
}

fn bind_socket(path: &Path) -> Result<UnixListener> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_socket() {
            bail!(
                "{} existe e não é um socket; recusando sobrescrever",
                path.display()
            );
        }
        if UnixStream::connect(path).is_ok() {
            bail!("outro canário já atende em {}", path.display());
        }
        std::fs::remove_file(path)
            .with_context(|| format!("removendo socket órfão {}", path.display()))?;
    }
    let listener =
        UnixListener::bind(path).with_context(|| format!("criando {}", path.display()))?;
    // XDG_RUNTIME_DIR já é 0700, mas --socket pode apontar para outro diretório.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

// Conteúdo aleatório por instância: um canário reiniciado gera outro documento,
// o que denuncia perda de estado mesmo se PID e starttime coincidissem por acaso.
fn synthetic_document(pid: u32, starttime: u64) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or_default();
    let mut state = nanos ^ (u64::from(pid) << 32) ^ starttime;
    let mut next = move || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    let mut doc =
        String::from("EveryDesk: documento sintético do canário de estado (sem dados reais)\n");
    for line in 1..=64 {
        doc.push_str(&format!(
            "linha {line:03}: {:016x}{:016x}\n",
            next(),
            next()
        ));
    }
    doc
}
