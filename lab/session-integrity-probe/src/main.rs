//! Sonda de integridade de sessão: prova que o handoff
//! preserva a mesma sessão logind, os mesmos processos e o estado dos apps.
//! Lê logind pelo `loginctl` para não depender de D-Bus em Rust na bancada.

mod diff;
mod parse;
mod snapshot;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};

const CANARY_SOCKET: &str = "everydesk-canary-state.sock";

#[derive(Debug, Parser)]
#[command(
    name = "ed-session-probe",
    about = "Sonda de integridade de sessão"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Registra sessão logind, processos, conectores DRM e canário de estado
    Snapshot {
        /// UID do titular da sessão protegida
        #[arg(long)]
        uid: u32,
        /// ID logind da sessão alvo (padrão: a sessão gráfica do UID no seat0)
        #[arg(long)]
        session: Option<String>,
        /// Socket do canário de estado (padrão: /run/user/<uid>/everydesk-canary-state.sock)
        #[arg(long)]
        canary_socket: Option<PathBuf>,
        /// Arquivo JSON de saída
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Compara dois snapshots; código de saída 1 se a integridade foi violada
    Diff {
        before: PathBuf,
        after: PathBuf,
        /// Relatório JSON (padrão: saída padrão); o resumo legível vai para stderr
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

// 1 é reservado para "integridade violada"; erro da própria sonda é 2, para
// que a automação não confunda ferramenta quebrada com falha do produto.
fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("erro: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Command::Snapshot {
            uid,
            session,
            canary_socket,
            output,
        } => {
            if let Some(id) = &session {
                parse::validate_session_id(id)?;
            }
            let opts = snapshot::Options {
                uid,
                session,
                canary_socket: canary_socket
                    .unwrap_or_else(|| PathBuf::from(format!("/run/user/{uid}/{CANARY_SOCKET}"))),
            };
            let snap = snapshot::take(&opts)?;
            // O arquivo é gravado mesmo sem alvo: o snapshot final de um handoff
            // que destruiu a sessão é justamente a evidência da falha.
            if let Some(err) = &snap.target_error {
                eprintln!("aviso: sem sessão alvo: {err}");
            }
            if let Some(err) = &snap.canary_error {
                eprintln!("aviso: canário de estado indisponível: {err}");
            }
            let mut json = serde_json::to_vec_pretty(&snap)?;
            json.push(b'\n');
            fs::write(&output, json).with_context(|| format!("gravando {}", output.display()))?;
            eprintln!(
                "snapshot: sessão alvo {}, {} sessão(ões) do UID, {} processo(s), {} conector(es) → {}",
                snap.target.as_ref().map_or("-", |t| t.id.as_str()),
                snap.uid_sessions.len(),
                snap.processes.len(),
                snap.drm_connectors.len(),
                output.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::Diff {
            before,
            after,
            output,
        } => {
            let report = diff::diff(&load(&before)?, &load(&after)?);
            let json = serde_json::to_string_pretty(&report)?;
            match output {
                Some(path) => fs::write(&path, json + "\n")
                    .with_context(|| format!("gravando {}", path.display()))?,
                None => println!("{json}"),
            }
            eprint!("{}", report.summary());
            Ok(if report.passed() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
    }
}

fn load(path: &Path) -> Result<snapshot::Snapshot> {
    let text = fs::read_to_string(path).with_context(|| format!("lendo {}", path.display()))?;
    let snap: snapshot::Snapshot = serde_json::from_str(&text)
        .with_context(|| format!("snapshot inválido: {}", path.display()))?;
    if snap.schema != snapshot::SCHEMA {
        bail!(
            "{}: schema {} incompatível (esperado {})",
            path.display(),
            snap.schema,
            snapshot::SCHEMA
        );
    }
    Ok(snap)
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    #[test]
    fn definicao_da_cli_e_consistente() {
        super::Cli::command().debug_assert();
    }
}
