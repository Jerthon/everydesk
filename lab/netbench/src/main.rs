//! `ed-netbench`: aplica cada perfil de rede num namespace de rede sem root
//! (`unshare -rn`, só o loopback do próprio namespace é afetado) e mede o cliente contra um
//! servidor RDP em processo. Nada na rede do host muda.

mod probe;
mod profiles;
mod report;

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use anyhow::{Context as _, bail};
use clap::{Parser, Subcommand};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::probe::{ProbeConfig, ProbeResult};
use crate::profiles::NetProfile;

const DEFAULT_PROFILES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../netem/profiles.conf");
const DEFAULT_SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../netem/netem-profile.sh");
const SERVER_NAME: &str = "ed-netbench-server";

#[derive(Debug, Parser)]
#[command(name = "ed-netbench", about = "Bancada de rede do EveryDesk (T-310)")]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Lista os perfis do arquivo.
    List {
        #[arg(long, default_value = DEFAULT_PROFILES)]
        profiles_file: PathBuf,
    },
    /// Mede cada perfil num namespace próprio e grava netbench.json e netbench.csv.
    Run {
        #[arg(long, default_value = DEFAULT_PROFILES)]
        profiles_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SCRIPT)]
        netem_script: PathBuf,
        /// Perfis separados por vírgula; vazio = todos.
        #[arg(long, value_delimiter = ',')]
        only: Vec<String>,
        #[arg(long, default_value_t = 8)]
        duration_secs: u64,
        #[arg(long, default_value = "netbench-saida")]
        out: PathBuf,
        /// Binário do servidor de marcadores (`lab/netbench-server`); padrão: ao lado deste.
        #[arg(long, env = "NETBENCH_SERVER")]
        server_bin: Option<PathBuf>,
    },
    /// Uso interno do `run`, já dentro do namespace: aplica o perfil e mede uma vez.
    Probe {
        #[arg(long)]
        profile: Option<String>,
        #[arg(long, default_value = DEFAULT_PROFILES)]
        profiles_file: PathBuf,
        #[arg(long, default_value = DEFAULT_SCRIPT)]
        netem_script: PathBuf,
        #[arg(long, default_value_t = 8)]
        duration_secs: u64,
        #[arg(long, env = "NETBENCH_SERVER")]
        server_bin: Option<PathBuf>,
    },
}

/// Com `CARGO_TARGET_DIR` compartilhado, os dois binários saem no mesmo diretório.
fn server_binary(explicit: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    let path = match explicit {
        Some(path) => path,
        None => std::env::current_exe()?
            .parent()
            .context("diretório do executável")?
            .join(SERVER_NAME),
    };
    if !path.is_file() {
        bail!(
            "servidor de marcadores não encontrado em {}: compile `lab/netbench-server` e use \
             --server-bin ou NETBENCH_SERVER",
            path.display()
        );
    }
    Ok(path)
}

fn load(path: &Path) -> anyhow::Result<Vec<NetProfile>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("lendo perfis em {}", path.display()))?;
    profiles::parse(&text)
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("erro: {error:#}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> anyhow::Result<ExitCode> {
    match cli.command {
        Cmd::List { profiles_file } => {
            println!(
                "{:<14} {:>10} {:>7} {:>10} {:>10}",
                "perfil", "taxa_kbit", "rtt_ms", "jitter_ms", "perda_pct"
            );
            for p in load(&profiles_file)? {
                println!(
                    "{:<14} {:>10} {:>7} {:>10} {:>10}",
                    p.name, p.rate_kbit, p.rtt_ms, p.jitter_ms, p.loss_pct
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Probe {
            profile,
            profiles_file,
            netem_script,
            duration_secs,
            server_bin,
        } => {
            let server = server_binary(server_bin)?;
            let selected = match profile {
                Some(name) => {
                    let found = load(&profiles_file)?
                        .into_iter()
                        .find(|p| p.name == name)
                        .with_context(|| format!("perfil desconhecido: {name}"))?;
                    apply_profile(&found, &profiles_file, &netem_script)?;
                    Some(found)
                }
                None => None,
            };
            let mut result = probe::measure(
                selected,
                &server,
                &ProbeConfig {
                    duration: Duration::from_secs(duration_secs),
                    ..ProbeConfig::default()
                },
            )?;
            result.netem_applied = result.profile.is_some();
            println!("{}", serde_json::to_string(&result)?);
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Run {
            profiles_file,
            netem_script,
            only,
            duration_secs,
            out,
            server_bin,
        } => {
            let server = server_binary(server_bin)?;
            let all = load(&profiles_file)?;
            let selected: Vec<NetProfile> = if only.is_empty() {
                all
            } else {
                for name in &only {
                    if !all.iter().any(|p| &p.name == name) {
                        bail!("perfil desconhecido: {name}");
                    }
                }
                all.into_iter().filter(|p| only.contains(&p.name)).collect()
            };
            let mut results = Vec::new();
            for profile in &selected {
                eprintln!("medindo {} ...", profile.name);
                let result = probe_in_namespace(
                    profile,
                    &profiles_file,
                    &netem_script,
                    &server,
                    duration_secs,
                )
                .unwrap_or_else(|error| ProbeResult {
                    profile: Some(profile.clone()),
                    error: Some(format!("{error:#}")),
                    ..ProbeResult::default()
                });
                eprintln!(
                    "  conectou={} fps={:.1} input_p95={} travamentos={}",
                    result.connected,
                    result.fps,
                    result
                        .input_latency_ms
                        .p95
                        .map_or_else(|| "-".to_owned(), |v| format!("{v:.0} ms")),
                    result.stalls
                );
                results.push(result);
            }
            let generated_at = OffsetDateTime::now_utc().format(&Rfc3339)?;
            let report = report::Report::new(generated_at, results);
            std::fs::create_dir_all(&out)?;
            std::fs::write(
                out.join("netbench.json"),
                serde_json::to_string_pretty(&report)?,
            )?;
            std::fs::write(out.join("netbench.csv"), report.to_csv())?;
            eprintln!("relatório em {}", out.display());
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Dentro do namespace o processo é "root" só ali: `ip`/`tc` mexem no loopback do namespace.
fn apply_profile(profile: &NetProfile, profiles_file: &Path, script: &Path) -> anyhow::Result<()> {
    let status = Command::new("ip")
        .args(["link", "set", "lo", "up"])
        .status()
        .context("executando ip")?;
    if !status.success() {
        bail!("não foi possível ativar o loopback do namespace");
    }
    // O script imprime o estado do qdisc na saída padrão, que aqui é reservada ao JSON.
    let status = Command::new("bash")
        .arg(script)
        .args(["lo", &profile.name])
        .env("NETEM_PROFILES", profiles_file)
        .stdout(Stdio::null())
        .status()
        .context("executando netem-profile.sh")?;
    if !status.success() {
        bail!("netem-profile.sh falhou para {}", profile.name);
    }
    Ok(())
}

fn probe_in_namespace(
    profile: &NetProfile,
    profiles_file: &Path,
    script: &Path,
    server: &Path,
    duration_secs: u64,
) -> anyhow::Result<ProbeResult> {
    let exe = std::env::current_exe().context("caminho do próprio executável")?;
    let output = Command::new("unshare")
        .args(["--user", "--map-root-user", "--net", "--"])
        .arg(exe)
        .arg("probe")
        .args(["--profile", &profile.name])
        .arg("--profiles-file")
        .arg(profiles_file)
        .arg("--netem-script")
        .arg(script)
        .arg("--server-bin")
        .arg(server)
        .args(["--duration-secs", &duration_secs.to_string()])
        .stderr(Stdio::inherit())
        .output()
        .context("executando unshare (namespaces de usuário precisam estar habilitados)")?;
    if !output.status.success() {
        bail!("medição em namespace falhou ({})", output.status);
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text
        .lines()
        .rev()
        .find(|line| line.trim_start().starts_with('{'))
        .context("medição não devolveu JSON")?;
    Ok(serde_json::from_str(line)?)
}
