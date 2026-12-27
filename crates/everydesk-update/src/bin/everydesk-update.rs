//! Atualizador com manifesto minisign. No Windows roda por tarefa agendada como SYSTEM e
//! instala o MSI; no Linux só verifica, porque quem atualiza é o repositório assinado (dnf/apt).

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, bail};
use clap::{Parser, Subcommand};
use everydesk_update::installer::Installer;
use everydesk_update::manifest::Decision;
use everydesk_update::updater::{Updater, UpdaterConfig, version_from_output};
use everydesk_update::{ReleaseKeys, UpdateError};
use semver::Version;
use serde::Deserialize;

/// Chave pública de release embutida no build oficial; builds locais usam só o diretório de chaves.
const BUILTIN_RELEASE_KEY: Option<&str> = option_env!("EVERYDESK_RELEASE_PUBKEY");

#[derive(Debug, Parser)]
#[command(
    name = "everydesk-update",
    version,
    about = "Atualizador assinado do EveryDesk"
)]
struct Cli {
    /// Arquivo TOML do atualizador (produto, canal, URL do manifesto, diretórios).
    #[arg(long)]
    config: PathBuf,
    /// Saída em JSON (para automação e logs da tarefa agendada).
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Verifica o manifesto assinado e informa se há versão nova (não baixa nada).
    Check,
    /// Conclui aplicação interrompida, verifica, baixa, instala e confere a versão; reverte se falhar.
    Apply,
    /// Reinstala a versão anterior em cache e bloqueia a atual até sair uma maior.
    Rollback,
    /// Estado local do atualizador.
    Status,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    product: String,
    channel: String,
    platform: String,
    kind: everydesk_update::ArtifactKind,
    manifest_url: String,
    state_dir: PathBuf,
    /// Diretório com `*.pub` de release (rotação de chave sem novo binário).
    keys_dir: Option<PathBuf>,
    /// Comando que imprime a versão instalada do produto (`--version`), usado na pós-verificação.
    version_command: Vec<String>,
}

impl FileConfig {
    fn updater(&self) -> UpdaterConfig {
        UpdaterConfig {
            product: self.product.clone(),
            channel: self.channel.clone(),
            platform: self.platform.clone(),
            kind: self.kind,
            manifest_url: self.manifest_url.clone(),
            state_dir: self.state_dir.clone(),
        }
    }
}

fn load_config(path: &Path) -> anyhow::Result<FileConfig> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("lendo {}", path.display()))?;
    let config: FileConfig = toml::from_str(&text)?;
    if config.version_command.is_empty() {
        bail!("version_command vazio");
    }
    Ok(config)
}

fn release_keys(config: &FileConfig) -> anyhow::Result<ReleaseKeys> {
    let mut keys = ReleaseKeys::new();
    if let Some(key) = BUILTIN_RELEASE_KEY {
        keys.add_base64(key)?;
    }
    if let Some(dir) = &config.keys_dir {
        keys.load_dir(dir);
    }
    if keys.is_empty() {
        bail!(UpdateError::NoTrustedKey);
    }
    Ok(keys)
}

fn installed_version(command: &[String]) -> Option<Version> {
    let (program, args) = command.split_first()?;
    let output = Command::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    version_from_output(&String::from_utf8_lossy(&output.stdout))
}

#[cfg(windows)]
fn platform_installer() -> impl Installer {
    everydesk_update::installer::MsiInstaller
}

#[cfg(not(windows))]
fn platform_installer() -> impl Installer {
    everydesk_update::installer::PackageManager
}

fn print(json: bool, value: &impl serde::Serialize, text: &str) -> anyhow::Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(value)?);
    } else {
        println!("{text}");
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let config = load_config(&cli.config)?;
    let keys = release_keys(&config)?;
    let version_command = config.version_command.clone();
    let probe = move || installed_version(&version_command);
    let updater = Updater::new(config.updater(), keys, platform_installer());

    match cli.command {
        Cmd::Status => {
            let state = updater.load_state()?;
            print(cli.json, &state, &serde_json::to_string_pretty(&state)?)?;
        }
        Cmd::Rollback => {
            let outcome = updater.rollback(&probe)?;
            print(cli.json, &outcome, &format!("{outcome:?}"))?;
        }
        Cmd::Check => {
            let current = probe().context("não foi possível ler a versão instalada")?;
            let client = everydesk_update::fetch::http_client()?;
            let (_, decision) = updater.check(&client, &current).await?;
            let text = match &decision {
                Decision::UpToDate => format!("Atualizado ({current})."),
                Decision::Update { version, mandatory } => format!(
                    "Versão {version} disponível{}.",
                    if *mandatory { " (obrigatória)" } else { "" }
                ),
                Decision::Rollback { version, reason } => {
                    format!("Rollback assinado para {version}: {reason}")
                }
            };
            print(cli.json, &decision, &text)?;
        }
        Cmd::Apply => {
            if let Some(outcome) = updater.recover(&probe)? {
                eprintln!("aplicação anterior interrompida: {outcome:?}");
            }
            let current = probe().context("não foi possível ler a versão instalada")?;
            let client = everydesk_update::fetch::http_client()?;
            let (manifest, decision) = updater.check(&client, &current).await?;
            if decision == Decision::UpToDate {
                return print(cli.json, &decision, &format!("Atualizado ({current})."));
            }
            if cfg!(not(windows)) {
                bail!(UpdateError::ManagedByPackageManager);
            }
            let staged = updater.stage(&client, &manifest, &decision).await?;
            let outcome = updater.apply(&staged, &current, &probe)?;
            print(cli.json, &outcome, &format!("{outcome:?}"))?;
        }
    }
    Ok(())
}
