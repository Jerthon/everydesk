//! everydesk-lan: serviço opcional da API de status na LAN (T-507). Desligado por padrão; o
//! administrador pareia os clientes em /etc/everydesk/lan.toml e habilita a unit.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context as _;
use clap::{Parser, Subcommand};
use everydesk_lan::{DbusAgent, LanConfig, fingerprint, normalize_fingerprint, server_config};

#[derive(Debug, Parser)]
#[command(
    name = "everydesk-lan",
    version,
    about = "API de status do EveryDesk na LAN (opcional)"
)]
struct Cli {
    #[arg(long, default_value = "/etc/everydesk/lan.toml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Sobe a API (padrão).
    Serve,
    /// Imprime a impressão SHA-256 do certificado do servidor, para fixar no cliente.
    Fingerprint,
    /// Valida uma impressão de cliente antes de colá-la em `paired`.
    CheckPair { fingerprint: String },
}

/// Certificado do servidor gerado no primeiro uso, com a chave só para o usuário do serviço.
fn ensure_server_cert(cfg: &LanConfig) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    if let (Ok(cert), Ok(key)) = (std::fs::read(&cfg.cert_path), std::fs::read(&cfg.key_path)) {
        return Ok((cert, key));
    }
    // O nome no certificado é irrelevante: o cliente fixa a impressão, não confia em nome nem em CA.
    let generated = rcgen::generate_simple_self_signed(vec!["everydesk-lan".to_owned()])?;
    let cert = generated.cert.pem().into_bytes();
    let key = generated.signing_key.serialize_pem().into_bytes();
    write_private(&cfg.key_path, &key)?;
    std::fs::write(&cfg.cert_path, &cert)?;
    Ok((cert, key))
}

fn write_private(path: &std::path::Path, data: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "everydesk_lan=info".into()),
        )
        .init();
    let cli = Cli::parse();
    if let Some(Command::CheckPair { fingerprint }) = &cli.command {
        let normalized = normalize_fingerprint(fingerprint)
            .context("impressão inválida: esperado SHA-256 com 64 dígitos hex")?;
        println!("{normalized}");
        return Ok(());
    }
    let cfg = LanConfig::load(&cli.config)
        .with_context(|| format!("configuração {}", cli.config.display()))?;
    let (cert, key) = ensure_server_cert(&cfg)?;
    match cli.command.unwrap_or(Command::Serve) {
        Command::Fingerprint => {
            use rustls::pki_types::CertificateDer;
            use rustls::pki_types::pem::PemObject;
            let der = CertificateDer::pem_slice_iter(&cert)
                .next()
                .context("certificado ausente")??;
            println!("{}", fingerprint(der.as_ref()));
        }
        Command::Serve => {
            anyhow::ensure!(
                !cfg.paired.is_empty(),
                "nenhum cliente pareado em {}: a API não sobe sem pareamento",
                cli.config.display()
            );
            let tls = server_config(&cert, &key, &cfg)?;
            let agent = Arc::new(DbusAgent::system().await?);
            tracing::info!(listen = %cfg.listen, clientes = cfg.paired.len(), "API LAN ativa");
            everydesk_lan::serve(cfg.listen, tls, agent).await?;
        }
        Command::CheckPair { .. } => unreachable!("tratado antes de carregar a configuração"),
    }
    Ok(())
}
