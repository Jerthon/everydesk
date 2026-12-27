use std::future::IntoFuture;
use std::io::{BufRead, IsTerminal};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::Context;
use axum::Router;
use axum::routing::get;
use clap::{Parser, Subcommand};
use everydesk_cp::config::{Config, LogFormat};
use everydesk_cp::kcadmin::{
    self, CliConfig, DEFAULT_GROUP, EveryDeskRole, KeycloakAdmin, KeycloakTarget, NewUser, Prompter,
};
use everydesk_cp::keys::CpKeys;
use everydesk_cp::oidc::OidcVerifier;
use everydesk_cp::{AppState, MIGRATOR};
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

const DEFAULT_CONFIG: &str = "/etc/everydesk-cp/cp.toml";

#[derive(Debug, Parser)]
#[command(
    name = "everydesk-cp",
    version,
    about = "Control Plane self-hosted do EveryDesk"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Inicia a API, o console e o job de retenção.
    Serve {
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: PathBuf,
    },
    /// Gera a chave Ed25519 do CP em PKCS#8 PEM com modo 0600 (nunca sobrescreve).
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Aplica migrações pendentes; use um papel com permissão de DDL via DATABASE_URL.
    Migrate {
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: PathBuf,
    },
    /// Imprime o contrato OpenAPI 3.1.
    Openapi,
    /// Cria um usuário no Keycloak pelo terminal; a senha é digitada sem eco e não vai para arquivo.
    /// Também aplica o ajuste de MFA do `configure-keycloak`.
    CreateUser {
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: PathBuf,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        email: Option<String>,
        #[arg(long)]
        first_name: Option<String>,
        #[arg(long)]
        last_name: Option<String>,
        /// Papel no EveryDesk.
        #[arg(long, value_enum)]
        role: Option<EveryDeskRole>,
        /// Administrador do próprio Keycloak (realm master), para o console de administração dele.
        #[arg(long, conflicts_with = "role")]
        keycloak_admin: bool,
        /// Senha provisória: o Keycloak pede a troca no primeiro login (conta criada para outra pessoa).
        #[arg(long)]
        temporary: bool,
        /// Lê a senha de uma linha da entrada padrão, para automação.
        #[arg(long)]
        password_stdin: bool,
        #[command(flatten)]
        admin: KeycloakAdminArgs,
    },
    /// Ajusta o realm para o CP reconhecer o MFA (pwd e otp no `amr`); idempotente. Necessário uma
    /// vez quando os usuários vêm do AD/LDAP e o `create-user` não é usado.
    ConfigureKeycloak {
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: PathBuf,
        #[command(flatten)]
        admin: KeycloakAdminArgs,
    },
}

/// Cliente de serviço com papel de administrador no realm master, criado pelo Keycloak na primeira
/// subida (KC_BOOTSTRAP_ADMIN_CLIENT_ID/SECRET); só o contêiner `cli` do kit recebe o segredo.
#[derive(Debug, clap::Args)]
struct KeycloakAdminArgs {
    #[arg(
        long,
        env = "EVERYDESK_KC_ADMIN_CLIENT_ID",
        default_value = "everydesk-cli"
    )]
    admin_client_id: String,
    #[arg(
        long,
        env = "EVERYDESK_KC_ADMIN_CLIENT_SECRET_FILE",
        default_value = "/run/secrets/everydesk-cp/keycloak-admin-client-secret"
    )]
    admin_client_secret_file: PathBuf,
    /// Quanto esperar o Keycloak responder, em segundos (a primeira subida importa o realm).
    #[arg(long, default_value_t = 300)]
    wait_secs: u64,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Keygen { out } => {
            let keys = CpKeys::write_new(&out)?;
            println!(
                "chave do CP criada em {} (key_id {})",
                out.display(),
                keys.key_id()
            );
            Ok(())
        }
        Command::Openapi => {
            println!("{}", everydesk_cp::openapi::document().to_pretty_json()?);
            Ok(())
        }
        Command::Migrate { config } => {
            let config = Config::load(&config)?;
            init_tracing(config.log_format);
            everydesk_cp::install_crypto_provider();
            let db = connect(&config, 2).await?;
            MIGRATOR
                .run(&db)
                .await
                .context("falha ao aplicar migrações")?;
            tracing::info!("migrações aplicadas");
            Ok(())
        }
        Command::Serve { config } => serve(Config::load(&config)?).await,
        Command::ConfigureKeycloak { config, admin } => {
            let config = CliConfig::load(&config)?;
            let kc = keycloak_admin(&config, &admin).await?;
            report_mfa(&kc, kc.configure_mfa_references().await?);
            Ok(())
        }
        Command::CreateUser {
            config,
            username,
            email,
            first_name,
            last_name,
            role,
            keycloak_admin: master_admin,
            temporary,
            password_stdin,
            admin,
        } => {
            let config = CliConfig::load(&config)?;
            let kc = keycloak_admin(&config, &admin).await?;
            report_mfa(&kc, kc.configure_mfa_references().await?);
            let interactive = std::io::stdin().is_terminal();
            let mut prompter = Prompter::new(std::io::stdin().lock(), std::io::stderr());
            let mut ask = |label: &str,
                           given: Option<String>,
                           default: Option<&str>,
                           flag: &str,
                           validate: fn(&str) -> Result<String, String>|
             -> anyhow::Result<String> {
                match given {
                    Some(value) => validate(&value).map_err(|e| anyhow::anyhow!("--{flag}: {e}")),
                    None if interactive => prompter.ask(label, default, validate),
                    None => anyhow::bail!(
                        "sem terminal: informe --{flag} ou rode com terminal (docker compose run já \
                         aloca; no kubectl/podman exec, use -it)"
                    ),
                }
            };
            let realm = if master_admin {
                "master".to_owned()
            } else {
                kc.target().realm.clone()
            };
            let username = ask(
                "Usuário",
                username,
                None,
                "username",
                kcadmin::validate_username,
            )?;
            if kc.taken(&realm, "username", &username).await? {
                anyhow::bail!("o usuário {username} já existe no realm {realm}");
            }
            let email = ask("E-mail", email, None, "email", kcadmin::validate_email)?;
            if kc.taken(&realm, "email", &email).await? {
                anyhow::bail!("o e-mail {email} já está em uso no realm {realm}");
            }
            let first_name = ask(
                "Nome",
                first_name,
                None,
                "first-name",
                kcadmin::validate_name,
            )?;
            let last_name = ask(
                "Sobrenome",
                last_name,
                None,
                "last-name",
                kcadmin::validate_name,
            )?;
            let role = match (master_admin, role) {
                (true, _) => None,
                (false, Some(role)) => Some(role),
                (false, None) if interactive => {
                    let answer = prompter.ask(
                        "Papel: admin (console completo), operator (console de operação) ou none (só conecta)",
                        Some("admin"),
                        |v| kcadmin::validate_role(v).map(|_| v.trim().to_owned()),
                    )?;
                    kcadmin::validate_role(&answer).ok()
                }
                (false, None) => anyhow::bail!("sem terminal: informe --role"),
            };
            let password = read_new_password(password_stdin, &mut prompter)?;
            let user = NewUser {
                realm: realm.clone(),
                username: username.clone(),
                email,
                first_name,
                last_name,
                realm_role: if master_admin {
                    Some("admin".to_owned())
                } else {
                    role.and_then(|r| config.realm_role(r))
                },
                group: (!master_admin).then(|| DEFAULT_GROUP.to_owned()),
                // Papéis com console exigem MFA no CP; administradores do Keycloak também ficam com OTP.
                require_otp: master_admin
                    || matches!(role, Some(EveryDeskRole::Admin | EveryDeskRole::Operator)),
                temporary_password: temporary,
            };
            let created = kc.create_user(&user, &password).await?;
            print_created(&config, &kc, &user, created.group_added);
            Ok(())
        }
    }
}

async fn keycloak_admin(
    config: &CliConfig,
    args: &KeycloakAdminArgs,
) -> anyhow::Result<KeycloakAdmin> {
    everydesk_cp::install_crypto_provider();
    let target = KeycloakTarget::from_issuer(&config.issuer)?;
    let secret = kcadmin::read_secret(&args.admin_client_secret_file)?;
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .connect_timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    KeycloakAdmin::connect(
        http,
        target,
        &args.admin_client_id,
        &secret,
        Duration::from_secs(args.wait_secs),
    )
    .await
}

fn report_mfa(kc: &KeycloakAdmin, changed: bool) {
    let realm = &kc.target().realm;
    if changed {
        eprintln!("realm {realm}: senha e OTP marcados no amr (o CP passa a reconhecer o MFA)");
    } else {
        eprintln!("realm {realm}: MFA já configurado");
    }
}

/// Senha nova duas vezes e sem eco; com --password-stdin, uma linha da entrada padrão.
fn read_new_password<R: BufRead, W: std::io::Write>(
    from_stdin: bool,
    prompter: &mut Prompter<R, W>,
) -> anyhow::Result<String> {
    if from_stdin {
        // Pelo mesmo leitor das perguntas: um segundo lock da entrada padrão travaria o processo.
        let password = prompter.read_line()?;
        anyhow::ensure!(!password.is_empty(), "--password-stdin: senha vazia");
        return Ok(password);
    }
    if !std::io::stdin().is_terminal() {
        anyhow::bail!("sem terminal para digitar a senha: rode com -it ou use --password-stdin");
    }
    for _ in 0..3 {
        let first = rpassword::prompt_password("Senha (12 caracteres ou mais): ")?;
        if first.is_empty() {
            eprintln!("  a senha não pode ser vazia");
            continue;
        }
        let second = rpassword::prompt_password("Repita a senha: ")?;
        if first == second {
            return Ok(first);
        }
        eprintln!("  as senhas não conferem");
    }
    anyhow::bail!("senha não confirmada")
}

fn print_created(config: &CliConfig, kc: &KeycloakAdmin, user: &NewUser, group_added: bool) {
    let mut details = vec![match &user.realm_role {
        Some(role) => format!("papel {role}"),
        None => "sem papel de console".to_owned(),
    }];
    if group_added {
        details.push(format!("grupo {DEFAULT_GROUP}"));
    }
    println!(
        "Usuário {} criado no realm {} ({}).",
        user.username,
        user.realm,
        details.join(", ")
    );
    if user.temporary_password {
        println!("A senha é provisória: o Keycloak pede a troca no primeiro login.");
    }
    if user.realm == "master" {
        println!(
            "Console do Keycloak: {}admin/ (o OTP é cadastrado no primeiro login).",
            kc.target().base()
        );
    } else if user.require_otp {
        let console = config
            .public_url
            .join("console/")
            .map_or_else(|_| config.public_url.to_string(), |u| u.to_string());
        println!(
            "No primeiro login o Keycloak pede o cadastro do OTP. Depois, entre no console: {console}"
        );
        println!("Se o console responder 403 pedindo MFA, use \"Entrar novamente com MFA\".");
    } else {
        println!("Ele já pode entrar pelo app do EveryDesk (Control Plane → Entrar).");
    }
}

fn init_tracing(format: LogFormat) {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info,sqlx=warn"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    let _ = match format {
        LogFormat::Json => builder.json().try_init(),
        LogFormat::Text => builder.try_init(),
    };
}

async fn connect(config: &Config, max_connections: u32) -> anyhow::Result<PgPool> {
    let url = config
        .database_url
        .as_ref()
        .context("database_url ausente")?
        .expose();
    PgPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(Duration::from_secs(5))
        .connect(url)
        .await
        .context("falha ao conectar ao Postgres")
}

async fn serve(config: Config) -> anyhow::Result<()> {
    init_tracing(config.log_format);
    everydesk_cp::install_crypto_provider();
    let keys = CpKeys::load(&config.signing_key_path)?;
    let db = connect(&config, config.database_max_connections).await?;
    if config.run_migrations {
        MIGRATOR
            .run(&db)
            .await
            .context("falha ao aplicar migrações")?;
    }
    let maintenance_db = match &config.database_retention_url {
        Some(url) => PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(Duration::from_secs(5))
            .connect(url.expose())
            .await
            .context("falha ao conectar com o papel de retenção")?,
        None => {
            tracing::warn!(
                "database_retention_url ausente: retenção e anonimização usam o papel da aplicação; \
                 prefira um papel separado com UPDATE/DELETE em events"
            );
            db.clone()
        }
    };
    // Falha cedo: sem esses privilégios a retenção e a anonimização (LGPD) quebrariam em runtime.
    if !everydesk_cp::retention::check_privileges(&maintenance_db).await? {
        anyhow::bail!(
            "o papel usado para retenção não tem UPDATE/DELETE em events e session_connections, \
             UPDATE em users e SELECT/DELETE em user_groups; configure database_retention_url \
             com o papel everydesk_retention"
        );
    }
    everydesk_cp::policy::ensure_default(&db, config.default_policy_profile).await?;
    // Endpoints OIDC vêm da configuração; redirecionamentos não são seguidos para não sair do IdP.
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .connect_timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let oidc = OidcVerifier::new(config.oidc.clone(), http);
    if let Some(metrics) = &config.metrics {
        spawn_metrics(metrics.listen).await?;
    }
    if let Some(channel) = &config.channel {
        if channel.dir.is_dir() {
            tracing::info!(dir = %channel.dir.display(), keys = channel.trusted_keys.len(), "canal de arquivos assinados ativo");
        } else {
            tracing::warn!(dir = %channel.dir.display(), "diretório do canal inexistente: nada será distribuído até ser criado");
        }
    }
    tracing::info!(key_id = keys.key_id(), "chave do CP carregada");
    let state = AppState::new(config.clone(), db, maintenance_db, keys, oidc);
    everydesk_cp::retention::spawn(state.clone());
    let app = everydesk_cp::router(state).into_make_service_with_connect_info::<SocketAddr>();

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(());
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = stop_tx.send(());
    });
    match &config.tls {
        Some(tls) => {
            let rustls =
                axum_server::tls_rustls::RustlsConfig::from_pem_file(&tls.cert_path, &tls.key_path)
                    .await
                    .context("falha ao carregar certificado/chave TLS")?;
            let handle = axum_server::Handle::new();
            let shutdown = handle.clone();
            let mut stop = stop_rx.clone();
            tokio::spawn(async move {
                let _ = stop.changed().await;
                shutdown.graceful_shutdown(Some(Duration::from_secs(10)));
            });
            tracing::info!(listen = %config.listen, "CP escutando com TLS");
            axum_server::bind_rustls(config.listen, rustls)
                .handle(handle)
                .serve(app)
                .await?;
        }
        None => {
            tracing::warn!(
                listen = %config.listen,
                "TLS desativado no processo: publique o CP apenas atrás de proxy reverso com TLS e configure trusted_proxies"
            );
            let listener = TcpListener::bind(config.listen).await?;
            let mut graceful = stop_rx.clone();
            let mut deadline = stop_rx.clone();
            let server = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = graceful.changed().await;
                })
                .into_future();
            // Streams SSE dos agentes não terminam sozinhos: após o sinal, espera no máximo 10 s.
            tokio::select! {
                result = server => result?,
                () = async move {
                    let _ = deadline.changed().await;
                    tokio::time::sleep(Duration::from_secs(10)).await;
                } => tracing::warn!("encerrando com streams ainda abertos"),
            }
        }
    }
    Ok(())
}

/// Exporter Prometheus local: só loopback, garantido pela validação da configuração.
async fn spawn_metrics(listen: SocketAddr) -> anyhow::Result<()> {
    let handle = PrometheusBuilder::new()
        .set_buckets_for_metric(
            Matcher::Full("everydesk_revocation_propagation_ms".into()),
            &[
                100.0, 250.0, 500.0, 1000.0, 2000.0, 5000.0, 10000.0, 30000.0,
            ],
        )?
        .install_recorder()?;
    let app = Router::new().route(
        "/metrics",
        get(move || {
            let handle = handle.clone();
            async move { handle.render() }
        }),
    );
    let listener = TcpListener::bind(listen).await?;
    tracing::info!(%listen, "exporter Prometheus ativo");
    tokio::spawn(axum::serve(listener, app).into_future());
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}
