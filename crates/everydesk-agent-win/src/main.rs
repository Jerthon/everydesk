//! `everydesk-agent-win`: diagnóstico de RDP (`diagnose`) e serviço `EveryDeskAgent` (`service`).

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("everydesk-agent-win: este binário funciona somente no Windows.");
    std::process::ExitCode::from(2)
}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    cli::run()
}

#[cfg(windows)]
mod cli {
    use std::process::ExitCode;

    use clap::{Parser, Subcommand};
    use everydesk_agent_win::{diagnosis, win};

    #[derive(Debug, Parser)]
    #[command(
        name = "everydesk-agent-win",
        version,
        about = "Agente opcional do EveryDesk para hosts Windows: diagnóstico de RDP, sem captura de tela."
    )]
    struct Cli {
        #[command(subcommand)]
        command: Command,
    }

    #[derive(Debug, Subcommand)]
    enum Command {
        /// Diagnostica a configuração de Área de Trabalho Remota deste host (somente leitura).
        Diagnose {
            /// Emite o relatório em JSON (`schema_version`).
            #[arg(long)]
            json: bool,
            /// Conta (`DOMINIO\usuario`, `usuario@dominio` ou local) cuja permissão de logon por
            /// RDP será verificada; o nome não entra no relatório.
            #[arg(long, value_name = "CONTA")]
            user: Option<String>,
        },
        /// Executa como o serviço EveryDeskAgent (iniciado pelo Gerenciador de Serviços).
        Service,
    }

    pub fn run() -> ExitCode {
        match Cli::parse().command {
            Command::Diagnose { json, user } => diagnose(json, user.as_deref()),
            Command::Service => match win::service::run() {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!(
                        "everydesk-agent-win: não foi possível conectar ao Gerenciador de Serviços \
                         ({err}); para uso interativo, execute 'everydesk-agent-win diagnose'."
                    );
                    ExitCode::FAILURE
                }
            },
        }
    }

    fn diagnose(json: bool, user: Option<&str>) -> ExitCode {
        let report = diagnosis::evaluate(&win::collect(user));
        if json {
            match serde_json::to_string_pretty(&report) {
                Ok(text) => println!("{text}"),
                Err(err) => {
                    eprintln!("everydesk-agent-win: falha ao serializar o relatório: {err}");
                    return ExitCode::FAILURE;
                }
            }
        } else {
            print!("{}", diagnosis::render_text(&report));
        }
        if report.has_errors() {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        }
    }
}
