//! Executor de cenários do emulador HID: envia comandos com
//! horário marcado ao firmware e registra quando cada um foi confirmado, para
//! correlacionar com o log do `ed-canary-input`, que deve ficar vazio no período.

mod runner;
mod scenario;

use std::fs::{self, File};
use std::io::{self, LineWriter, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "ed-hid",
    about = "Executa cenários JSON no emulador USB HID (RP2040 + CircuitPython)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Valida um cenário sem precisar do hardware
    Check { scenario: PathBuf },
    /// Executa um cenário no emulador
    Run {
        /// Porta serial do emulador (ex.: /dev/ttyACM1 ou um adaptador UART)
        #[arg(long)]
        port: String,
        /// Irrelevante para USB CDC; usado só quando o controle é via UART
        #[arg(long, default_value_t = 115_200)]
        baud: u32,
        /// Log JSONL com o horário de envio e confirmação de cada passo (padrão: saída padrão)
        #[arg(long)]
        log: Option<PathBuf>,
        #[arg(long, default_value_t = 2000)]
        ack_timeout_ms: u64,
        scenario: PathBuf,
    },
}

// 1 = o emulador recusou ou não confirmou um passo; 2 = cenário ou ambiente inválido.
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
        Command::Check { scenario } => {
            let parsed = load(&scenario)?;
            let duration = parsed.steps.last().map_or(0, |s| s.at_ms);
            println!(
                "cenário {:?} válido: {} passo(s), duração {} ms",
                parsed.name,
                parsed.steps.len(),
                duration
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::Run {
            port,
            baud,
            log,
            ack_timeout_ms,
            scenario,
        } => {
            let parsed = load(&scenario)?;
            // Timeout curto de leitura: a espera pelo ack é controlada pelo runner.
            let serial = serialport::new(&port, baud)
                .timeout(Duration::from_millis(20))
                .open()
                .with_context(|| format!("abrindo {port}"))?;
            let mut sink: Box<dyn Write> = match &log {
                // Append e flush por linha: evidência de ciclos anteriores nunca é sobrescrita.
                Some(path) => Box::new(LineWriter::new(
                    File::options()
                        .create(true)
                        .append(true)
                        .open(path)
                        .with_context(|| format!("abrindo {}", path.display()))?,
                )),
                None => Box::new(io::stdout()),
            };
            let outcome = runner::run(
                serial,
                &parsed,
                Duration::from_millis(ack_timeout_ms),
                &mut sink,
            )?;
            sink.flush()?;
            match outcome.failure {
                None => {
                    eprintln!(
                        "cenário {:?}: {} passo(s) confirmados",
                        parsed.name, outcome.steps_acknowledged
                    );
                    Ok(ExitCode::SUCCESS)
                }
                Some(failure) => {
                    eprintln!("cenário {:?} interrompido: {failure}", parsed.name);
                    Ok(ExitCode::from(1))
                }
            }
        }
    }
}

fn load(path: &PathBuf) -> Result<scenario::Scenario> {
    let text = fs::read_to_string(path).with_context(|| format!("lendo {}", path.display()))?;
    scenario::parse(&text).with_context(|| format!("cenário {}", path.display()))
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    #[test]
    fn definicao_da_cli_e_consistente() {
        super::Cli::command().debug_assert();
    }
}
