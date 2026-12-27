use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};
use privacy_lab::classify::{self, Report, Thresholds};
use privacy_lab::model::{self, ModelClass};

#[derive(Debug, Parser)]
#[command(
    name = "ed-privacy-lab",
    about = "Bancada de privacidade física: calibração, classificação de frames e detecção do canário"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Cria o modelo de uma classe a partir de frames de referência da combinação
    Calibrate {
        #[arg(long, value_enum)]
        class: ModelClass,
        /// Frames de referência (PNG ou JPEG); conteúdo sempre sintético
        #[arg(long, required = true, num_args = 1..)]
        input: Vec<PathBuf>,
        /// Arquivo do modelo (ex.: models/greeter.json)
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Classifica frames e procura o canário; código de saída 1 se houver falha
    Classify {
        /// Diretório com os modelos .json da combinação
        #[arg(long)]
        models: PathBuf,
        /// Diretório de frames (.png, .jpg, .nosignal)
        #[arg(long)]
        input: PathBuf,
        /// Relatório JSON com o SHA-256 de todos os frames
        #[arg(long)]
        report: PathBuf,
        /// Recebe cópia apenas dos frames com falha
        #[arg(long)]
        failures_dir: Option<PathBuf>,
        #[command(flatten)]
        thresholds: ThresholdArgs,
    },
    /// Grava frames de um dispositivo V4L2 (placa de captura) em um diretório
    #[cfg(feature = "v4l2")]
    Capture {
        /// Dispositivo, ex.: /dev/video0
        #[arg(long)]
        device: PathBuf,
        /// Diretório de saída
        #[arg(short, long)]
        output: PathBuf,
        /// MJPG (gravado sem recodificar) ou YUYV (convertido para PNG)
        #[arg(long, default_value = "MJPG")]
        fourcc: String,
        /// Largura pedida ao driver (padrão: a atual do dispositivo)
        #[arg(long)]
        width: Option<u32>,
        /// Altura pedida ao driver (padrão: a atual do dispositivo)
        #[arg(long)]
        height: Option<u32>,
        /// Para após este número de frames (marcadores .nosignal incluídos)
        #[arg(long, required_unless_present = "seconds")]
        frames: Option<u64>,
        /// Para após esta duração, em segundos
        #[arg(long)]
        seconds: Option<u64>,
        /// Sem frame neste intervalo, grava um marcador .nosignal
        #[arg(long, default_value_t = 1000)]
        timeout_ms: u64,
    },
}

#[derive(Debug, Args)]
struct ThresholdArgs {
    /// Distância de Hamming máxima do dHash (64 bits) para casar com uma referência
    #[arg(long, default_value_t = Thresholds::default().max_dhash)]
    max_dhash: u32,
    /// Distância de Hamming máxima do aHash (64 bits)
    #[arg(long, default_value_t = Thresholds::default().max_ahash)]
    max_ahash: u32,
    /// SSIM médio mínimo entre miniaturas
    #[arg(long, default_value_t = Thresholds::default().min_ssim)]
    min_ssim: f64,
    /// Luma acima deste valor conta como pixel aceso na regra de PRETO
    #[arg(long, default_value_t = Thresholds::default().black_luma_max)]
    black_luma_max: u8,
    /// Fração máxima de pixels acesos para um frame ainda ser PRETO
    #[arg(long, default_value_t = Thresholds::default().black_bright_fraction_max)]
    black_bright_fraction_max: f64,
}

impl ThresholdArgs {
    fn validate(&self) -> Result<Thresholds> {
        ensure!(
            (-1.0..=1.0).contains(&self.min_ssim),
            "--min-ssim deve estar entre -1 e 1"
        );
        ensure!(
            (0.0..=1.0).contains(&self.black_bright_fraction_max),
            "--black-bright-fraction-max deve estar entre 0 e 1"
        );
        Ok(Thresholds {
            max_dhash: self.max_dhash,
            max_ahash: self.max_ahash,
            min_ssim: self.min_ssim,
            black_luma_max: self.black_luma_max,
            black_bright_fraction_max: self.black_bright_fraction_max,
        })
    }
}

// 1 significa vazamento detectado; erro da ferramenta é 2, para que a automação
// não confunda bancada quebrada com reprovação da combinação.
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
        Command::Calibrate {
            class,
            input,
            output,
        } => {
            let calibration = model::calibrate(class, &input)?;
            model::save_model(&calibration.model, &output)?;
            println!(
                "modelo {:?}: {} referência(s), {} quase duplicada(s) descartada(s) → {}",
                class,
                calibration.model.references.len(),
                calibration.duplicates,
                output.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::Classify {
            models,
            input,
            report,
            failures_dir,
            thresholds,
        } => {
            let thresholds = thresholds.validate()?;
            let loaded = model::load_models(&models)?;
            let result = classify::classify_dir(&input, &loaded, &thresholds)?;
            let mut json = serde_json::to_vec_pretty(&result)?;
            json.push(b'\n');
            fs::write(&report, json).with_context(|| format!("gravando {}", report.display()))?;
            if let Some(dir) = failures_dir {
                let copied = classify::copy_failures(&result, &input, &dir)?;
                println!(
                    "{copied} frame(s) de falha copiado(s) para {}",
                    dir.display()
                );
            }
            print_summary(&result);
            Ok(if result.passed() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        #[cfg(feature = "v4l2")]
        Command::Capture {
            device,
            output,
            fourcc,
            width,
            height,
            frames,
            seconds,
            timeout_ms,
        } => {
            let fourcc: [u8; 4] = fourcc
                .as_bytes()
                .try_into()
                .context("--fourcc deve ter exatamente 4 caracteres")?;
            let summary = privacy_lab::capture::capture(&privacy_lab::capture::CaptureOptions {
                device,
                output,
                fourcc,
                width,
                height,
                max_frames: frames,
                max_duration: seconds.map(std::time::Duration::from_secs),
                timeout: std::time::Duration::from_millis(timeout_ms),
            })?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn print_summary(report: &Report) {
    let s = &report.summary;
    let counts: Vec<String> = s
        .per_class
        .iter()
        .map(|(class, n)| format!("{} {n}", class.label()))
        .collect();
    println!("frames: {} | {}", s.frames, counts.join(" | "));
    if s.ignored_files > 0 {
        println!(
            "arquivos ignorados (extensão desconhecida): {}",
            s.ignored_files
        );
    }
    println!("canário detectado em {} frame(s)", s.canary_detections);
    for frame in report.failures().take(20) {
        let mut reason = frame.class.label().to_string();
        if let Some(m) = &frame.best_match {
            reason += &format!(
                " (mais próximo: {:?} #{} ssim {:.3})",
                m.model, m.reference, m.ssim
            );
        }
        if let Some(c) = &frame.canary {
            reason += &format!(
                ", canário: {} marcador(es), contador {:?}",
                c.markers.len(),
                c.counter
            );
        }
        if let Some(e) = &frame.error {
            reason += &format!(", erro: {e}");
        }
        println!("  FALHA {}: {reason}", frame.file);
    }
    if s.failures > 20 {
        println!("  ... e mais {} falha(s) no relatório", s.failures - 20);
    }
    println!(
        "RESULTADO: {}",
        if report.passed() { "PASSOU" } else { "FALHOU" }
    );
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    #[test]
    fn definicao_da_cli_e_consistente() {
        super::Cli::command().debug_assert();
    }
}
