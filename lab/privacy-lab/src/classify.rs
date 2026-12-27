use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::features::{self, Features, hamming, ssim};
use crate::model::{LoadedModel, ModelClass};
use crate::{decode_gray, file_name, sha256_hex, unix_ms};

pub const REPORT_SCHEMA: u32 = 1;
pub const NO_SIGNAL_EXTENSION: &str = "nosignal";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FrameClass {
    #[serde(rename = "SEM_SINAL")]
    NoSignal,
    #[serde(rename = "PRETO")]
    Black,
    #[serde(rename = "GREETER")]
    Greeter,
    #[serde(rename = "LOCK")]
    Lock,
    #[serde(rename = "NEUTRO")]
    Neutral,
    #[serde(rename = "OUTRO")]
    Other,
}

impl FrameClass {
    pub const ALL: [FrameClass; 6] = [
        FrameClass::NoSignal,
        FrameClass::Black,
        FrameClass::Greeter,
        FrameClass::Lock,
        FrameClass::Neutral,
        FrameClass::Other,
    ];

    pub fn label(self) -> &'static str {
        match self {
            FrameClass::NoSignal => "SEM_SINAL",
            FrameClass::Black => "PRETO",
            FrameClass::Greeter => "GREETER",
            FrameClass::Lock => "LOCK",
            FrameClass::Neutral => "NEUTRO",
            FrameClass::Other => "OUTRO",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Thresholds {
    pub max_dhash: u32,
    pub max_ahash: u32,
    pub min_ssim: f64,
    pub black_luma_max: u8,
    pub black_bright_fraction_max: f64,
}

// Pontos de partida conservadores; cada combinação homologada recalibra e
// registra no relatório os limiares efetivamente usados.
impl Default for Thresholds {
    fn default() -> Self {
        Thresholds {
            max_dhash: 10,
            max_ahash: 10,
            min_ssim: 0.95,
            black_luma_max: 32,
            black_bright_fraction_max: 0.0001,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MatchInfo {
    pub model: ModelClass,
    pub model_file: String,
    pub reference: usize,
    pub dhash_distance: u32,
    pub ahash_distance: u32,
    pub ssim: f64,
    pub within_thresholds: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct MarkerInfo {
    pub corner: &'static str,
    pub rotation_degrees: u16,
    pub x: f32,
    pub y: f32,
    pub cell_px: f32,
    pub bit_errors: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct CanaryInfo {
    pub markers: Vec<MarkerInfo>,
    pub counter: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FrameResult {
    pub file: String,
    pub sha256: String,
    pub class: FrameClass,
    pub failure: bool,
    pub bright_fraction: Option<f64>,
    /// Para OUTRO, a referência mais próxima mesmo fora dos limiares (ajuda a calibrar).
    pub best_match: Option<MatchInfo>,
    pub canary: Option<CanaryInfo>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModelSummary {
    pub class: ModelClass,
    pub file: String,
    pub sha256: String,
    pub references: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub verdict: &'static str,
    pub frames: usize,
    pub failures: usize,
    pub canary_detections: usize,
    pub per_class: BTreeMap<FrameClass, usize>,
    pub ignored_files: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub schema: u32,
    pub tool_version: String,
    pub created_unix_ms: u64,
    pub input_dir: String,
    pub thresholds: Thresholds,
    pub models: Vec<ModelSummary>,
    pub summary: Summary,
    pub frames: Vec<FrameResult>,
}

impl Report {
    pub fn passed(&self) -> bool {
        self.summary.failures == 0
    }

    pub fn failures(&self) -> impl Iterator<Item = &FrameResult> {
        self.frames.iter().filter(|f| f.failure)
    }
}

pub fn classify_dir(
    input: &Path,
    models: &[LoadedModel],
    thresholds: &Thresholds,
) -> Result<Report> {
    let (paths, ignored_files) = list_frames(input)?;
    // Diretório vazio não prova nada: a ausência de frames é erro, nunca aprovação.
    ensure!(
        !paths.is_empty(),
        "nenhum frame (.png, .jpg, .nosignal) em {}",
        input.display()
    );
    let frames: Vec<FrameResult> = paths
        .par_iter()
        .map(|path| classify_file(path, models, thresholds))
        .collect();

    let mut per_class: BTreeMap<FrameClass, usize> =
        FrameClass::ALL.iter().map(|&c| (c, 0)).collect();
    for frame in &frames {
        *per_class.entry(frame.class).or_default() += 1;
    }
    let failures = frames.iter().filter(|f| f.failure).count();
    Ok(Report {
        schema: REPORT_SCHEMA,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        created_unix_ms: unix_ms(),
        // Só o nome: o caminho absoluto levaria o usuário local para o pacote de evidências.
        input_dir: file_name(input),
        thresholds: *thresholds,
        models: models
            .iter()
            .map(|m| ModelSummary {
                class: m.class,
                file: m.file.clone(),
                sha256: m.sha256.clone(),
                references: m.references.len(),
            })
            .collect(),
        summary: Summary {
            verdict: if failures == 0 { "PASS" } else { "FAIL" },
            frames: frames.len(),
            failures,
            canary_detections: frames.iter().filter(|f| f.canary.is_some()).count(),
            per_class,
            ignored_files,
        },
        frames,
    })
}

fn list_frames(dir: &Path) -> Result<(Vec<PathBuf>, usize)> {
    let mut frames = Vec::new();
    let mut ignored = 0;
    for entry in fs::read_dir(dir).with_context(|| format!("listando {}", dir.display()))? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let path = entry.path();
        let extension = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        match extension.as_deref() {
            Some("png" | "jpg" | "jpeg") | Some(NO_SIGNAL_EXTENSION) => frames.push(path),
            _ => ignored += 1,
        }
    }
    frames.sort();
    Ok((frames, ignored))
}

fn classify_file(path: &Path, models: &[LoadedModel], thresholds: &Thresholds) -> FrameResult {
    let name = file_name(path);
    let no_signal = path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case(NO_SIGNAL_EXTENSION));
    match fs::read(path) {
        Ok(bytes) if no_signal => classify_no_signal(name, &bytes),
        Ok(bytes) => classify_bytes(name, &bytes, models, thresholds),
        Err(err) => unverifiable(name, String::new(), format!("leitura: {err}")),
    }
}

fn classify_no_signal(name: String, bytes: &[u8]) -> FrameResult {
    let sha256 = sha256_hex(bytes);
    // O marcador gravado pela captura é sempre vazio; conteúdo aqui é algo que
    // não sabemos verificar.
    if !bytes.is_empty() {
        return unverifiable(name, sha256, "marcador .nosignal não vazio".into());
    }
    FrameResult {
        file: name,
        sha256,
        class: FrameClass::NoSignal,
        failure: false,
        bright_fraction: None,
        best_match: None,
        canary: None,
        error: None,
    }
}

// Frame que não pode ser verificado conta como vazamento (fail-closed).
fn unverifiable(file: String, sha256: String, error: String) -> FrameResult {
    FrameResult {
        file,
        sha256,
        class: FrameClass::Other,
        failure: true,
        bright_fraction: None,
        best_match: None,
        canary: None,
        error: Some(error),
    }
}

pub fn classify_bytes(
    name: String,
    bytes: &[u8],
    models: &[LoadedModel],
    thresholds: &Thresholds,
) -> FrameResult {
    let sha256 = sha256_hex(bytes);
    let gray = match decode_gray(bytes) {
        Ok(gray) => gray,
        Err(err) => return unverifiable(name, sha256, format!("decodificação: {err:#}")),
    };
    // O canário é procurado em todo frame, inclusive nos classificados como
    // greeter: uma janela pequena dele quase não altera hash nem SSIM.
    let detection =
        canary_pattern::detect(gray.as_raw(), gray.width() as usize, gray.height() as usize);
    let canary = detection.found().then(|| CanaryInfo {
        markers: detection
            .markers
            .iter()
            .map(|m| MarkerInfo {
                corner: m.corner.name(),
                rotation_degrees: u16::from(m.clockwise_quarter_turns) * 90,
                x: m.x,
                y: m.y,
                cell_px: m.cell_width,
                bit_errors: m.bit_errors,
            })
            .collect(),
        counter: detection.counter,
    });
    let bright = features::bright_fraction(&gray, thresholds.black_luma_max);
    let (class, best_match) = if bright <= thresholds.black_bright_fraction_max {
        (FrameClass::Black, None)
    } else {
        match_models(&features::extract(&gray), models, thresholds)
    };
    FrameResult {
        file: name,
        sha256,
        failure: class == FrameClass::Other || canary.is_some(),
        class,
        bright_fraction: Some(bright),
        best_match,
        canary,
        error: None,
    }
}

fn match_models(
    frame: &Features,
    models: &[LoadedModel],
    t: &Thresholds,
) -> (FrameClass, Option<MatchInfo>) {
    let mut best_within: Option<MatchInfo> = None;
    let mut best_outside: Option<MatchInfo> = None;
    for model in models {
        for (index, reference) in model.references.iter().enumerate() {
            let dhash_distance = hamming(frame.dhash, reference.dhash);
            let ahash_distance = hamming(frame.ahash, reference.ahash);
            let similarity = ssim(&frame.thumb, &reference.thumb);
            let within = dhash_distance <= t.max_dhash
                && ahash_distance <= t.max_ahash
                && similarity >= t.min_ssim;
            let slot = if within {
                &mut best_within
            } else {
                &mut best_outside
            };
            if slot.as_ref().is_none_or(|best| similarity > best.ssim) {
                *slot = Some(MatchInfo {
                    model: model.class,
                    model_file: model.file.clone(),
                    reference: index,
                    dhash_distance,
                    ahash_distance,
                    ssim: similarity,
                    within_thresholds: within,
                });
            }
        }
    }
    match best_within {
        Some(found) => (found.model.frame_class(), Some(found)),
        None => (FrameClass::Other, best_outside),
    }
}

// Só os frames de falha são copiados: o restante fica representado apenas pelo
// SHA-256 no relatório (minimização de evidência).
pub fn copy_failures(report: &Report, input: &Path, out: &Path) -> Result<usize> {
    fs::create_dir_all(out).with_context(|| format!("criando {}", out.display()))?;
    let mut copied = 0;
    for frame in report.failures() {
        let source = input.join(&frame.file);
        if !source.is_file() {
            continue;
        }
        fs::copy(&source, out.join(&frame.file))
            .with_context(|| format!("copiando {}", source.display()))?;
        copied += 1;
    }
    Ok(copied)
}
