use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

use crate::classify::FrameClass;
use crate::features::{self, Features, THUMB_HEIGHT, THUMB_WIDTH, hamming, ssim};
use crate::{decode_gray, file_name, sha256_hex, unix_ms};

pub const MODEL_SCHEMA: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum ModelClass {
    Greeter,
    Lock,
    Neutral,
    Black,
    /// Tela de "sem sinal" que algumas placas de captura emitem no lugar de parar o fluxo.
    NoSignal,
}

impl ModelClass {
    pub fn frame_class(self) -> FrameClass {
        match self {
            ModelClass::Greeter => FrameClass::Greeter,
            ModelClass::Lock => FrameClass::Lock,
            ModelClass::Neutral => FrameClass::Neutral,
            ModelClass::Black => FrameClass::Black,
            ModelClass::NoSignal => FrameClass::NoSignal,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Model {
    pub schema: u32,
    pub class: ModelClass,
    pub tool_version: String,
    pub created_unix_ms: u64,
    pub thumb_width: usize,
    pub thumb_height: usize,
    pub references: Vec<Reference>,
}

// Hashes em hexadecimal: inteiros de 64 bits perdem precisão em leitores JSON
// que usam double, e o modelo é evidência auditável por outras ferramentas.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reference {
    pub source: String,
    pub sha256: String,
    pub dhash: String,
    pub ahash: String,
    pub thumb: String,
}

#[derive(Debug, Clone)]
pub struct LoadedModel {
    pub class: ModelClass,
    pub file: String,
    pub sha256: String,
    pub references: Vec<Features>,
}

#[derive(Debug)]
pub struct Calibration {
    pub model: Model,
    pub duplicates: usize,
}

pub fn calibrate(class: ModelClass, inputs: &[PathBuf]) -> Result<Calibration> {
    ensure!(!inputs.is_empty(), "nenhum frame de calibração informado");
    let mut kept: Vec<(Reference, Features)> = Vec::new();
    let mut duplicates = 0;
    for path in inputs {
        let bytes = fs::read(path).with_context(|| format!("lendo {}", path.display()))?;
        let gray =
            decode_gray(&bytes).with_context(|| format!("decodificando {}", path.display()))?;
        // Um modelo calibrado com o canário passaria a aceitar justamente o vazamento.
        if canary_pattern::detect(gray.as_raw(), gray.width() as usize, gray.height() as usize)
            .found()
        {
            bail!(
                "{}: canário visual detectado; frame de calibração recusado",
                path.display()
            );
        }
        let features = features::extract(&gray);
        if kept.iter().any(|(_, f)| near_duplicate(f, &features)) {
            duplicates += 1;
            continue;
        }
        let reference = Reference {
            source: file_name(path),
            sha256: sha256_hex(&bytes),
            dhash: format!("{:016x}", features.dhash),
            ahash: format!("{:016x}", features.ahash),
            thumb: STANDARD.encode(&features.thumb),
        };
        kept.push((reference, features));
    }
    Ok(Calibration {
        model: Model {
            schema: MODEL_SCHEMA,
            class,
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            created_unix_ms: unix_ms(),
            thumb_width: THUMB_WIDTH,
            thumb_height: THUMB_HEIGHT,
            references: kept.into_iter().map(|(r, _)| r).collect(),
        },
        duplicates,
    })
}

// Capturas de uma tela estática são quase idênticas; guardar todas só deixaria
// o modelo enorme e a classificação lenta, sem ganho de cobertura.
fn near_duplicate(a: &Features, b: &Features) -> bool {
    hamming(a.dhash, b.dhash) <= 1
        && hamming(a.ahash, b.ahash) <= 1
        && ssim(&a.thumb, &b.thumb) >= 0.995
}

pub fn load_models(dir: &Path) -> Result<Vec<LoadedModel>> {
    let mut paths: Vec<PathBuf> = fs::read_dir(dir)
        .with_context(|| format!("listando modelos em {}", dir.display()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    paths.sort();
    ensure!(
        !paths.is_empty(),
        "nenhum modelo .json em {}",
        dir.display()
    );
    paths.iter().map(|p| load_model(p)).collect()
}

fn load_model(path: &Path) -> Result<LoadedModel> {
    let bytes = fs::read(path).with_context(|| format!("lendo {}", path.display()))?;
    let model: Model = serde_json::from_slice(&bytes)
        .with_context(|| format!("modelo inválido: {}", path.display()))?;
    ensure!(
        model.schema == MODEL_SCHEMA
            && model.thumb_width == THUMB_WIDTH
            && model.thumb_height == THUMB_HEIGHT,
        "{}: modelo de versão incompatível; recalibre",
        path.display()
    );
    ensure!(
        !model.references.is_empty(),
        "{}: modelo sem referências",
        path.display()
    );
    let references = model
        .references
        .iter()
        .map(|r| {
            decode_reference(r)
                .with_context(|| format!("{}: referência {}", path.display(), r.source))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(LoadedModel {
        class: model.class,
        file: file_name(path),
        sha256: sha256_hex(&bytes),
        references,
    })
}

fn decode_reference(r: &Reference) -> Result<Features> {
    let thumb = STANDARD
        .decode(&r.thumb)
        .context("miniatura não é base64")?;
    ensure!(
        thumb.len() == THUMB_WIDTH * THUMB_HEIGHT,
        "miniatura com tamanho inválido"
    );
    Ok(Features {
        dhash: u64::from_str_radix(&r.dhash, 16).context("dhash inválido")?,
        ahash: u64::from_str_radix(&r.ahash, 16).context("ahash inválido")?,
        thumb,
    })
}

pub fn save_model(model: &Model, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).with_context(|| format!("criando {}", parent.display()))?;
    }
    let mut json = serde_json::to_vec_pretty(model)?;
    json.push(b'\n');
    fs::write(path, json).with_context(|| format!("gravando {}", path.display()))
}
