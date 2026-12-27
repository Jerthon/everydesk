//! Canal de distribuição de arquivos já assinados: matriz de compatibilidade e manifestos de
//! atualização. O CP confere a assinatura minisign antes de servir e nunca assina — a
//! chave privada fica fora do CP — e o agente verifica de novo com as próprias chaves confiáveis,
//! então um CP comprometido não consegue distribuir uma matriz adulterada.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use everydesk_core::matrix::{Matrix, TrustedKeys};
use serde::Serialize;
use utoipa::ToSchema;

use crate::AppState;
use crate::config::ChannelConfig;
use crate::error::ApiError;
use crate::keys::sha256;

/// Matriz e manifestos têm poucos KiB; o limite impede que um arquivo errado no diretório vire
/// uma resposta enorme por requisição pública.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SIGNATURE_BYTES: u64 = 4 * 1024;
const MAX_INDEX_ENTRIES: usize = 64;
const SIGNATURE_SUFFIX: &str = ".minisig";
pub const MATRIX_FILE: &str = "matrix.toml";

#[derive(Debug, thiserror::Error)]
pub enum ChannelError {
    #[error("arquivo inexistente no canal")]
    NotFound,
    #[error("arquivo excede o limite do canal")]
    TooLarge,
    #[error("assinatura ausente, inválida ou de chave não confiável")]
    BadSignature,
    #[error("falha de E/S no canal: {0}")]
    Io(#[from] std::io::Error),
}

/// Arquivo cuja assinatura já foi conferida.
#[derive(Debug)]
pub struct ChannelFile {
    pub name: String,
    pub data: Vec<u8>,
    pub signature: String,
    pub sha256: String,
    stamp: Stamp,
}

/// Tamanho e data de modificação do arquivo e da assinatura: muda quando o operador publica.
type Stamp = (u64, Option<SystemTime>, u64, Option<SystemTime>);

#[derive(Debug)]
pub struct ChannelStore {
    dir: PathBuf,
    keys: TrustedKeys,
    files: Mutex<HashMap<String, Arc<ChannelFile>>>,
    matrix: Mutex<Option<(String, Arc<Matrix>)>>,
}

/// Nome publicável: minúsculas, dígitos, `.`, `_` e `-`, sem caminho nem arquivo oculto.
pub fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    name.len() <= 96
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
        && !name.contains("..")
        && !name.ends_with(SIGNATURE_SUFFIX)
}

impl ChannelStore {
    /// Chaves inválidas já são recusadas na validação da configuração; aqui só são ignoradas,
    /// e sem nenhuma chave válida nada é servido.
    pub fn new(config: &ChannelConfig) -> Self {
        let mut keys = TrustedKeys::new();
        for key in &config.trusted_keys {
            if let Err(err) = keys.add_base64(key) {
                tracing::error!(error = %err, "chave do canal ignorada");
            }
        }
        Self {
            dir: config.dir.clone(),
            keys,
            files: Mutex::default(),
            matrix: Mutex::default(),
        }
    }

    pub async fn get(&self, name: &str) -> Result<Arc<ChannelFile>, ChannelError> {
        if !valid_name(name) {
            return Err(ChannelError::NotFound);
        }
        let path = self.dir.join(name);
        let sig_path = self.dir.join(format!("{name}{SIGNATURE_SUFFIX}"));
        let meta = regular_file(&path).await?;
        let sig_meta = regular_file(&sig_path).await?;
        if meta.len() > MAX_FILE_BYTES || sig_meta.len() > MAX_SIGNATURE_BYTES {
            return Err(ChannelError::TooLarge);
        }
        let stamp: Stamp = (
            meta.len(),
            meta.modified().ok(),
            sig_meta.len(),
            sig_meta.modified().ok(),
        );
        if let Some(cached) = self.cached(name)
            && cached.stamp == stamp
        {
            return Ok(cached);
        }
        let data = tokio::fs::read(&path).await?;
        let signature = String::from_utf8(tokio::fs::read(&sig_path).await?)
            .map_err(|_| ChannelError::BadSignature)?;
        self.keys
            .verify(&data, &signature)
            .map_err(|_| ChannelError::BadSignature)?;
        let file = Arc::new(ChannelFile {
            name: name.to_owned(),
            sha256: hex::encode(sha256(&data)),
            data,
            signature,
            stamp,
        });
        let mut files = self.files.lock().unwrap_or_else(PoisonError::into_inner);
        files.insert(name.to_owned(), file.clone());
        Ok(file)
    }

    fn cached(&self, name: &str) -> Option<Arc<ChannelFile>> {
        let files = self.files.lock().unwrap_or_else(PoisonError::into_inner);
        files.get(name).cloned()
    }

    /// Arquivos publicados com assinatura válida; os demais ficam fora do índice e no log.
    pub async fn list(&self) -> Result<Vec<Arc<ChannelFile>>, ChannelError> {
        let mut names = Vec::new();
        let mut dir = match tokio::fs::read_dir(&self.dir).await {
            Ok(dir) => dir,
            // Diretório ainda não criado pelo operador: canal vazio, com aviso já dado na partida.
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err.into()),
        };
        while let Some(entry) = dir.next_entry().await? {
            if let Some(name) = entry.file_name().to_str()
                && valid_name(name)
            {
                names.push(name.to_owned());
            }
        }
        names.sort();
        let mut files = Vec::new();
        for name in names {
            match self.get(&name).await {
                Ok(file) => files.push(file),
                Err(ChannelError::NotFound) => {}
                Err(err) => {
                    tracing::warn!(file = %name, error = %err, "arquivo fora do índice do canal")
                }
            }
            if files.len() == MAX_INDEX_ENTRIES {
                break;
            }
        }
        Ok(files)
    }

    /// Matriz publicada no canal, já verificada, com o SHA-256 do arquivo; `None` quando o
    /// operador não publicou nenhuma.
    pub async fn matrix(&self) -> Result<Option<(String, Arc<Matrix>)>, String> {
        let file = match self.get(MATRIX_FILE).await {
            Ok(file) => file,
            Err(ChannelError::NotFound) => return Ok(None),
            Err(err) => return Err(err.to_string()),
        };
        {
            let cached = self.matrix.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((sha, matrix)) = cached.as_ref()
                && *sha == file.sha256
            {
                return Ok(Some((sha.clone(), matrix.clone())));
            }
        }
        let text = std::str::from_utf8(&file.data).map_err(|_| "matriz não é UTF-8".to_owned())?;
        let matrix = Arc::new(Matrix::parse(text).map_err(|err| err.to_string())?);
        *self.matrix.lock().unwrap_or_else(PoisonError::into_inner) =
            Some((file.sha256.clone(), matrix.clone()));
        Ok(Some((file.sha256.clone(), matrix)))
    }
}

async fn regular_file(path: &std::path::Path) -> Result<std::fs::Metadata, ChannelError> {
    // Link simbólico é recusado: o canal só serve o que está de fato no diretório publicado.
    match tokio::fs::symlink_metadata(path).await {
        Ok(meta) if meta.is_file() => Ok(meta),
        Ok(_) => Err(ChannelError::NotFound),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Err(ChannelError::NotFound),
        Err(err) => Err(err.into()),
    }
}

fn store(state: &AppState) -> Result<&ChannelStore, ApiError> {
    state.channel.as_ref().ok_or(ApiError::NotFound)
}

impl From<ChannelError> for ApiError {
    fn from(err: ChannelError) -> Self {
        match err {
            ChannelError::NotFound => ApiError::NotFound,
            // Erro do operador ao publicar: o cliente tenta de novo depois, o detalhe fica no log.
            ChannelError::TooLarge | ChannelError::BadSignature => {
                ApiError::Unavailable(anyhow::anyhow!("arquivo do canal recusado: {err}"))
            }
            ChannelError::Io(inner) => ApiError::Internal(inner.into()),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ChannelEntry {
    pub name: String,
    pub sha256: String,
    pub size: u64,
    /// Caminho da assinatura minisign, a verificar com as chaves confiáveis do próprio cliente.
    pub signature: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ChannelIndex {
    pub files: Vec<ChannelEntry>,
}

/// Índice dos arquivos publicados com assinatura válida.
#[utoipa::path(get, path = "/v1/channel", tag = "cp",
    responses((status = 200, body = ChannelIndex), (status = 404, description = "Canal não configurado", body = crate::error::ErrorBody)))]
pub async fn index(State(state): State<AppState>) -> Result<Json<ChannelIndex>, ApiError> {
    let files = store(&state)?.list().await?;
    Ok(Json(ChannelIndex {
        files: files
            .iter()
            .map(|file| ChannelEntry {
                name: file.name.clone(),
                sha256: file.sha256.clone(),
                size: file.data.len() as u64,
                signature: format!("/v1/channel/{}{SIGNATURE_SUFFIX}", file.name),
            })
            .collect(),
    }))
}

/// Arquivo publicado ou sua assinatura (`<nome>.minisig`). Público: o conteúdo é assinado e não
/// identifica ninguém; a integridade vem da verificação no cliente, não do transporte.
#[utoipa::path(get, path = "/v1/channel/{file}", tag = "cp",
    params(("file" = String, Path, description = "Nome publicado, ex.: matrix.toml ou matrix.toml.minisig")),
    responses(
        (status = 200, description = "Conteúdo do arquivo", content_type = "application/octet-stream"),
        (status = 304, description = "Inalterado (ETag)"),
        (status = 404, body = crate::error::ErrorBody),
        (status = 503, description = "Arquivo publicado sem assinatura válida", body = crate::error::ErrorBody)))]
pub async fn file(
    State(state): State<AppState>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let store = store(&state)?;
    let (artifact, wants_signature) = match name.strip_suffix(SIGNATURE_SUFFIX) {
        Some(artifact) => (artifact, true),
        None => (name.as_str(), false),
    };
    let file = store.get(artifact).await?;
    let (body, etag, content_type) = if wants_signature {
        (
            file.signature.clone().into_bytes(),
            hex::encode(sha256(file.signature.as_bytes())),
            "text/plain; charset=utf-8",
        )
    } else {
        (
            file.data.clone(),
            file.sha256.clone(),
            content_type(artifact),
        )
    };
    let etag = format!("\"{etag}\"");
    let not_modified = headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|candidate| candidate.trim() == etag);
    let etag = HeaderValue::from_str(&etag).map_err(|err| ApiError::Internal(err.into()))?;
    // `no-cache` obriga a revalidar (304 barato) para uma matriz nova chegar sem esperar cache.
    let common = [
        (header::ETAG, etag),
        (header::CACHE_CONTROL, HeaderValue::from_static("no-cache")),
    ];
    if not_modified {
        return Ok((StatusCode::NOT_MODIFIED, common).into_response());
    }
    Ok((
        common,
        [(header::CONTENT_TYPE, HeaderValue::from_static(content_type))],
        body,
    )
        .into_response())
}

fn content_type(name: &str) -> &'static str {
    match name.rsplit_once('.').map(|(_, ext)| ext) {
        Some("toml") => "application/toml",
        Some("json") => "application/json",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn sign(data: &[u8], keypair: &minisign::KeyPair) -> String {
        minisign::sign(
            Some(&keypair.pk),
            &keypair.sk,
            Cursor::new(data),
            None,
            None,
        )
        .unwrap()
        .into_string()
    }

    fn store_for(dir: &std::path::Path, keypair: &minisign::KeyPair) -> ChannelStore {
        ChannelStore::new(&ChannelConfig {
            dir: dir.to_owned(),
            trusted_keys: vec![keypair.pk.to_base64()],
        })
    }

    #[test]
    fn names_never_escape_the_directory() {
        for ok in ["matrix.toml", "update-stable-windows.json", "a"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in [
            "",
            "../etc/passwd",
            "a/b",
            ".hidden",
            "Matrix.toml",
            "x..y",
            "matrix.toml.minisig",
            "a b",
            "a\\b",
        ] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[tokio::test]
    async fn serves_only_files_signed_by_trusted_key() {
        let dir = tempfile::tempdir().unwrap();
        let trusted = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let other = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let store = store_for(dir.path(), &trusted);
        let data = b"schema_version = 1\n";
        std::fs::write(dir.path().join("matrix.toml"), data).unwrap();
        assert!(matches!(
            store.get("matrix.toml").await,
            Err(ChannelError::NotFound)
        ));

        std::fs::write(dir.path().join("matrix.toml.minisig"), sign(data, &other)).unwrap();
        assert!(matches!(
            store.get("matrix.toml").await,
            Err(ChannelError::BadSignature)
        ));

        std::fs::write(dir.path().join("matrix.toml.minisig"), sign(data, &trusted)).unwrap();
        let file = store.get("matrix.toml").await.unwrap();
        assert_eq!(file.data, data);
        assert_eq!(file.sha256, hex::encode(sha256(data)));
        let (sha, matrix) = store.matrix().await.unwrap().unwrap();
        assert_eq!(sha, file.sha256);
        assert!(matrix.entries.is_empty());

        // Conteúdo trocado sem nova assinatura nunca é servido.
        std::fs::write(dir.path().join("matrix.toml"), b"schema_version = 1\n# x\n").unwrap();
        assert!(matches!(
            store.get("matrix.toml").await,
            Err(ChannelError::BadSignature)
        ));
        assert!(store.list().await.unwrap().is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlinks_and_oversized_files_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let keypair = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let store = store_for(dir.path(), &keypair);
        let secret = outside.path().join("segredo.toml");
        std::fs::write(&secret, b"x").unwrap();
        std::fs::write(
            outside.path().join("segredo.toml.minisig"),
            sign(b"x", &keypair),
        )
        .unwrap();
        std::os::unix::fs::symlink(&secret, dir.path().join("link.toml")).unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("segredo.toml.minisig"),
            dir.path().join("link.toml.minisig"),
        )
        .unwrap();
        assert!(matches!(
            store.get("link.toml").await,
            Err(ChannelError::NotFound)
        ));

        let big = vec![b'a'; usize::try_from(MAX_FILE_BYTES).unwrap() + 1];
        std::fs::write(dir.path().join("big.json"), &big).unwrap();
        std::fs::write(dir.path().join("big.json.minisig"), sign(&big, &keypair)).unwrap();
        assert!(matches!(
            store.get("big.json").await,
            Err(ChannelError::TooLarge)
        ));
    }
}
