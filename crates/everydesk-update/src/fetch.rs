//! Download com limite de tamanho e verificação incremental de SHA-256.

use std::path::Path;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use crate::UpdateError;

/// Redirecionamento é comum em CDN; a integridade vem do SHA-256 assinado, então só o esquema importa:
/// nunca sair de HTTPS no meio do caminho.
pub fn http_client() -> Result<reqwest::Client, UpdateError> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::custom(
            |attempt| match redirect_check(attempt.previous(), attempt.url()) {
                Ok(()) => attempt.follow(),
                Err(reason) => attempt.error(reason),
            },
        ))
        .build()
        .map_err(|e| UpdateError::Network(e.to_string()))
}

fn redirect_check(previous: &[url::Url], next: &url::Url) -> Result<(), &'static str> {
    if previous.len() >= 5 {
        return Err("redirecionamentos demais");
    }
    // HTTP só em loopback e só se a cadeia inteira já era HTTP: um servidor HTTPS hostil não leva o
    // atualizador a um GET num serviço local.
    let downgrade = next.scheme() != "https" && previous.iter().any(|u| u.scheme() == "https");
    if downgrade || crate::validate_url(next.as_str()).is_err() {
        return Err("redirecionamento para origem não HTTPS");
    }
    Ok(())
}

async fn send(client: &reqwest::Client, url: &str) -> Result<reqwest::Response, UpdateError> {
    let url = crate::validate_url(url)?;
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|e| UpdateError::Network(e.to_string()))?;
    let status = response.status();
    if !status.is_success() {
        return Err(UpdateError::Http(status.as_u16()));
    }
    Ok(response)
}

/// Documento pequeno (manifesto, assinatura, matriz) inteiro em memória, abortando ao passar do limite
/// em vez de confiar no Content-Length declarado pelo servidor.
pub async fn fetch_limited(
    client: &reqwest::Client,
    url: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, UpdateError> {
    let mut response = send(client, url).await?;
    if response.content_length().is_some_and(|len| len > max_bytes) {
        return Err(UpdateError::TooLarge(max_bytes));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| UpdateError::Network(e.to_string()))?
    {
        if body.len() as u64 + chunk.len() as u64 > max_bytes {
            return Err(UpdateError::TooLarge(max_bytes));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Grava em `.part` com permissão restrita e só renomeia para `dest` depois de conferir tamanho e hash.
pub async fn download_verified(
    client: &reqwest::Client,
    url: &str,
    dest: &Path,
    expected_size: u64,
    expected_sha256: &str,
) -> Result<(), UpdateError> {
    let mut response = send(client, url).await?;
    if response
        .content_length()
        .is_some_and(|len| len != expected_size)
    {
        return Err(UpdateError::Integrity);
    }
    if let Some(dir) = dest.parent() {
        tokio::fs::create_dir_all(dir).await?;
    }
    let part = dest.with_extension("part");
    let result = async {
        let mut options = tokio::fs::OpenOptions::new();
        options.create(true).write(true).truncate(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(&part).await?;
        let mut hasher = Sha256::new();
        let mut written: u64 = 0;
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| UpdateError::Network(e.to_string()))?
        {
            written += chunk.len() as u64;
            if written > expected_size {
                return Err(UpdateError::Integrity);
            }
            hasher.update(&chunk);
            file.write_all(&chunk).await?;
        }
        file.sync_all().await?;
        if written != expected_size || hex::encode(hasher.finalize()) != expected_sha256 {
            return Err(UpdateError::Integrity);
        }
        Ok(())
    }
    .await;
    match result {
        Ok(()) => {
            tokio::fs::rename(&part, dest).await?;
            Ok(())
        }
        Err(e) => {
            let _ = tokio::fs::remove_file(&part).await;
            Err(e)
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    /// Servidor HTTP/1.1 mínimo em loopback: caminho → (status, corpo). Evita depender de rede real.
    pub(crate) async fn serve(routes: HashMap<String, (u16, Vec<u8>)>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let routes = Arc::new(routes);
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let routes = routes.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let mut read = 0;
                    loop {
                        let Ok(n) = socket.read(&mut buf[read..]).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        read += n;
                        if buf[..read].windows(4).any(|w| w == b"\r\n\r\n") || read == buf.len() {
                            break;
                        }
                    }
                    let request = String::from_utf8_lossy(&buf[..read]);
                    let path = request.split_whitespace().nth(1).unwrap_or("/").to_owned();
                    let (status, body) = routes
                        .get(&path)
                        .cloned()
                        .unwrap_or((404, b"nao encontrado".to_vec()));
                    let head = format!(
                        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(head.as_bytes()).await;
                    let _ = socket.write_all(&body).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn limits_and_integrity() {
        let body = b"pacote".repeat(100);
        let digest = crate::sha256_hex(&body);
        let base = serve(HashMap::from([
            ("/a.msi".to_owned(), (200, body.clone())),
            ("/grande".to_owned(), (200, vec![0u8; 4096])),
            ("/erro".to_owned(), (500, Vec::new())),
        ]))
        .await;
        let client = http_client().unwrap();

        assert_eq!(
            fetch_limited(&client, &format!("{base}/a.msi"), 1024)
                .await
                .unwrap(),
            body
        );
        assert!(matches!(
            fetch_limited(&client, &format!("{base}/grande"), 1024).await,
            Err(UpdateError::TooLarge(1024))
        ));
        assert!(matches!(
            fetch_limited(&client, &format!("{base}/erro"), 1024).await,
            Err(UpdateError::Http(500))
        ));

        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("staging/a.msi");
        download_verified(
            &client,
            &format!("{base}/a.msi"),
            &dest,
            body.len() as u64,
            &digest,
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), body);

        let bad = dir.path().join("staging/b.msi");
        assert!(matches!(
            download_verified(
                &client,
                &format!("{base}/a.msi"),
                &bad,
                body.len() as u64,
                &"0".repeat(64)
            )
            .await,
            Err(UpdateError::Integrity)
        ));
        assert!(!bad.exists());
        assert!(!bad.with_extension("part").exists());
        assert!(matches!(
            download_verified(&client, &format!("{base}/a.msi"), &bad, 10, &digest).await,
            Err(UpdateError::Integrity)
        ));
    }

    /// O HTTP em loopback existe para teste; um servidor HTTPS hostil não pode desviar o atualizador
    /// (SYSTEM no Windows) para um GET num serviço local.
    #[test]
    fn redirect_never_leaves_https() {
        let url = |s: &str| url::Url::parse(s).unwrap();
        let origin = [url("https://updates.example/a.msi")];
        let cdn = url("https://cdn.example/a.msi");
        let local = url("http://127.0.0.1:8080/a.msi");
        assert_eq!(redirect_check(&origin, &cdn), Ok(()));
        assert!(redirect_check(&origin, &local).is_err());
        assert!(redirect_check(&[url("http://localhost:1/a"), cdn.clone()], &local).is_err());
        assert_eq!(
            redirect_check(&[url("http://localhost:1/a")], &local),
            Ok(())
        );
        assert!(redirect_check(&[url("http://localhost:1/a")], &url("http://10.0.0.1/a")).is_err());
        assert!(redirect_check(&vec![cdn.clone(); 5], &cdn).is_err());
    }

    #[tokio::test]
    async fn plain_http_outside_loopback_is_refused() {
        let client = http_client().unwrap();
        assert!(matches!(
            fetch_limited(&client, "http://updates.example/m.json", 10).await,
            Err(UpdateError::Url(_))
        ));
    }
}
