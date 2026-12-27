use std::fs;
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use everydesk_core::endpoint::EndpointSet;
use everydesk_core::matrix::TrustedKeys;
use everydesk_core::policy::{PolicyDocument, PolicyProfile};
use everydesk_core::unattended::UnattendedConfig;
use serde::{Deserialize, Serialize};

/// `/etc/everydesk/agent.toml`: configuração do administrador, somente leitura para o agente.
/// O que o agente altera em runtime (endpoints, acesso não assistido) fica em `state_dir`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AgentConfig {
    pub state_dir: PathBuf,
    pub log_dir: PathBuf,
    pub policy_path: PathBuf,
    pub matrix_path: PathBuf,
    pub trusted_keys_dir: PathBuf,
    /// O modo laboratório não existe mais (T-139): a chave é aceita e ignorada, para não recusar o
    /// `agent.toml` das instalações anteriores.
    #[serde(rename = "lab_mode", skip_serializing)]
    pub legacy_lab_mode: Option<bool>,
    pub reprobe_interval_secs: u64,
    /// Endereço anunciado ao Control Plane para os endpoints (IP ou FQDN alcançável na LAN/VPN).
    pub cp_announce_address: Option<String>,
    pub cp_heartbeat_secs: u64,
    /// Canal da matriz: base HTTPS com `matrix.toml` e `matrix.toml.minisig`. Sem canal,
    /// vale só a matriz do pacote.
    pub matrix_channel_url: Option<String>,
    pub matrix_channel_interval_secs: u64,
    /// Manifesto de versões consultado por `everydeskctl update check`; no Linux quem atualiza é o
    /// repositório assinado (dnf/apt).
    pub update_manifest_url: Option<String>,
    /// Exporter Prometheus local. Desligado por padrão; endereço fora de loopback é recusado.
    pub metrics_listen: Option<std::net::SocketAddr>,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            state_dir: "/var/lib/everydesk".into(),
            log_dir: "/var/log/everydesk".into(),
            policy_path: "/etc/everydesk/policy.toml".into(),
            matrix_path: "/usr/share/everydesk/matrix/matrix.toml".into(),
            trusted_keys_dir: "/etc/everydesk/matrix-keys.d".into(),
            legacy_lab_mode: None,
            reprobe_interval_secs: 60,
            cp_announce_address: None,
            cp_heartbeat_secs: 15,
            matrix_channel_url: None,
            matrix_channel_interval_secs: 6 * 3600,
            update_manifest_url: None,
            metrics_listen: None,
        }
    }
}

/// Chave pública da matriz embutida no build oficial (variável de build); builds locais usam só o diretório de chaves.
const BUILTIN_MATRIX_KEY: Option<&str> = option_env!("EVERYDESK_MATRIX_PUBKEY");

impl AgentConfig {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        match fs::read_to_string(path) {
            Ok(text) => Ok(toml::from_str(&text)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    pub fn endpoints_path(&self) -> PathBuf {
        self.state_dir.join("endpoints.toml")
    }

    pub fn unattended_path(&self) -> PathBuf {
        self.state_dir.join("unattended.toml")
    }

    /// Som e microfone do servidor próprio por conta (T-242).
    pub fn media_path(&self) -> PathBuf {
        self.state_dir.join("media.toml")
    }

    /// Regras de firewall criadas pelo agente; permite limpar o que sobrou de uma execução anterior.
    pub fn firewall_ledger_path(&self) -> PathBuf {
        self.state_dir.join("firewall.toml")
    }

    pub fn sessions_dir(&self) -> PathBuf {
        self.state_dir.join("sessions")
    }

    pub fn certs_dir(&self) -> PathBuf {
        self.state_dir.join("certs")
    }

    /// Hash NT da senha de cada titular do servidor próprio (SPEC §6.18).
    pub fn ntlm_dir(&self) -> PathBuf {
        self.state_dir.join("ntlm")
    }

    /// Keytab do `TERMSRV/<host>`, com a qual o servidor próprio aceita conta de domínio (SPEC §6.18).
    pub fn kerberos_dir(&self) -> PathBuf {
        self.state_dir.join("kerberos")
    }

    pub fn audit_path(&self) -> PathBuf {
        self.log_dir.join("audit.jsonl")
    }

    /// Política ausente vira o perfil pessoal; política inválida é erro fatal para não rodar com regra errada.
    pub fn load_policy(&self) -> anyhow::Result<PolicyDocument> {
        match fs::read_to_string(&self.policy_path) {
            Ok(text) => Ok(PolicyDocument::from_toml(&text)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                Ok(PolicyDocument::defaults(PolicyProfile::Personal))
            }
            Err(e) => Err(e.into()),
        }
    }

    pub fn trusted_keys(&self) -> TrustedKeys {
        let mut keys = TrustedKeys::new();
        if let Some(builtin) = BUILTIN_MATRIX_KEY
            && let Err(e) = keys.add_base64(builtin)
        {
            tracing::error!(error = %e, "chave embutida da matriz inválida");
        }
        if let Ok(entries) = fs::read_dir(&self.trusted_keys_dir) {
            for entry in entries.filter_map(Result::ok) {
                let path = entry.path();
                if path.extension().is_some_and(|e| e == "pub")
                    && let Ok(content) = fs::read_to_string(&path)
                    && let Err(e) = keys.add_public_key_file(&content)
                {
                    tracing::warn!(path = %path.display(), error = %e, "chave de matriz ignorada");
                }
            }
        }
        keys
    }
}

pub fn load_endpoints(path: &Path) -> anyhow::Result<EndpointSet> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(toml::from_str(&text)?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(EndpointSet::default()),
        Err(e) => Err(e.into()),
    }
}

pub fn load_unattended(path: &Path) -> anyhow::Result<UnattendedConfig> {
    match fs::read_to_string(path) {
        Ok(text) => {
            let cfg: UnattendedConfig = toml::from_str(&text)?;
            cfg.validate()?;
            Ok(cfg)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(UnattendedConfig::default()),
        Err(e) => Err(e.into()),
    }
}

/// Escrita atômica com permissão restrita: configuração de acesso nunca fica legível para outros usuários.
pub fn write_toml<T: Serialize>(path: &Path, value: &T) -> anyhow::Result<()> {
    let text = toml::to_string(value)?;
    Ok(write_atomic(path, text.as_bytes(), 0o640)?)
}

/// Troca atômica (fsync e rename) com o modo dado.
pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    // Temporário próprio de cada gravação: com nome fixo, duas gravações simultâneas do mesmo arquivo
    // intercalavam bytes. O PID evita reaproveitar a sobra de um processo anterior que caiu no meio.
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let tmp = path.with_extension(format!(
        "tmp.{}.{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        use std::io::Write;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(mode)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_files_fall_back_to_safe_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = AgentConfig {
            state_dir: dir.path().into(),
            policy_path: dir.path().join("nao-existe.toml"),
            matrix_path: dir.path().join("matrix.toml"),
            trusted_keys_dir: dir.path().join("keys"),
            ..AgentConfig::default()
        };
        assert_eq!(cfg.load_policy().unwrap().profile, PolicyProfile::Personal);
        let active = crate::matrix_update::load_active(&cfg);
        assert!(active.matrix.entries.is_empty());
        assert!(active.error.is_some());
        assert!(load_endpoints(&cfg.endpoints_path()).unwrap().is_empty());
        assert!(!load_unattended(&cfg.unattended_path()).unwrap().enabled);
    }

    #[test]
    fn unsigned_matrix_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("matrix.toml"), "schema_version = 1\n").unwrap();
        let cfg = AgentConfig {
            matrix_path: dir.path().join("matrix.toml"),
            trusted_keys_dir: dir.path().join("keys"),
            ..AgentConfig::default()
        };
        let active = crate::matrix_update::load_active(&cfg);
        assert!(matches!(
            active.error,
            Some(
                everydesk_core::matrix::MatrixError::NoTrustedKey
                    | everydesk_core::matrix::MatrixError::InvalidSignature
            )
        ));
    }

    #[test]
    fn old_lab_mode_key_is_accepted_and_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        fs::write(&path, "lab_mode = true\nreprobe_interval_secs = 30\n").unwrap();
        let cfg = AgentConfig::load(&path).unwrap();
        assert_eq!(cfg.legacy_lab_mode, Some(true));
        assert_eq!(cfg.reprobe_interval_secs, 30);
        assert!(!toml::to_string(&cfg).unwrap().contains("lab_mode"));
        fs::write(&path, "lab_modo = true\n").unwrap();
        assert!(AgentConfig::load(&path).is_err());
    }

    #[test]
    fn invalid_policy_is_fatal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.toml");
        fs::write(
            &path,
            "schema_version = 1\nprofile = \"personal\"\nfail_closed_on_curtain_loss = false\n",
        )
        .unwrap();
        let cfg = AgentConfig {
            policy_path: path,
            ..AgentConfig::default()
        };
        assert!(cfg.load_policy().is_err());
    }

    #[test]
    fn concurrent_writes_of_the_same_file_never_mix_bytes() {
        // Dois administradores, ou SetUnattendedAccess junto com Deprovision: TOML misturado impede o
        // agente de subir.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("unattended.toml");
        std::thread::scope(|s| {
            for t in 0..8 {
                let path = &path;
                s.spawn(move || {
                    let value = std::collections::BTreeMap::from([("v", "x".repeat(1 + t * 300))]);
                    for _ in 0..100 {
                        write_toml(path, &value).unwrap();
                    }
                });
            }
        });
        let parsed: std::collections::BTreeMap<String, String> =
            toml::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(parsed["v"].len() % 300, 1);
        assert_eq!(
            fs::read_dir(dir.path()).unwrap().count(),
            1,
            "sobrou temporário"
        );
    }
}
