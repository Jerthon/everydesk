//! Roteamento de áudio da sessão em modo privado (AUD-01, SEC-13).
//! Lista de permissão: só o nó do backend RDP pode tocar ou capturar; todo o resto é tratado como físico,
//! inclusive sinks de rede (AirPlay/RAOP), que também tocam numa sala.

use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use everydesk_probe::exec::CommandRunner;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeClass {
    Sink,
    Source,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioNode {
    pub id: u32,
    pub name: String,
    pub description: String,
    pub class: NodeClass,
    pub state: String,
    pub muted: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Defaults {
    pub sink: Option<String>,
    pub source: Option<String>,
}

fn default_name(value: &Value) -> Option<String> {
    match value {
        Value::Object(map) => map.get("name").and_then(Value::as_str).map(str::to_owned),
        Value::String(text) => serde_json::from_str::<Value>(text)
            .ok()
            .and_then(|v| v.get("name").and_then(Value::as_str).map(str::to_owned)),
        _ => None,
    }
}

/// Interpreta a saída de `pw-dump`: nós de áudio com estado/mudo e os padrões configurados pelo usuário.
pub fn parse_pw_dump(json: &str) -> (Vec<AudioNode>, Defaults) {
    let Ok(Value::Array(objects)) = serde_json::from_str::<Value>(json) else {
        return (Vec::new(), Defaults::default());
    };
    let mut nodes = Vec::new();
    let mut defaults = Defaults::default();
    for obj in &objects {
        match obj.get("type").and_then(Value::as_str) {
            Some("PipeWire:Interface:Node") => {
                let info = &obj["info"];
                let props = &info["props"];
                let class = match props.get("media.class").and_then(Value::as_str) {
                    Some(c) if c.starts_with("Audio/Sink") => NodeClass::Sink,
                    Some(c) if c.starts_with("Audio/Source") => NodeClass::Source,
                    _ => continue,
                };
                let muted = info
                    .get("params")
                    .and_then(|p| p.get("Props"))
                    .and_then(Value::as_array)
                    .and_then(|list| {
                        list.iter()
                            .find_map(|entry| entry.get("mute").and_then(Value::as_bool))
                    });
                nodes.push(AudioNode {
                    id: obj.get("id").and_then(Value::as_u64).unwrap_or(0) as u32,
                    name: props
                        .get("node.name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    description: props
                        .get("node.description")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    class,
                    state: info
                        .get("state")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    muted,
                });
            }
            Some("PipeWire:Interface:Metadata")
                if obj["props"].get("metadata.name").and_then(Value::as_str) == Some("default") =>
            {
                for entry in obj
                    .get("metadata")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    match entry.get("key").and_then(Value::as_str) {
                        Some("default.configured.audio.sink") => {
                            defaults.sink = default_name(&entry["value"])
                        }
                        Some("default.configured.audio.source") => {
                            defaults.source = default_name(&entry["value"])
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    (nodes, defaults)
}

/// Plano de restauração persistido no runtime dir da sessão: sobrevive a reinício do agente de sessão.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct RestorePlan {
    default_sink: Option<String>,
    default_source: Option<String>,
    muted_by_us: Vec<String>,
}

#[derive(Debug)]
pub struct AudioRouter {
    runner: Arc<dyn CommandRunner>,
    plan_path: PathBuf,
    rdp_patterns: Vec<String>,
}

pub const DEFAULT_RDP_PATTERNS: &[&str] = &[
    "krdp",
    "remote-desktop",
    "remote_desktop",
    "remotedesktop",
    "rdp",
];

impl AudioRouter {
    pub fn new(runner: Arc<dyn CommandRunner>, plan_path: PathBuf) -> Self {
        Self {
            runner,
            plan_path,
            rdp_patterns: DEFAULT_RDP_PATTERNS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }

    pub fn is_rdp(&self, node: &AudioNode) -> bool {
        let haystack = format!("{} {}", node.name, node.description).to_ascii_lowercase();
        self.rdp_patterns.iter().any(|p| haystack.contains(p))
    }

    pub async fn snapshot(&self) -> io::Result<(Vec<AudioNode>, Defaults)> {
        let out = self.runner.run("pw-dump", &[], None).await?;
        if !out.success() {
            return Err(io::Error::other(format!(
                "pw-dump falhou: {}",
                out.stderr.trim()
            )));
        }
        Ok(parse_pw_dump(&out.stdout))
    }

    async fn wpctl(&self, args: &[&str]) -> io::Result<()> {
        let out = self.runner.run("wpctl", args, None).await?;
        if out.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "wpctl {} falhou: {}",
                args.join(" "),
                out.stderr.trim()
            )))
        }
    }

    fn load_plan(&self) -> Option<RestorePlan> {
        fs::read(&self.plan_path)
            .ok()
            .and_then(|d| serde_json::from_slice(&d).ok())
    }

    fn save_plan(&self, plan: &RestorePlan) -> io::Result<()> {
        if let Some(dir) = self.plan_path.parent() {
            fs::create_dir_all(dir)?;
        }
        fs::write(
            &self.plan_path,
            serde_json::to_vec(plan).map_err(io::Error::other)?,
        )
    }

    /// Idempotente: reaplicar não sobrescreve o plano com o estado já alterado por nós.
    pub async fn apply_private(&self) -> io::Result<()> {
        let (nodes, defaults) = self.snapshot().await?;
        let mut plan = self.load_plan().unwrap_or_else(|| RestorePlan {
            default_sink: defaults.sink.clone(),
            default_source: defaults.source.clone(),
            muted_by_us: Vec::new(),
        });
        for class in [NodeClass::Sink, NodeClass::Source] {
            if let Some(rdp) = nodes.iter().find(|n| n.class == class && self.is_rdp(n)) {
                self.wpctl(&["set-default", &rdp.id.to_string()]).await?;
            }
        }
        for node in nodes.iter().filter(|n| !self.is_rdp(n)) {
            if node.muted == Some(true) {
                continue;
            }
            self.wpctl(&["set-mute", &node.id.to_string(), "1"]).await?;
            if !plan.muted_by_us.contains(&node.name) {
                plan.muted_by_us.push(node.name.clone());
            }
        }
        self.save_plan(&plan)
    }

    /// Desfaz só o que o EveryDesk mudou; mudanças do próprio usuário durante a sessão são preservadas.
    pub async fn restore(&self) -> io::Result<()> {
        let Some(plan) = self.load_plan() else {
            return Ok(());
        };
        let (nodes, _) = self.snapshot().await?;
        let id_of = |name: &str| {
            nodes
                .iter()
                .find(|n| n.name == name)
                .map(|n| n.id.to_string())
        };
        for name in &plan.muted_by_us {
            if let Some(id) = id_of(name) {
                self.wpctl(&["set-mute", &id, "0"]).await?;
            }
        }
        for name in [&plan.default_sink, &plan.default_source]
            .into_iter()
            .flatten()
        {
            if let Some(id) = id_of(name) {
                self.wpctl(&["set-default", &id]).await?;
            }
        }
        fs::remove_file(&self.plan_path).or_else(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                Ok(())
            } else {
                Err(e)
            }
        })
    }

    /// (áudio físico tocando, captura física ativa) para os invariantes I-4 e I-6.
    pub fn assess(&self, nodes: &[AudioNode]) -> (bool, bool) {
        let live =
            |n: &&AudioNode| !self.is_rdp(n) && n.state == "running" && n.muted != Some(true);
        let physical_running = nodes
            .iter()
            .filter(|n| n.class == NodeClass::Sink)
            .any(|n| live(&n));
        let capture = nodes
            .iter()
            .filter(|n| n.class == NodeClass::Source)
            .any(|n| live(&n));
        (physical_running, capture)
    }
}

#[cfg(test)]
mod tests {
    use everydesk_probe::exec::FakeRunner;

    use super::*;

    const DUMP: &str = r#"[
  {"id": 63, "type": "PipeWire:Interface:Node", "info": {"state": "running",
    "props": {"media.class": "Audio/Sink", "node.name": "alsa_output.pci.iec958-stereo", "node.description": "HD Audio", "device.api": "alsa"},
    "params": {"Props": [{"mute": false, "channelVolumes": [1.0, 1.0]}]}}},
  {"id": 44, "type": "PipeWire:Interface:Node", "info": {"state": "suspended",
    "props": {"media.class": "Audio/Sink", "node.name": "raop_sink.sala", "node.description": "AirPlay da sala"},
    "params": {"Props": [{"mute": false}]}}},
  {"id": 70, "type": "PipeWire:Interface:Node", "info": {"state": "running",
    "props": {"media.class": "Audio/Sink", "node.name": "krdp_virtual_sink", "node.description": "KRdp"},
    "params": {"Props": [{"mute": false}]}}},
  {"id": 59, "type": "PipeWire:Interface:Node", "info": {"state": "suspended",
    "props": {"media.class": "Audio/Source", "node.name": "alsa_input.usb-webcam", "node.description": "Webcam"},
    "params": {"Props": [{"mute": true}]}}},
  {"id": 80, "type": "PipeWire:Interface:Node", "info": {"state": "running",
    "props": {"media.class": "Stream/Output/Audio", "node.name": "firefox"}}},
  {"id": 30, "type": "PipeWire:Interface:Metadata", "props": {"metadata.name": "default"},
    "metadata": [
      {"subject": 0, "key": "default.configured.audio.sink", "type": "Spa:String:JSON", "value": {"name": "alsa_output.pci.iec958-stereo"}},
      {"subject": 0, "key": "default.configured.audio.source", "type": "Spa:String:JSON", "value": "{\"name\":\"alsa_input.usb-webcam\"}"}
    ]}
]"#;

    fn router(dir: &tempfile::TempDir, fake: Arc<FakeRunner>) -> AudioRouter {
        AudioRouter::new(fake, dir.path().join("audio-restore.json"))
    }

    #[test]
    fn parses_nodes_and_defaults() {
        let (nodes, defaults) = parse_pw_dump(DUMP);
        assert_eq!(nodes.len(), 4);
        assert_eq!(
            defaults.sink.as_deref(),
            Some("alsa_output.pci.iec958-stereo")
        );
        assert_eq!(defaults.source.as_deref(), Some("alsa_input.usb-webcam"));
        assert_eq!(nodes.iter().find(|n| n.id == 59).unwrap().muted, Some(true));
    }

    #[test]
    fn only_rdp_node_may_play() {
        let dir = tempfile::tempdir().unwrap();
        let r = router(&dir, Arc::new(FakeRunner::new()));
        let (nodes, _) = parse_pw_dump(DUMP);
        assert_eq!(r.assess(&nodes), (true, false));
        let silent: Vec<AudioNode> = nodes
            .into_iter()
            .map(|mut n| {
                if !r.is_rdp(&n) {
                    n.muted = Some(true);
                }
                n
            })
            .collect();
        assert_eq!(r.assess(&silent), (false, false));
    }

    #[tokio::test]
    async fn private_routing_mutes_every_non_rdp_node_and_restores() {
        let dir = tempfile::tempdir().unwrap();
        let fake = Arc::new(FakeRunner::new());
        fake.respond("pw-dump", 0, DUMP);
        for line in [
            "wpctl set-default 70",
            "wpctl set-mute 63 1",
            "wpctl set-mute 44 1",
            "wpctl set-mute 63 0",
            "wpctl set-mute 44 0",
            "wpctl set-default 63",
            "wpctl set-default 59",
        ] {
            fake.respond(line, 0, "");
        }
        let r = router(&dir, fake.clone());
        r.apply_private().await.unwrap();
        let calls = fake.calls();
        assert!(calls.contains(&"wpctl set-default 70".to_owned()));
        assert!(
            calls.contains(&"wpctl set-mute 44 1".to_owned()),
            "sink de rede também é físico"
        );
        assert!(
            !calls.contains(&"wpctl set-mute 59 1".to_owned()),
            "já estava mudo"
        );
        assert!(
            !calls.contains(&"wpctl set-mute 70 1".to_owned()),
            "nó RDP nunca é silenciado"
        );
        r.restore().await.unwrap();
        let calls = fake.calls();
        assert!(calls.contains(&"wpctl set-mute 63 0".to_owned()));
        assert!(calls.contains(&"wpctl set-default 63".to_owned()));
        assert!(!dir.path().join("audio-restore.json").exists());
    }

    #[tokio::test]
    async fn reapplying_keeps_original_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let fake = Arc::new(FakeRunner::new());
        fake.respond("pw-dump", 0, DUMP);
        for line in [
            "wpctl set-default 70",
            "wpctl set-mute 63 1",
            "wpctl set-mute 44 1",
        ] {
            fake.respond(line, 0, "");
        }
        let r = router(&dir, fake);
        r.apply_private().await.unwrap();
        r.apply_private().await.unwrap();
        let plan: RestorePlan =
            serde_json::from_slice(&fs::read(dir.path().join("audio-restore.json")).unwrap())
                .unwrap();
        assert_eq!(
            plan.default_sink.as_deref(),
            Some("alsa_output.pci.iec958-stereo")
        );
        assert_eq!(plan.muted_by_us.len(), 2);
    }
}
