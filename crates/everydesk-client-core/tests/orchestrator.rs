//! Orquestrador de conexão sobre o `FakeEngine`: etapas, códigos `ED-*`, cofre, certificados,
//! reconexão e auditoria, sem rede.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use everydesk_client_core::everydesk_rdp::fake::{
    FakeAttempt, FakeEngine, FakeScript, pattern_pixel,
};
use everydesk_client_core::everydesk_rdp::{
    ChannelId, ChannelState, CursorImage, DesktopSpec, DisconnectReason, MonitorLayout,
    RemoteCursor,
};
use everydesk_client_core::{
    AuditKind, ClientEvent, ClientSettings, ClipboardRefused, ConnectOptions, ConnectionManager,
    CredentialRequest, CredentialVault, MAX_CLIPBOARD_BYTES, MemoryVault, MicPermission,
    NetworkSnapshot, PinRequest, ProfileRepository, PromptedCredential, ReconnectPolicy, Stage,
    StageStatus, UserPrompt, VaultKey,
};
use everydesk_core::cert::{CertPolicy, format_fingerprint};
use everydesk_core::policy::PolicyProfile;
use everydesk_core::profile::{
    ConnectionProfile, GatewayConfig, GatewayTransport, RoutePreference,
};
use everydesk_core::{Identity, ReasonCode, SessionMode};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

const HOST_SECRET: &str = "Senha-Do-Host-7f3a";
const GATEWAY_SECRET: &str = "Senha-Do-Gateway-91bc";
const HOST_ACCOUNT: &str = "CORP\\conta.remota";
const GATEWAY_ACCOUNT: &str = "conta.gateway@empresa.example";

#[derive(Default)]
struct TestPrompt {
    pin_answer: bool,
    password: Option<&'static str>,
    pins: Mutex<Vec<PinRequest>>,
    credentials: Mutex<Vec<CredentialRequest>>,
}

#[async_trait]
impl UserPrompt for TestPrompt {
    async fn credentials(&self, request: CredentialRequest) -> Option<PromptedCredential> {
        let identity = request.suggested_identity.clone()?;
        self.credentials.lock().expect("trava").push(request);
        Some(PromptedCredential {
            identity,
            password: Zeroizing::new(self.password?.to_owned()),
            remember: false,
        })
    }

    async fn confirm_pin(&self, request: PinRequest) -> bool {
        self.pins.lock().expect("trava").push(request);
        self.pin_answer
    }
}

struct Harness {
    _dir: tempfile::TempDir,
    repo: Arc<ProfileRepository>,
    vault: Arc<MemoryVault>,
    engine: FakeEngine,
    prompt: Arc<TestPrompt>,
}

impl Harness {
    fn new(script: FakeScript) -> Self {
        Self::with_prompt(script, TestPrompt::default())
    }

    fn with_prompt(script: FakeScript, prompt: TestPrompt) -> Self {
        Self::with_vault(script, prompt, MemoryVault::new())
    }

    fn with_vault(script: FakeScript, prompt: TestPrompt, vault: MemoryVault) -> Self {
        let dir = tempfile::tempdir().expect("diretório temporário");
        let repo = Arc::new(ProfileRepository::open(dir.path()).expect("repositório"));
        Self {
            _dir: dir,
            repo,
            vault: Arc::new(vault),
            engine: FakeEngine::new(script),
            prompt: Arc::new(prompt),
        }
    }

    fn manager(&self, settings: ClientSettings) -> ConnectionManager {
        let vault: Arc<dyn CredentialVault> = self.vault.clone();
        ConnectionManager::new(
            Arc::new(self.engine.clone()),
            vault,
            Arc::clone(&self.repo),
            settings,
            self.prompt.clone(),
        )
        .with_network_snapshot(NetworkSnapshot::default())
    }

    fn profile(&self, mutate: impl FnOnce(&mut ConnectionProfile)) -> ConnectionProfile {
        let mut profile = ConnectionProfile::new("laboratório", "pc-financeiro.empresa.example");
        profile.host_account = Some(Identity::parse(HOST_ACCOUNT).expect("conta válida"));
        mutate(&mut profile);
        self.repo.save(&profile).expect("perfil válido");
        profile
    }

    fn store(&self, key: VaultKey, secret: &str) {
        self.vault.store(key, secret).expect("cofre em memória");
    }
}

fn with_gateway(profile: &mut ConnectionProfile) {
    profile.route = RoutePreference::GatewayAlways;
    profile.gateway = Some(GatewayConfig {
        host: "gw.empresa.example".to_owned(),
        port: 443,
        transport: GatewayTransport::Auto,
        account: Some(Identity::parse(GATEWAY_ACCOUNT).expect("conta válida")),
    });
}

async fn collect_until(
    rx: &mut mpsc::UnboundedReceiver<ClientEvent>,
    seen: &mut Vec<ClientEvent>,
    done: impl Fn(&ClientEvent) -> bool,
) {
    loop {
        let event = tokio::time::timeout(Duration::from_secs(60), rx.recv())
            .await
            .expect("evento esperado não chegou")
            .expect("canal de eventos fechado antes da hora");
        let stop = done(&event);
        seen.push(event);
        if stop {
            return;
        }
    }
}

fn stage_trace(events: &[ClientEvent]) -> Vec<(Stage, String)> {
    events
        .iter()
        .filter_map(|e| match e {
            ClientEvent::Stage { stage, status, .. } => Some((
                *stage,
                match status {
                    StageStatus::Started => "started".to_owned(),
                    StageStatus::Succeeded => "succeeded".to_owned(),
                    StageStatus::Skipped => "skipped".to_owned(),
                    StageStatus::Failed { code, .. } => format!("failed:{}", code.code()),
                },
            )),
            _ => None,
        })
        .collect()
}

fn s(stage: Stage, status: &str) -> (Stage, String) {
    (stage, status.to_owned())
}

#[tokio::test]
async fn stages_in_order_frames_and_clean_disconnect() {
    let h = Harness::new(FakeScript::default());
    let profile = h.profile(|_| {});
    h.store(VaultKey::host(profile.id), HOST_SECRET);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let connection = h
        .manager(ClientSettings::default())
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap();

    let mut events = Vec::new();
    collect_until(&mut rx, &mut events, |e| {
        matches!(e, ClientEvent::FrameReady { .. })
    })
    .await;
    assert_eq!(
        stage_trace(&events),
        vec![
            s(Stage::Route, "started"),
            s(Stage::Route, "succeeded"),
            s(Stage::Gateway, "skipped"),
            s(Stage::Tls, "started"),
            s(Stage::Tls, "succeeded"),
            s(Stage::Nla, "started"),
            s(Stage::Nla, "succeeded"),
            s(Stage::Channels, "started"),
            s(Stage::Channels, "succeeded"),
            s(Stage::Session, "started"),
            s(Stage::Session, "succeeded"),
        ]
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ClientEvent::Connected { attempt: 1 }))
    );
    let snapshot = connection.framebuffer().snapshot().unwrap();
    assert_eq!(&snapshot.bgra[..4], &pattern_pixel(snapshot.seq));

    connection.disconnect();
    collect_until(&mut rx, &mut events, |e| matches!(e, ClientEvent::Closed)).await;
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::Disconnected {
            reason: DisconnectReason::UserRequested,
            will_reconnect: false
        }
    )));
    assert_eq!(h.engine.log().disconnects, 1);
    assert_eq!(
        h.engine.log().connects[0].credentials.password.as_str(),
        HOST_SECRET
    );
}

#[tokio::test]
async fn wrong_password_fails_at_nla_with_ed_auth_001() {
    let h = Harness::new(FakeScript {
        host_password: Some("a-certa".to_owned()),
        ..FakeScript::default()
    });
    let profile = h.profile(|_| {});
    h.store(VaultKey::host(profile.id), "a-errada");
    let (tx, mut rx) = mpsc::unbounded_channel();
    let failure = h
        .manager(ClientSettings::default())
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap_err();
    assert_eq!(failure.stage, Stage::Nla);
    assert_eq!(failure.code, ReasonCode::AuthFailed);
    assert!(!failure.retryable);
    let mut events = Vec::new();
    collect_until(&mut rx, &mut events, |e| matches!(e, ClientEvent::Closed)).await;
    assert!(stage_trace(&events).contains(&s(Stage::Nla, "failed:ED-AUTH-001")));
}

#[tokio::test]
async fn tofu_pin_is_written_to_profile_and_not_asked_again() {
    let cert = FakeScript::self_signed_certificate("krdp-lab");
    let h = Harness::with_prompt(
        FakeScript {
            host_certificate: cert.clone(),
            ..FakeScript::default()
        },
        TestPrompt {
            pin_answer: true,
            ..TestPrompt::default()
        },
    );
    let profile = h.profile(|_| {});
    h.store(VaultKey::host(profile.id), HOST_SECRET);
    let manager = h.manager(ClientSettings::default());

    let (tx, _rx) = mpsc::unbounded_channel();
    let first = manager
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap();
    assert_eq!(
        h.repo.get(profile.id).unwrap().cert_policy,
        CertPolicy::Pinned {
            sha256: cert.sha256.clone()
        }
    );
    assert_eq!(
        h.prompt.pins.lock().unwrap()[0].sha256,
        format_fingerprint(&cert.sha256)
    );
    first.close().await;

    let (tx, _rx) = mpsc::unbounded_channel();
    let second = manager
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap();
    assert_eq!(
        h.prompt.pins.lock().unwrap().len(),
        1,
        "certificado fixado não pede de novo"
    );
    second.close().await;
}

#[tokio::test]
async fn changed_certificate_is_blocked_with_both_fingerprints() {
    let old = FakeScript::self_signed_certificate("antigo");
    let new = FakeScript::self_signed_certificate("novo");
    let h = Harness::with_prompt(
        FakeScript {
            host_certificate: new.clone(),
            ..FakeScript::default()
        },
        TestPrompt {
            pin_answer: true,
            ..TestPrompt::default()
        },
    );
    let profile = h.profile(|p| {
        p.cert_policy = CertPolicy::Pinned {
            sha256: old.sha256.clone(),
        }
    });
    h.store(VaultKey::host(profile.id), HOST_SECRET);
    let (tx, _rx) = mpsc::unbounded_channel();
    let failure = h
        .manager(ClientSettings::default())
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap_err();
    assert_eq!(failure.stage, Stage::Tls);
    assert_eq!(failure.code, ReasonCode::CertPinMismatch);
    let issue = failure.certificate.unwrap();
    assert_eq!(issue.pinned_sha256, Some(format_fingerprint(&old.sha256)));
    assert_eq!(issue.presented_sha256, format_fingerprint(&new.sha256));
    assert!(h.prompt.pins.lock().unwrap().is_empty());
    assert_eq!(
        h.repo.get(profile.id).unwrap().cert_policy,
        CertPolicy::Pinned { sha256: old.sha256 }
    );
}

#[tokio::test]
async fn corporate_policy_refuses_tofu_and_blocks_clipboard() {
    let h = Harness::with_prompt(
        FakeScript {
            host_certificate: FakeScript::self_signed_certificate("grd"),
            ..FakeScript::default()
        },
        TestPrompt {
            pin_answer: true,
            ..TestPrompt::default()
        },
    );
    let profile = h.profile(|_| {});
    h.store(VaultKey::host(profile.id), HOST_SECRET);
    let corporate = ClientSettings {
        policy: PolicyProfile::Corporate,
        ..ClientSettings::default()
    };
    let (tx, _rx) = mpsc::unbounded_channel();
    let failure = h
        .manager(corporate.clone())
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap_err();
    assert_eq!(failure.code, ReasonCode::CertTofuForbidden);
    assert!(h.prompt.pins.lock().unwrap().is_empty());

    // O motor falso entrega o texto do host mesmo assim: quem barra é o núcleo.
    let h = Harness::new(FakeScript {
        host_clipboard: Some("texto do host".to_owned()),
        ..FakeScript::default()
    });
    let profile = h.profile(|_| {});
    h.store(VaultKey::host(profile.id), HOST_SECRET);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let connection = h
        .manager(corporate)
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap();
    let mut events = Vec::new();
    collect_until(&mut rx, &mut events, |e| {
        matches!(e, ClientEvent::Connected { .. })
    })
    .await;
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::ChannelState {
            channel: ChannelId::Cliprdr,
            state: ChannelState::BlockedByPolicy
        }
    )));
    assert!(!h.engine.log().connects[0].channels.cliprdr);
    let features = connection.features();
    assert!(!features.clipboard_to_host && !features.clipboard_from_host);
    assert_eq!(
        connection.send_clipboard_text("do cliente".to_owned()),
        Err(ClipboardRefused::Blocked)
    );
    connection.close().await;
    collect_until(&mut rx, &mut events, |e| matches!(e, ClientEvent::Closed)).await;
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, ClientEvent::ClipboardText { .. }))
    );
    assert_eq!(h.engine.log().clipboard_sent, 0);
}

/// O host repete o mesmo ponteiro a cada atualização: só a troca de forma chega à UI, e o ponteiro
/// transparente do `rdpd` vira cursor escondido.
#[tokio::test]
async fn host_cursor_changes_reach_the_ui_without_repeats() {
    let arrow = RemoteCursor::Image(
        CursorImage::new(2, 1, (1, 0), vec![0, 0, 0, 255, 255, 255, 255, 128]).unwrap(),
    );
    let transparent = RemoteCursor::Image(CursorImage::new(2, 2, (0, 0), vec![0; 16]).unwrap());
    let h = Harness::new(FakeScript {
        host_cursors: vec![
            arrow.clone(),
            arrow.clone(),
            transparent,
            RemoteCursor::Default,
        ],
        ..FakeScript::default()
    });
    let profile = h.profile(|_| {});
    h.store(VaultKey::host(profile.id), HOST_SECRET);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let connection = h
        .manager(ClientSettings::default())
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap();
    let mut events = Vec::new();
    collect_until(&mut rx, &mut events, |e| {
        matches!(
            e,
            ClientEvent::Cursor {
                cursor: RemoteCursor::Default
            }
        )
    })
    .await;
    let cursors: Vec<RemoteCursor> = events
        .into_iter()
        .filter_map(|e| match e {
            ClientEvent::Cursor { cursor } => Some(cursor),
            _ => None,
        })
        .collect();
    assert_eq!(
        cursors,
        [arrow, RemoteCursor::Hidden, RemoteCursor::Default]
    );
    connection.close().await;
}

#[tokio::test]
async fn clipboard_text_reaches_the_ui_and_the_host_without_showing_in_logs() {
    let h = Harness::new(FakeScript {
        host_clipboard: Some("texto-sigiloso-do-host".to_owned()),
        ..FakeScript::default()
    });
    let profile = h.profile(|_| {});
    h.store(VaultKey::host(profile.id), HOST_SECRET);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let connection = h
        .manager(ClientSettings::default())
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap();
    let mut events = Vec::new();
    collect_until(&mut rx, &mut events, |e| {
        matches!(e, ClientEvent::ClipboardText { .. })
    })
    .await;
    let event = events.pop().unwrap();
    let debug = format!("{event:?}");
    let json = serde_json::to_string(&event).unwrap();
    assert!(
        !debug.contains("sigiloso") && !json.contains("sigiloso"),
        "{debug} {json}"
    );
    assert!(json.contains(r#""chars":22"#), "{json}");
    let ClientEvent::ClipboardText { text } = event else {
        unreachable!()
    };
    assert_eq!(text.into_string(), "texto-sigiloso-do-host");

    let features = connection.features();
    assert!(features.clipboard_to_host && features.clipboard_from_host);
    connection
        .send_clipboard_text("texto do cliente".to_owned())
        .unwrap();
    assert_eq!(h.engine.log().clipboard_sent, 1);
    assert_eq!(
        connection.send_clipboard_text("a".repeat(MAX_CLIPBOARD_BYTES + 1)),
        Err(ClipboardRefused::TooLarge)
    );
    assert_eq!(h.engine.log().clipboard_sent, 1);
    connection.close().await;

    // Perfil que só deixa o host mandar: o envio do cliente é recusado antes do motor.
    let one_way = h.profile(|p| p.clipboard.client_to_host = false);
    h.store(VaultKey::host(one_way.id), HOST_SECRET);
    let (tx, _rx) = mpsc::unbounded_channel();
    let connection = h
        .manager(ClientSettings::default())
        .connect(one_way.id, ConnectOptions::default(), tx)
        .await
        .unwrap();
    let features = connection.features();
    assert!(!features.clipboard_to_host && features.clipboard_from_host);
    assert_eq!(
        connection.send_clipboard_text("texto".to_owned()),
        Err(ClipboardRefused::Blocked)
    );
    connection.close().await;
}

#[tokio::test]
async fn gateway_route_keeps_identities_apart() {
    let h = Harness::new(FakeScript {
        host_password: Some(HOST_SECRET.to_owned()),
        gateway_password: Some(GATEWAY_SECRET.to_owned()),
        ..FakeScript::default()
    });
    let profile = h.profile(with_gateway);
    h.store(VaultKey::host(profile.id), HOST_SECRET);
    h.store(VaultKey::gateway(profile.id), GATEWAY_SECRET);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let connection = h
        .manager(ClientSettings::default())
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap();
    let mut events = Vec::new();
    collect_until(&mut rx, &mut events, |e| {
        matches!(e, ClientEvent::Connected { .. })
    })
    .await;
    assert!(stage_trace(&events).contains(&s(Stage::Gateway, "succeeded")));

    let log = h.engine.log();
    let request = &log.connects[0];
    // Com gateway o nome vai intacto: quem resolve é o gateway.
    assert_eq!(request.host, "pc-financeiro.empresa.example");
    assert_eq!(request.credentials.password.as_str(), HOST_SECRET);
    assert_eq!(request.credentials.identity.as_entered(), HOST_ACCOUNT);
    let gateway = request.gateway.as_ref().unwrap();
    assert_eq!(gateway.credentials.password.as_str(), GATEWAY_SECRET);
    assert_eq!(gateway.credentials.identity.as_entered(), GATEWAY_ACCOUNT);
    connection.close().await;
}

#[tokio::test]
async fn gateway_secret_never_fills_missing_host_secret() {
    let h = Harness::with_prompt(
        FakeScript::default(),
        TestPrompt {
            password: Some("digitada-para-o-host"),
            ..TestPrompt::default()
        },
    );
    let profile = h.profile(with_gateway);
    h.store(VaultKey::gateway(profile.id), GATEWAY_SECRET);
    let (tx, _rx) = mpsc::unbounded_channel();
    let connection = h
        .manager(ClientSettings::default())
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap();
    let request = h.engine.log().connects[0].clone();
    assert_eq!(
        request.credentials.password.as_str(),
        "digitada-para-o-host"
    );
    assert_eq!(
        request.gateway.unwrap().credentials.password.as_str(),
        GATEWAY_SECRET
    );
    let asked = h.prompt.credentials.lock().unwrap().clone();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].namespace, everydesk_client_core::Namespace::Host);
    connection.close().await;
}

#[tokio::test]
async fn gateway_route_without_gateway_fails_at_route() {
    let h = Harness::new(FakeScript::default());
    let profile = h.profile(|p| p.route = RoutePreference::GatewayAlways);
    let (tx, _rx) = mpsc::unbounded_channel();
    let failure = h
        .manager(ClientSettings::default())
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap_err();
    assert_eq!(failure.stage, Stage::Route);
    assert_eq!(failure.code, ReasonCode::GatewayRequired);
    assert_eq!(
        h.engine.log().attempts,
        0,
        "nenhuma conexão direta como fallback"
    );
}

#[tokio::test(start_paused = true)]
async fn auto_reconnect_recovers_within_budget() {
    let h = Harness::new(FakeScript {
        attempts: VecDeque::from([
            FakeAttempt::Succeed {
                drop_after_frames: Some(2),
            },
            FakeAttempt::FailNetwork,
            FakeAttempt::FailNetwork,
        ]),
        ..FakeScript::default()
    });
    let profile = h.profile(|_| {});
    h.store(VaultKey::host(profile.id), HOST_SECRET);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let connection = h
        .manager(ClientSettings::default())
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap();
    let mut events = Vec::new();
    collect_until(&mut rx, &mut events, |e| {
        matches!(
            e,
            ClientEvent::Disconnected {
                will_reconnect: true,
                ..
            }
        )
    })
    .await;
    let dropped_at = tokio::time::Instant::now();
    collect_until(&mut rx, &mut events, |e| {
        matches!(e, ClientEvent::Connected { attempt: 4 })
    })
    .await;
    assert!(dropped_at.elapsed() < Duration::from_secs(15));
    let reconnecting = events
        .iter()
        .filter(|e| matches!(e, ClientEvent::Reconnecting { .. }))
        .count();
    assert_eq!(reconnecting, 3);
    assert!(connection.is_active());
    assert_eq!(h.engine.log().attempts, 4);
    connection.close().await;
}

#[tokio::test(start_paused = true)]
async fn resize_on_server_that_only_rescales_reconnects_at_new_size() {
    let h = Harness::new(FakeScript {
        rescales_on_resize: true,
        ..FakeScript::default()
    });
    let profile = h.profile(|_| {});
    h.store(VaultKey::host(profile.id), HOST_SECRET);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let connection = h
        .manager(ClientSettings::default())
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap();
    // O primeiro layout ainda chega antes da tela virtual existir: vai pelo `disp`.
    connection.resize(MonitorLayout::single(1600, 900, 100));
    // Num arrasto, só o último tamanho vale.
    connection.resize(MonitorLayout::single(1700, 950, 100));
    connection.resize(MonitorLayout::single(1920, 1080, 100));
    let mut events = Vec::new();
    collect_until(&mut rx, &mut events, |e| {
        matches!(e, ClientEvent::Connected { attempt: 2 })
    })
    .await;

    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::ResolutionChanging {
            width: 1920,
            height: 1080
        }
    )));
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, ClientEvent::Disconnected { .. })),
        "a troca de tamanho não aparece como queda"
    );
    let log = h.engine.log();
    assert_eq!(log.resizes, vec![MonitorLayout::single(1600, 900, 100)]);
    assert_eq!(log.connects.len(), 2);
    let again = &log.connects[1];
    assert_eq!((again.desktop.width, again.desktop.height), (1920, 1080));
    assert!(again.announce_layout);
    assert!(connection.is_active());
    connection.close().await;
}

#[tokio::test(start_paused = true)]
async fn native_resize_stays_in_session_and_reconnect_keeps_window_size() {
    let h = Harness::new(FakeScript {
        attempts: VecDeque::from([FakeAttempt::Succeed {
            drop_after_frames: Some(2),
        }]),
        ..FakeScript::default()
    });
    let profile = h.profile(|_| {});
    h.store(VaultKey::host(profile.id), HOST_SECRET);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let connection = h
        .manager(ClientSettings::default())
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap();
    connection.resize(MonitorLayout::single(1600, 900, 100));
    connection.resize(MonitorLayout::single(1920, 1080, 100));
    let mut events = Vec::new();
    collect_until(&mut rx, &mut events, |e| {
        matches!(e, ClientEvent::Connected { attempt: 2 })
    })
    .await;

    let log = h.engine.log();
    assert_eq!(
        log.resizes.len(),
        2,
        "servidor que redimensiona fica no `disp`"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, ClientEvent::ResolutionChanging { .. }))
    );
    // A queda de rede reconecta no tamanho da janela, não no do perfil.
    let again = &log.connects[1];
    assert_eq!((again.desktop.width, again.desktop.height), (1920, 1080));
    assert!(again.announce_layout);
    assert!(!log.connects[0].announce_layout);
    connection.close().await;
}

const PHONE: DesktopSpec = DesktopSpec {
    width: 1080,
    height: 2400,
    scale_percent: 150,
};

fn dropping_once() -> FakeScript {
    FakeScript {
        attempts: VecDeque::from([FakeAttempt::Succeed {
            drop_after_frames: Some(2),
        }]),
        ..FakeScript::default()
    }
}

#[tokio::test(start_paused = true)]
async fn device_screen_sizes_the_session_from_the_first_attempt() {
    let h = Harness::new(dropping_once());
    let profile = h.profile(|_| {});
    h.store(VaultKey::host(profile.id), HOST_SECRET);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let options = ConnectOptions {
        desktop: Some(PHONE),
        ..ConnectOptions::default()
    };
    let connection = h
        .manager(ClientSettings::default())
        .connect(profile.id, options, tx)
        .await
        .unwrap();
    let mut events = Vec::new();
    collect_until(&mut rx, &mut events, |e| {
        matches!(e, ClientEvent::Connected { attempt: 2 })
    })
    .await;

    let log = h.engine.log();
    assert_eq!(log.connects.len(), 2);
    assert!(log.connects.iter().all(|c| c.desktop == PHONE));
    connection.close().await;
}

#[tokio::test(start_paused = true)]
async fn the_chosen_mode_goes_in_every_attempt() {
    let h = Harness::new(dropping_once());
    let profile = h.profile(|p| {
        p.target.mode = SessionMode::PrivateExisting;
        p.target.extra_modes = vec![SessionMode::SharedAssistance];
    });
    h.store(VaultKey::host(profile.id), HOST_SECRET);
    let manager = h.manager(ClientSettings::default());

    let (tx, _rx) = mpsc::unbounded_channel();
    let refused = ConnectOptions {
        mode: Some(SessionMode::RemoteLogin),
        ..ConnectOptions::default()
    };
    let failure = manager.connect(profile.id, refused, tx).await.unwrap_err();
    assert_eq!(failure.code, ReasonCode::BackendModeUnavailable);
    assert_eq!(h.engine.log().attempts, 0);

    let (tx, mut rx) = mpsc::unbounded_channel();
    let options = ConnectOptions {
        mode: Some(SessionMode::SharedAssistance),
        ..ConnectOptions::default()
    };
    let connection = manager.connect(profile.id, options, tx).await.unwrap();
    let mut events = Vec::new();
    collect_until(&mut rx, &mut events, |e| {
        matches!(e, ClientEvent::Connected { attempt: 2 })
    })
    .await;
    let log = h.engine.log();
    assert_eq!(log.connects.len(), 2);
    assert!((log.connects.iter()).all(|c| c.mode == Some(SessionMode::SharedAssistance)));
    connection.close().await;
}

#[tokio::test(start_paused = true)]
async fn fixed_resolution_ignores_device_and_window_sizes() {
    let h = Harness::new(dropping_once());
    let profile = h.profile(|p| {
        p.display.dynamic_resolution = false;
        p.display.width = Some(1024);
        p.display.height = Some(768);
    });
    h.store(VaultKey::host(profile.id), HOST_SECRET);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let options = ConnectOptions {
        desktop: Some(PHONE),
        ..ConnectOptions::default()
    };
    let connection = h
        .manager(ClientSettings::default())
        .connect(profile.id, options, tx)
        .await
        .unwrap();
    connection.resize(MonitorLayout::single(1920, 1080, 100));
    let mut events = Vec::new();
    collect_until(&mut rx, &mut events, |e| {
        matches!(e, ClientEvent::Connected { attempt: 2 })
    })
    .await;

    let log = h.engine.log();
    assert!(log.resizes.is_empty());
    assert_eq!(log.connects.len(), 2);
    for attempt in &log.connects {
        assert_eq!((attempt.desktop.width, attempt.desktop.height), (1024, 768));
        assert!(!attempt.announce_layout);
    }
    connection.close().await;
}

#[tokio::test(start_paused = true)]
async fn gives_up_after_budget_then_reconnects_manually() {
    let mut attempts = VecDeque::from([FakeAttempt::Succeed {
        drop_after_frames: Some(1),
    }]);
    attempts.extend(std::iter::repeat_n(FakeAttempt::FailNetwork, 100));
    let h = Harness::new(FakeScript {
        attempts,
        ..FakeScript::default()
    });
    let profile = h.profile(|_| {});
    h.store(VaultKey::host(profile.id), HOST_SECRET);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let connection = h
        .manager(ClientSettings::default())
        .with_reconnect_policy(ReconnectPolicy::default())
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap();
    let mut events = Vec::new();
    collect_until(&mut rx, &mut events, |e| {
        matches!(e, ClientEvent::ReconnectGaveUp { .. })
    })
    .await;
    let Some(ClientEvent::ReconnectGaveUp {
        elapsed_ms,
        failure: Some(failure),
        ..
    }) = events.last()
    else {
        panic!("a rede fora do ar pode ser tentada de novo: {events:?}");
    };
    assert!(*elapsed_ms < 15_000);
    assert_eq!(failure.code, ReasonCode::NetUnreachable);
    assert!(failure.retryable);
    assert!(!connection.is_active());

    // A manual também insiste, avisando cada tentativa: na volta do app, a rede do celular demora a subir.
    h.engine
        .set_attempts([FakeAttempt::FailNetwork, FakeAttempt::FailNetwork]);
    connection.reconnect_now();
    events.clear();
    collect_until(&mut rx, &mut events, |e| {
        matches!(e, ClientEvent::Connected { .. })
    })
    .await;
    let tries: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            ClientEvent::Reconnecting { attempt, .. } => Some(*attempt),
            _ => None,
        })
        .collect();
    assert_eq!(tries, [1, 2, 3]);
    assert!(connection.is_active());
    connection.close().await;
}

/// Senha trocada no meio: insistir só bloquearia a conta, e o app fica sabendo que não deve tentar sozinho.
#[tokio::test(start_paused = true)]
async fn refused_credential_on_reconnect_is_left_to_the_person() {
    let h = Harness::new(FakeScript {
        attempts: VecDeque::from([
            FakeAttempt::Succeed {
                drop_after_frames: Some(1),
            },
            FakeAttempt::FailAuth,
            FakeAttempt::FailAuth,
        ]),
        ..FakeScript::default()
    });
    let profile = h.profile(|_| {});
    h.store(VaultKey::host(profile.id), HOST_SECRET);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let connection = h
        .manager(ClientSettings::default())
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap();
    for attempts in [2, 3] {
        let mut events = Vec::new();
        collect_until(&mut rx, &mut events, |e| {
            matches!(e, ClientEvent::ReconnectGaveUp { .. })
        })
        .await;
        let Some(ClientEvent::ReconnectGaveUp {
            attempts: 1,
            failure: Some(failure),
            ..
        }) = events.last()
        else {
            panic!("a recusa encerra a reconexão com o motivo: {events:?}");
        };
        assert_eq!(failure.code, ReasonCode::AuthFailed);
        assert!(!failure.retryable);
        assert_eq!(
            h.engine.log().attempts,
            attempts,
            "uma recusa por pedido de conexão"
        );
        connection.reconnect_now();
    }
    connection.close().await;
}

#[tokio::test(start_paused = true)]
async fn hidden_app_stays_hidden_through_a_reconnect() {
    let h = Harness::new(FakeScript {
        attempts: VecDeque::from([FakeAttempt::Succeed {
            drop_after_frames: Some(2),
        }]),
        ..FakeScript::default()
    });
    let profile = h.profile(|_| {});
    h.store(VaultKey::host(profile.id), HOST_SECRET);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let connection = h
        .manager(ClientSettings::default())
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap();
    connection.set_visible(false);
    connection.set_visible(false);
    assert_eq!(h.engine.log().visible, [false], "repetido não reenvia");
    collect_until(&mut rx, &mut Vec::new(), |e| {
        matches!(e, ClientEvent::Connected { attempt: 2 })
    })
    .await;
    // O aviso à sessão nova sai logo depois do evento de conectado.
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(h.engine.log().visible, [false, false]);
    connection.set_visible(true);
    assert_eq!(h.engine.log().visible, [false, false, true]);
    connection.close().await;
}

#[tokio::test]
async fn server_drop_without_auto_reconnect_closes() {
    let h = Harness::new(FakeScript {
        attempts: VecDeque::from([FakeAttempt::Succeed {
            drop_after_frames: Some(1),
        }]),
        ..FakeScript::default()
    });
    let profile = h.profile(|_| {});
    h.store(VaultKey::host(profile.id), HOST_SECRET);
    let settings = ClientSettings {
        auto_reconnect: false,
        ..ClientSettings::default()
    };
    let (tx, mut rx) = mpsc::unbounded_channel();
    let _connection = h
        .manager(settings)
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap();
    let mut events = Vec::new();
    collect_until(&mut rx, &mut events, |e| matches!(e, ClientEvent::Closed)).await;
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::Disconnected {
            reason: DisconnectReason::NetworkLost { .. },
            will_reconnect: false
        }
    )));
}

#[tokio::test]
async fn mic_mute_keeps_audin_channel_open() {
    let h = Harness::new(FakeScript::default());
    let profile = h.profile(|p| p.audio.microphone = true);
    h.store(VaultKey::host(profile.id), HOST_SECRET);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let options = ConnectOptions {
        mic_permission: MicPermission::Granted,
        ..ConnectOptions::default()
    };
    let connection = h
        .manager(ClientSettings::default())
        .connect(profile.id, options, tx)
        .await
        .unwrap();
    connection.set_mic_muted(true);
    connection.set_mic_muted(true);
    let mut events = Vec::new();
    collect_until(&mut rx, &mut events, |e| {
        matches!(e, ClientEvent::MicrophoneMuted { muted: true })
    })
    .await;
    assert_eq!(h.engine.log().mic, vec![false], "mudo repetido não reenvia");
    assert!(connection.microphone_muted());

    connection.disconnect();
    collect_until(&mut rx, &mut events, |e| {
        matches!(e, ClientEvent::Disconnected { .. })
    })
    .await;
    let audin: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            ClientEvent::ChannelState {
                channel: ChannelId::Audin,
                state,
            } => Some(state.clone()),
            _ => None,
        })
        .collect();
    // O canal só fecha no fim da sessão, nunca pelo mudo.
    assert_eq!(audin, vec![ChannelState::Negotiated, ChannelState::Closed]);
}

#[tokio::test]
async fn unavailable_vault_warns_and_uses_prompt() {
    let h = Harness::with_vault(
        FakeScript::default(),
        TestPrompt {
            password: Some("digitada"),
            ..TestPrompt::default()
        },
        MemoryVault::unavailable(),
    );
    let profile = h.profile(|_| {});
    let (tx, mut rx) = mpsc::unbounded_channel();
    let connection = h
        .manager(ClientSettings::default())
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap();
    let mut events = Vec::new();
    collect_until(&mut rx, &mut events, |e| {
        matches!(e, ClientEvent::Connected { .. })
    })
    .await;
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::Warning {
            code: ReasonCode::VaultUnavailable,
            ..
        }
    )));
    assert!(!h.prompt.credentials.lock().unwrap()[0].can_remember);
    connection.close().await;
}

#[tokio::test]
async fn events_and_audit_never_carry_secrets_or_accounts() {
    let h = Harness::with_prompt(
        FakeScript {
            host_certificate: FakeScript::self_signed_certificate("auditoria"),
            ..FakeScript::default()
        },
        TestPrompt {
            pin_answer: true,
            password: Some(HOST_SECRET),
            ..TestPrompt::default()
        },
    );
    let profile = h.profile(with_gateway);
    h.store(VaultKey::gateway(profile.id), GATEWAY_SECRET);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let connection = h
        .manager(ClientSettings::default())
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap();
    connection.set_mic_muted(true);
    connection.disconnect();
    let mut events = Vec::new();
    collect_until(&mut rx, &mut events, |e| matches!(e, ClientEvent::Closed)).await;

    assert!(events.iter().any(|e| matches!(e, ClientEvent::Audit(_))));
    let json: Vec<String> = events
        .iter()
        .map(|e| serde_json::to_string(e).unwrap())
        .collect();
    let debug = format!("{events:?}");
    for text in json.iter().map(String::as_str).chain([debug.as_str()]) {
        for forbidden in [HOST_SECRET, GATEWAY_SECRET, "conta.remota", "conta.gateway"] {
            assert!(!text.contains(forbidden), "{forbidden} vazou em: {text}");
        }
    }
    assert!(!format!("{connection:?}").contains(HOST_SECRET));
}

#[tokio::test]
async fn file_transfer_is_off_by_default_and_audited_without_names_when_on() {
    let h = Harness::new(FakeScript::default());
    let profile = h.profile(|_| {});
    h.store(VaultKey::host(profile.id), HOST_SECRET);
    let (tx, _rx) = mpsc::unbounded_channel();
    let plain = h
        .manager(ClientSettings::default())
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap();
    assert!(plain.transfer_folder().is_none());
    assert!(!plain.features().send_files && plain.features().transfer_folder.is_none());
    assert!(h.engine.log().connects[0].drive.is_none());
    plain.close().await;

    let settings = ClientSettings {
        file_transfer: Some(everydesk_core::transfer::FileTransferPolicy {
            client_to_host: true,
            host_to_client: true,
            ..Default::default()
        }),
        ..ClientSettings::default()
    };
    let (tx, mut rx) = mpsc::unbounded_channel();
    let connection = h
        .manager(settings)
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap();
    let folder = connection.transfer_folder().expect("pasta de troca");
    assert!(folder.starts_with(h.repo.root()));
    let features = connection.features();
    assert_eq!(features.transfer_folder.as_deref(), Some(folder.as_path()));
    assert!(features.send_files && features.receive_files);
    let drive = h.engine.log().connects[1]
        .drive
        .clone()
        .expect("unidade redirecionada");
    assert_eq!(drive.path, folder);

    let source = h.repo.root().join("orcamento-sigiloso.pdf");
    std::fs::write(&source, b"%PDF").unwrap();
    assert!(connection.send_file(&source).unwrap().violation.is_none());
    std::fs::write(folder.join("recebido.txt"), b"ok").unwrap();
    std::fs::write(folder.join("malware.exe"), b"MZ").unwrap();
    connection.close().await;

    let mut kinds = Vec::new();
    while let Ok(event) = rx.try_recv() {
        if let ClientEvent::Audit(record) = &event
            && matches!(
                record.event,
                AuditKind::FileSent | AuditKind::FileReceived | AuditKind::FileRefused
            )
        {
            kinds.push(record.event);
            let json = serde_json::to_string(record).unwrap();
            assert!(
                !json.contains("orcamento") && !json.contains("malware"),
                "{json}"
            );
        }
    }
    kinds.sort_by_key(|k| format!("{k:?}"));
    assert_eq!(
        kinds,
        vec![
            AuditKind::FileReceived,
            AuditKind::FileRefused,
            AuditKind::FileSent
        ]
    );
    assert!(!folder.join("malware.exe").exists());
    assert!(folder.join("recebido.txt").exists());
}

const OTHER_ACCOUNT: &str = "CORP\\outra.conta";

/// Pessoa que mexe no perfil (outra janela, outro processo) enquanto responde às perguntas da
/// conexão: a conta nova lembrada e o pino fixado não podem desfazer o que ela fez.
struct EditingPrompt {
    repo: Arc<ProfileRepository>,
    profile_id: uuid::Uuid,
    edit: fn(&ProfileRepository, uuid::Uuid, &str),
}

#[async_trait]
impl UserPrompt for EditingPrompt {
    async fn credentials(&self, _request: CredentialRequest) -> Option<PromptedCredential> {
        (self.edit)(&self.repo, self.profile_id, "credencial");
        Some(PromptedCredential {
            identity: Identity::parse(OTHER_ACCOUNT).expect("conta válida"),
            password: Zeroizing::new(HOST_SECRET.to_owned()),
            remember: true,
        })
    }

    async fn confirm_pin(&self, _request: PinRequest) -> bool {
        (self.edit)(&self.repo, self.profile_id, "pino");
        true
    }
}

async fn connect_while_editing(
    edit: fn(&ProfileRepository, uuid::Uuid, &str),
) -> (Harness, ConnectionProfile, String) {
    let cert = FakeScript::self_signed_certificate("krdp-lab");
    let h = Harness::new(FakeScript {
        host_certificate: cert.clone(),
        ..FakeScript::default()
    });
    // Sem senha no cofre: a conexão pergunta a credencial e depois o pino.
    let profile = h.profile(|_| {});
    let prompt = Arc::new(EditingPrompt {
        repo: Arc::clone(&h.repo),
        profile_id: profile.id,
        edit,
    });
    let vault: Arc<dyn CredentialVault> = h.vault.clone();
    let manager = ConnectionManager::new(
        Arc::new(h.engine.clone()),
        vault,
        Arc::clone(&h.repo),
        ClientSettings::default(),
        prompt,
    )
    .with_network_snapshot(NetworkSnapshot::default());
    let (tx, _rx) = mpsc::unbounded_channel();
    let connection = manager
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .expect("conexão com o perfil em edição");
    connection.close().await;
    (h, profile, cert.sha256)
}

#[tokio::test]
async fn learned_account_and_pin_keep_edits_made_during_the_connection() {
    let (h, original, sha256) = connect_while_editing(|repo, id, moment| {
        let mut profile = repo.get(id).unwrap();
        match moment {
            "credencial" => profile.name = "renomeado durante a conexão".to_owned(),
            _ => profile.display.multimonitor = !profile.display.multimonitor,
        }
        repo.save(&profile).unwrap();
    })
    .await;
    let stored = h.repo.get(original.id).unwrap();
    assert_eq!(stored.name, "renomeado durante a conexão");
    assert_eq!(stored.display.multimonitor, !original.display.multimonitor);
    assert_eq!(
        stored.host_account,
        Some(Identity::parse(OTHER_ACCOUNT).unwrap())
    );
    assert_eq!(stored.cert_policy, CertPolicy::Pinned { sha256 });
}

#[tokio::test]
async fn profile_deleted_during_the_connection_stays_deleted() {
    let (h, original, _) = connect_while_editing(|repo, id, moment| {
        if moment == "credencial" {
            repo.remove(id).unwrap();
        }
    })
    .await;
    assert!(h.repo.get(original.id).is_err());
    assert!(h.repo.list().unwrap().is_empty());
}

fn audin_states(events: &[ClientEvent]) -> Vec<ChannelState> {
    events
        .iter()
        .filter_map(|e| match e {
            ClientEvent::ChannelState {
                channel: ChannelId::Audin,
                state,
            } => Some(state.clone()),
            _ => None,
        })
        .collect()
}

/// O painel liga o microfone numa sessão que não o pediu (T-271): ela é refeita com o canal, sem aparecer como
/// queda, e a escolha fica no perfil.
#[tokio::test(start_paused = true)]
async fn microphone_turned_on_in_the_session_reconnects_with_the_channel() {
    let h = Harness::new(FakeScript::default());
    let profile = h.profile(|_| {});
    h.store(VaultKey::host(profile.id), HOST_SECRET);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let connection = h
        .manager(ClientSettings::default())
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap();
    connection.set_mic_muted(true);
    connection.enable_microphone(MicPermission::Granted);
    connection.enable_microphone(MicPermission::Granted);
    let mut events = Vec::new();
    collect_until(&mut rx, &mut events, |e| {
        matches!(e, ClientEvent::Connected { attempt: 2 })
    })
    .await;
    tokio::time::sleep(Duration::from_secs(5)).await;

    assert!(
        !events
            .iter()
            .any(|e| matches!(e, ClientEvent::Disconnected { .. }))
    );
    assert_eq!(
        audin_states(&events),
        [ChannelState::NotRequested, ChannelState::Negotiated]
    );
    let asked: Vec<_> = (h.engine.log().connects.iter())
        .map(|c| c.channels.audin)
        .collect();
    assert_eq!(asked, [false, true], "ligar de novo não refaz a conexão");
    assert!(!connection.microphone_muted(), "ligar tira do mudo");
    assert!(h.repo.get(profile.id).unwrap().audio.microphone);
    connection.set_mic_muted(true);
    assert_eq!(h.engine.log().mic, [false]);
    connection.close().await;
}

#[tokio::test(start_paused = true)]
async fn microphone_without_permission_only_changes_its_state() {
    let h = Harness::new(FakeScript::default());
    let profile = h.profile(|_| {});
    h.store(VaultKey::host(profile.id), HOST_SECRET);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let connection = h
        .manager(ClientSettings::default())
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap();
    connection.enable_microphone(MicPermission::Denied);
    tokio::time::sleep(Duration::from_secs(5)).await;
    let mut events = Vec::new();
    while let Ok(event) = rx.try_recv() {
        events.push(event);
    }
    assert_eq!(
        audin_states(&events),
        [ChannelState::NotRequested, ChannelState::NoOsPermission]
    );
    assert_eq!(h.engine.log().attempts, 1);
    assert!(!h.repo.get(profile.id).unwrap().audio.microphone);
    connection.close().await;
}

/// Senha trocada desde a conexão: a troca de sessão para na primeira recusa, com o motivo.
#[tokio::test(start_paused = true)]
async fn refused_credential_while_replacing_the_session_is_left_to_the_person() {
    let h = Harness::new(FakeScript {
        attempts: VecDeque::from([
            FakeAttempt::Succeed {
                drop_after_frames: None,
            },
            FakeAttempt::FailAuth,
        ]),
        ..FakeScript::default()
    });
    let profile = h.profile(|_| {});
    h.store(VaultKey::host(profile.id), HOST_SECRET);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let connection = h
        .manager(ClientSettings::default())
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap();
    connection.enable_microphone(MicPermission::Granted);
    let mut events = Vec::new();
    collect_until(&mut rx, &mut events, |e| {
        matches!(e, ClientEvent::ReconnectGaveUp { .. })
    })
    .await;
    let Some(ClientEvent::ReconnectGaveUp {
        attempts: 1,
        failure: Some(failure),
        ..
    }) = events.last()
    else {
        panic!("a recusa encerra a troca com o motivo: {events:?}");
    };
    assert_eq!(failure.code, ReasonCode::AuthFailed);
    assert_eq!(h.engine.log().attempts, 2);
    // Com a senha certa de novo, a reconexão manual já leva o microfone.
    connection.reconnect_now();
    collect_until(&mut rx, &mut events, |e| {
        matches!(e, ClientEvent::Connected { .. })
    })
    .await;
    assert!(h.engine.log().connects[2].channels.audin);
    connection.close().await;
}

#[tokio::test(start_paused = true)]
async fn sound_reaches_the_ui_and_its_volume_survives_a_reconnect() {
    let h = Harness::new(FakeScript {
        attempts: VecDeque::from([FakeAttempt::Succeed {
            drop_after_frames: Some(2),
        }]),
        host_sound: true,
        ..FakeScript::default()
    });
    let profile = h.profile(|_| {});
    h.store(VaultKey::host(profile.id), HOST_SECRET);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let connection = h
        .manager(ClientSettings::default())
        .connect(profile.id, ConnectOptions::default(), tx)
        .await
        .unwrap();
    connection.set_sound_volume(0);
    let mut events = Vec::new();
    collect_until(&mut rx, &mut events, |e| {
        matches!(e, ClientEvent::Connected { attempt: 2 })
    })
    .await;
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ClientEvent::SoundPlaying { playing: true }))
    );
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(h.engine.log().volumes, [0, 0]);
    connection.set_sound_volume(100);
    assert_eq!(h.engine.log().volumes, [0, 0, 100]);
    connection.close().await;
}
