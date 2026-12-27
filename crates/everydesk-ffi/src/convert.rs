use std::hash::{DefaultHasher, Hash as _, Hasher as _};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use everydesk_client_core::everydesk_rdp::{
    CertTarget, ChannelState, CursorImage, DisconnectReason, RemoteCursor,
};
use everydesk_client_core::{
    ClientEvent, ConnectFailure, Namespace, PromptReason, Route, Stage, StageStatus,
};
use serde::Serialize;

use crate::api::{FfiCursorImage, FfiEvent, FfiMonitor};

/// Nome estável (snake_case) do valor serializado; para enums com campos, o discriminante `kind`.
fn tag<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(name)) => name,
        Ok(serde_json::Value::Object(map)) => map
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        _ => String::new(),
    }
}

pub(crate) fn namespace_name(namespace: Namespace) -> &'static str {
    namespace.as_str()
}

pub(crate) fn prompt_reason_name(reason: PromptReason) -> &'static str {
    match reason {
        PromptReason::Missing => "missing",
        PromptReason::VaultUnavailable => "vault_unavailable",
    }
}

pub(crate) fn target_name(target: CertTarget) -> &'static str {
    match target {
        CertTarget::Host => "host",
        CertTarget::Gateway => "gateway",
    }
}

pub(crate) fn stage_name(stage: Stage) -> String {
    tag(&stage)
}

fn route_name(route: Route) -> String {
    tag(&route)
}

fn channel_state_name(state: &ChannelState) -> String {
    tag(state)
}

fn disconnect_name(reason: &DisconnectReason) -> String {
    tag(reason)
}

fn failure_event(connection_id: u64, failure: &ConnectFailure) -> FfiEvent {
    FfiEvent::ConnectFailed {
        connection_id,
        stage: stage_name(failure.stage),
        code: failure.code.code().to_owned(),
        message: failure.message.clone(),
        presented_sha256: failure
            .certificate
            .as_ref()
            .map(|c| c.presented_sha256.clone()),
        pinned_sha256: failure
            .certificate
            .as_ref()
            .and_then(|c| c.pinned_sha256.clone()),
    }
}

/// `None` para eventos sem consumidor na UI.
pub(crate) fn to_ffi(connection_id: u64, event: ClientEvent) -> Option<FfiEvent> {
    Some(match event {
        ClientEvent::Stage {
            attempt,
            stage,
            status,
        } => {
            let (code, message) = match &status {
                StageStatus::Failed { code, message } => {
                    (Some(code.code().to_owned()), Some(message.clone()))
                }
                _ => (None, None),
            };
            FfiEvent::Stage {
                connection_id,
                attempt,
                stage: stage_name(stage),
                status: tag(&status),
                code,
                message,
            }
        }
        ClientEvent::RouteDecided { decision } => FfiEvent::RouteDecided {
            connection_id,
            route: route_name(decision.route),
        },
        ClientEvent::Connected { attempt } => FfiEvent::Connected {
            connection_id,
            attempt,
        },
        ClientEvent::ConnectFailed { failure } => failure_event(connection_id, &failure),
        ClientEvent::CertificatePinned { target, sha256 } => FfiEvent::CertificatePinned {
            connection_id,
            target: target_name(target).to_owned(),
            sha256,
        },
        ClientEvent::CertificateRejected { code, issue } => FfiEvent::CertificateRejected {
            connection_id,
            code: code.code().to_owned(),
            target: target_name(issue.target).to_owned(),
            presented_sha256: issue.presented_sha256,
            pinned_sha256: issue.pinned_sha256,
        },
        ClientEvent::ChannelState { channel, state } => FfiEvent::ChannelState {
            connection_id,
            channel: channel.as_str().to_owned(),
            state: channel_state_name(&state),
        },
        ClientEvent::FrameReady { seq } => FfiEvent::FrameReady { connection_id, seq },
        ClientEvent::Metrics { metrics, diagnosis } => FfiEvent::Metrics {
            connection_id,
            fps: metrics.fps,
            rtt_ms: metrics.rtt_ms,
            bitrate_kbps: metrics.bitrate_kbps,
            decode_ms: metrics.decode_ms_avg,
            codec: metrics.codec,
            limiting_factor: tag(&diagnosis.factor),
            limiting_reason: diagnosis.reason,
        },
        ClientEvent::MicrophoneMuted { muted } => FfiEvent::MicrophoneMuted {
            connection_id,
            muted,
        },
        ClientEvent::SoundPlaying { playing } => FfiEvent::SoundPlaying {
            connection_id,
            playing,
        },
        ClientEvent::Disconnected {
            reason,
            will_reconnect,
        } => FfiEvent::Disconnected {
            connection_id,
            reason: disconnect_name(&reason),
            will_reconnect,
        },
        ClientEvent::Reconnecting { attempt, delay_ms } => FfiEvent::Reconnecting {
            connection_id,
            attempt,
            delay_ms,
        },
        ClientEvent::ResolutionChanging { width, height } => FfiEvent::ResolutionChanging {
            connection_id,
            width,
            height,
        },
        ClientEvent::ReconnectGaveUp {
            attempts,
            elapsed_ms,
            failure,
        } => FfiEvent::ReconnectGaveUp {
            connection_id,
            attempts,
            elapsed_ms,
            retryable: failure.as_ref().is_none_or(|f| f.retryable),
            code: failure.as_ref().map(|f| f.code.code().to_owned()),
            message: failure.map(|f| f.message),
        },
        ClientEvent::Warning { code, message } => FfiEvent::Warning {
            connection_id,
            code: code.code().to_owned(),
            message,
        },
        ClientEvent::ClipboardText { text } => FfiEvent::ClipboardText {
            connection_id,
            text: text.into_string(),
        },
        ClientEvent::Cursor { cursor } => cursor_event(connection_id, cursor),
        ClientEvent::RemoteMonitors { monitors } => FfiEvent::RemoteMonitors {
            connection_id,
            monitors: monitors
                .into_iter()
                .map(|m| FfiMonitor {
                    left: m.left,
                    top: m.top,
                    width: m.width,
                    height: m.height,
                    primary: m.primary,
                })
                .collect(),
        },
        ClientEvent::Audit(record) => FfiEvent::Audit {
            connection_id,
            json: serde_json::to_string(&record).ok()?,
        },
        ClientEvent::Closed => FfiEvent::Closed { connection_id },
    })
}

fn cursor_event(connection_id: u64, cursor: RemoteCursor) -> FfiEvent {
    let (kind, image) = match cursor {
        RemoteCursor::Default => ("default", None),
        RemoteCursor::Hidden => ("hidden", None),
        RemoteCursor::Image(image) => (
            "image",
            Some(FfiCursorImage {
                key: cursor_key(&image),
                width: image.width,
                height: image.height,
                hotspot_x: image.hotspot_x,
                hotspot_y: image.hotspot_y,
                bgra: STANDARD.encode(&image.pixels),
            }),
        ),
    };
    FfiEvent::Cursor {
        connection_id,
        kind: kind.to_owned(),
        image,
    }
}

/// Só precisa ser estável dentro do processo, onde vivem os cursores criados pela UI.
fn cursor_key(image: &CursorImage) -> String {
    let mut hasher = DefaultHasher::new();
    (image.width, image.height, image.hotspot_x, image.hotspot_y).hash(&mut hasher);
    image.pixels.hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

#[cfg(test)]
mod tests {
    use everydesk_client_core::{Diagnosis, LimitingFactor};
    use everydesk_core::ReasonCode;

    use super::*;

    #[test]
    fn cursor_image_goes_as_base64_with_content_key() {
        let image = |pixels: Vec<u8>| ClientEvent::Cursor {
            cursor: RemoteCursor::Image(
                CursorImage::new(1, 2, (0, 1), pixels).expect("imagem válida"),
            ),
        };
        let event = to_ffi(3, image(vec![1, 2, 3, 4, 5, 6, 7, 8])).expect("evento");
        let json = serde_json::to_value(&event).expect("json");
        assert_eq!(json["type"], "cursor");
        assert_eq!(json["kind"], "image");
        assert_eq!(
            json["image"]["bgra"],
            STANDARD.encode([1, 2, 3, 4, 5, 6, 7, 8])
        );
        assert_eq!(json["image"]["hotspot_y"], 1);
        assert!(!format!("{event:?}").contains(&STANDARD.encode([1, 2, 3, 4, 5, 6, 7, 8])));

        let key = |event: Option<FfiEvent>| match event {
            Some(FfiEvent::Cursor {
                image: Some(image), ..
            }) => image.key,
            other => panic!("esperado cursor com imagem: {other:?}"),
        };
        let same = key(to_ffi(3, image(vec![1, 2, 3, 4, 5, 6, 7, 8])));
        let other = key(to_ffi(3, image(vec![1, 2, 3, 4, 5, 6, 7, 9])));
        assert_eq!(same, key(Some(event)));
        assert_ne!(same, other);

        let hidden = to_ffi(
            3,
            ClientEvent::Cursor {
                cursor: RemoteCursor::Hidden,
            },
        );
        assert!(matches!(
            hidden,
            Some(FfiEvent::Cursor { ref kind, image: None, .. }) if kind == "hidden"
        ));
    }

    /// O mesmo JSON que o `CoreEvent.fromJson` do app lê.
    #[test]
    fn remote_monitors_go_as_frame_rectangles() {
        let monitor = |left, width, primary| everydesk_client_core::everydesk_rdp::Monitor {
            left,
            top: 0,
            width,
            height: 1080,
            scale_percent: 150,
            primary,
        };
        let monitors = vec![monitor(0, 1920, true), monitor(1920, 1280, false)];
        let event = to_ffi(3, ClientEvent::RemoteMonitors { monitors }).expect("evento");
        assert_eq!(
            serde_json::to_value(&event).expect("json"),
            serde_json::json!({
                "type": "remote_monitors",
                "connection_id": 3,
                "monitors": [
                    {"left": 0, "top": 0, "width": 1920, "height": 1080, "primary": true},
                    {"left": 1920, "top": 0, "width": 1280, "height": 1080, "primary": false},
                ],
            })
        );
    }

    /// Senha recusada ao reconectar: a tela mostra esse motivo, e não falha de rede.
    #[test]
    fn reconnect_gave_up_carries_the_refusal() {
        let gave_up = |failure| {
            let event = ClientEvent::ReconnectGaveUp {
                attempts: 1,
                elapsed_ms: 300,
                failure,
            };
            serde_json::to_value(to_ffi(3, event).expect("evento")).expect("json")
        };
        let refused = gave_up(Some(ConnectFailure {
            stage: Stage::Nla,
            code: ReasonCode::AuthFailed,
            message: "recusada".to_owned(),
            certificate: None,
            retryable: false,
        }));
        assert_eq!(
            refused,
            serde_json::json!({
                "type": "reconnect_gave_up",
                "connection_id": 3,
                "attempts": 1,
                "elapsed_ms": 300,
                "retryable": false,
                "code": "ED-AUTH-001",
                "message": "recusada",
            })
        );
        let out_of_time = gave_up(None);
        assert_eq!(out_of_time["retryable"], true);
        assert_eq!(out_of_time["code"], serde_json::Value::Null);
    }

    #[test]
    fn names_are_stable_snake_case() {
        assert_eq!(stage_name(Stage::Nla), "nla");
        assert_eq!(
            channel_state_name(&ChannelState::NoOsPermission),
            "no_os_permission"
        );
        assert_eq!(
            channel_state_name(&ChannelState::Failed {
                detail: "x".to_owned()
            }),
            "failed"
        );
        assert_eq!(
            disconnect_name(&DisconnectReason::NetworkLost {
                detail: String::new()
            }),
            "network_lost"
        );
        let metrics = to_ffi(
            7,
            ClientEvent::Metrics {
                metrics: Default::default(),
                diagnosis: Diagnosis {
                    factor: LimitingFactor::LocalDecode,
                    reason: "r".to_owned(),
                },
            },
        );
        assert!(matches!(
            metrics,
            Some(FfiEvent::Metrics { limiting_factor, .. }) if limiting_factor == "local_decode"
        ));
    }
}
