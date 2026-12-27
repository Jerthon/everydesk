//! Núcleo do cliente EveryDesk: perfis, cofre, rotas, certificados, orquestração
//! da conexão sobre `everydesk_rdp::RdpEngine`, reconexão e diagnóstico.

mod certs;
mod connection;
mod controls;
pub mod cp;
mod credentials;
mod diagnostics;
mod events;
mod framebuffer;
pub mod lan;
mod profiles;
mod prompt;
mod reconnect;
mod route;
mod settings;
pub mod transfer;
mod vault;

pub use certs::CertificateIssue;
pub use connection::{
    ClipboardRefused, ConnectFailure, ConnectOptions, Connection, ConnectionManager, EventSender,
    FileSender, MAX_CLIPBOARD_BYTES, MicPermission, SessionFeatures,
};
pub use controls::{ControlsError, InputBlock, InputCategory, SessionControls};
pub use diagnostics::{Diagnosis, Diagnostics, LimitingFactor, diagnose};
pub use events::{AuditKind, AuditRecord, ClientEvent, ClipboardText, Stage, StageStatus};
pub use everydesk_core::ReasonCode;
pub use framebuffer::{FrameSnapshot, FrameView, SharedFramebuffer, encode_png};
pub use profiles::{ProfileRepository, RepoError};
pub use prompt::{
    CredentialRequest, NonInteractive, PinRequest, PromptReason, PromptedCredential, UserPrompt,
};
pub use reconnect::ReconnectPolicy;
pub use route::{
    LocalInterface, NetworkSnapshot, Route, RouteDecision, RouteError, RouteReason, decide_route,
};
pub use settings::{ClientSettings, SettingsError};
pub use vault::{
    CredentialVault, KeyringVault, MemoryVault, Namespace, SealedFileVault, Sealer, VaultError,
    VaultKey,
};

/// Reexportado para quem consome só o núcleo do cliente (FFI, CLI).
pub use everydesk_rdp;
