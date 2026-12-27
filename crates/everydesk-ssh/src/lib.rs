//! Terminal SSH e SFTP do cliente EveryDesk (T-502). Credenciais e política são
//! independentes do RDP: namespace `ssh` no cofre, [`SshPolicy`] própria e escopos `terminal`/`file`
//! do acesso. A chave do host é verificada antes de qualquer credencial, com as mesmas regras do
//! certificado RDP (fixada confere ou recusa; desconhecida só com TOFU permitido pela política).

mod audit;
mod client;
mod credentials;
mod error;
mod hostkey;
mod policy;
mod profile;
mod sftp;
mod terminal;

pub use audit::{SshAuditKind, SshAuditRecord, SshEvent, SshEventSender};
pub use client::{
    HostKeyRequest, NonInteractiveSsh, PasswordReason, PasswordRequest, PromptedPassword,
    SshConnector, SshPrompt, SshSession,
};
pub use credentials::{forget_secret, generate_ed25519, import_private_key, store_password};
pub use error::SshError;
pub use hostkey::{HostKeyDecision, HostKeyInfo, HostKeyPin, HostKeyPinError, decide};
pub use policy::{PolicyError, SftpPolicy, SshPolicy, TransferDirection};
pub use profile::{SshAuthMethod, SshProfile, SshProfileStore, StoreError};
pub use sftp::{RemoteEntry, SftpClient, TransferReport};
pub use terminal::{TerminalEvent, TerminalSession, TerminalSize, TerminalWriter};
