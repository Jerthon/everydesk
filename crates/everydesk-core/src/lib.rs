//! Modelo de domínio do EveryDesk. Sem I/O: compartilhado por cliente, agente e Control Plane,
//! concentra as regras que precisam de testes de propriedade.

pub mod backend;
pub mod capability;
pub mod cert;
pub mod endpoint;
pub mod environment;
pub mod fsm;
pub mod identity;
pub mod invariant;
pub mod matrix;
pub mod mode;
pub mod policy;
pub mod profile;
pub mod reason;
pub mod session;
pub mod state;
pub mod transfer;
pub mod unattended;
pub mod version;

pub use capability::{CapabilityStatus, HostCapabilities};
pub use identity::Identity;
pub use mode::{BackendId, CurtainMechanism, Feature, SessionMode, ShareMode, ShareScope};
pub use reason::ReasonCode;
pub use state::{HandoffState, PrivacyState};
