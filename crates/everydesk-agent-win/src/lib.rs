//! Agente opcional para hosts Windows: diagnóstico de RDP e heartbeat em log, sem nenhum caminho
//! de captura de tela e sem alterar configurações de segurança.

pub mod certstore;
pub mod device_policy;
pub mod diagnosis;
pub mod firewall;
pub mod remote_access;

#[cfg(windows)]
pub mod win;
