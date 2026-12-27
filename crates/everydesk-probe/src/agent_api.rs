//! Cliente da API local `org.everydesk.Agent1`, usado pelo agente de sessão, pelo painel e pelo everydeskctl.

use everydesk_core::session::{LogindSession, select_target};
use zbus::proxy;

use crate::logind::Logind;

pub const BUS_NAME: &str = "org.everydesk.Agent1";

#[proxy(
    interface = "org.everydesk.Agent1",
    default_service = "org.everydesk.Agent1",
    default_path = "/org/everydesk/Agent1"
)]
pub trait Agent1 {
    fn get_state(&self, session_id: &str) -> zbus::Result<(String, String, String, u64)>;
    fn list_sessions(&self) -> zbus::Result<String>;
    /// Só para o serviço everydesk-lan (T-507).
    fn lan_status(&self) -> zbus::Result<String>;
    fn lan_share_request(&self, endpoint: &str, scope: &str, minutes: u32) -> zbus::Result<()>;
    fn get_capabilities(&self) -> zbus::Result<String>;
    fn list_endpoints(&self) -> zbus::Result<String>;
    fn diagnose(&self) -> zbus::Result<String>;
    fn register_session_agent(&self, session_id: &str) -> zbus::Result<String>;
    fn report_audio(
        &self,
        session_id: &str,
        physical_audio_running: bool,
        host_capture_active: bool,
    ) -> zbus::Result<()>;
    fn report_backend_result(&self, request_id: u64, ok: bool, detail: &str) -> zbus::Result<()>;
    fn request_physical_share(
        &self,
        session_id: &str,
        scope: &str,
        duration_secs: u32,
    ) -> zbus::Result<String>;
    fn revoke_physical_share(&self, session_id: &str) -> zbus::Result<()>;
    fn get_unattended_access(&self) -> zbus::Result<String>;
    fn set_unattended_access(&self, request_json: &str) -> zbus::Result<()>;
    fn provision_endpoint(&self, spec_json: &str) -> zbus::Result<String>;
    fn set_endpoint_enabled(&self, id: &str, enabled: bool) -> zbus::Result<()>;
    fn remove_endpoint(&self, id: &str) -> zbus::Result<()>;
    fn read_audit(&self, all: bool, limit: u32) -> zbus::Result<String>;
    fn deprovision(&self) -> zbus::Result<String>;
    fn enroll(&self, url: &str, token: &str) -> zbus::Result<String>;
    fn control_plane_status(&self) -> zbus::Result<String>;
    fn update_matrix(&self) -> zbus::Result<String>;
    fn rollback_matrix(&self) -> zbus::Result<String>;
    fn matrix_status(&self) -> zbus::Result<String>;
    /// Servidor próprio (SPEC §6.18, T-193): confere a resposta NTLMv2 com o hash da própria conta, que
    /// não sai do agente, e devolve a SessionBaseKey. Resposta que não confere: `AuthFailed`; conta sem
    /// endpoint habilitado ou sem hash legível: `org.everydesk.Agent1.Error.LogonNotGranted`.
    fn ntlm_verify(
        &self,
        user: &str,
        domain: &str,
        server_challenge: &[u8],
        nt_response: &[u8],
    ) -> zbus::fdo::Result<Vec<u8>>;
    /// Canais que a política libera a uma conexão nova do servidor próprio da própria conta.
    fn rdpd_channels(&self) -> zbus::Result<std::collections::HashMap<String, bool>>;
    fn set_ntlm_hash(&self, hash: &[u8]) -> zbus::Result<()>;
    /// `(wanted, stored)`: a conta tem endpoint do servidor próprio; o hash já está guardado.
    fn ntlm_status(&self) -> zbus::Result<(bool, bool)>;
    /// Som, microfone e câmera do servidor próprio (T-242, T-243): `{"policy": {...}, "account": {...}}`
    /// em JSON.
    fn media_settings(&self) -> zbus::Result<String>;
    /// Escolha da própria conta; só restringe o que a política libera.
    fn set_media_settings(
        &self,
        audio_out: bool,
        microphone_in: bool,
        camera_in: bool,
    ) -> zbus::Result<()>;
    /// Servidor próprio (T-191): confere o ticket Kerberos da própria conta de domínio com a keytab do
    /// TERMSRV e devolve a parte cifrada dele. Ticket que não abre ou de outra conta: `AuthFailed`.
    fn kerberos_verify(&self, token: &[u8]) -> zbus::fdo::Result<Vec<u8>>;
    /// Keytab do `TERMSRV/<host>`: o agente guarda só as entradas desse serviço e devolve os principais.
    fn set_termsrv_keytab(&self, keytab: &[u8]) -> zbus::Result<Vec<String>>;
    fn remove_termsrv_keytab(&self) -> zbus::Result<bool>;
    /// `(instalada, selada, principais)`.
    fn termsrv_keytab_status(&self) -> zbus::Result<(bool, bool, Vec<String>)>;

    #[zbus(signal)]
    fn state_changed(
        &self,
        session_id: String,
        handoff: String,
        privacy: String,
        reason: String,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    fn audio_policy(&self, session_id: String, private: bool) -> zbus::Result<()>;

    #[zbus(signal)]
    fn backend_command(&self, uid: u32, request_id: u64, command_json: String) -> zbus::Result<()>;

    #[zbus(signal)]
    fn capabilities_changed(&self) -> zbus::Result<()>;

    #[zbus(signal)]
    fn share_requested(&self, session_id: String, scope: String, minutes: u32) -> zbus::Result<()>;
}

/// Sessão gráfica do próprio usuário: `XDG_SESSION_ID` quando confere com o logind, senão a única sessão
/// gráfica do UID no seat0. Processos de apps do Plasma/GNOME rodam fora do scope da sessão, então o PID não serve.
pub async fn own_graphical_session(logind: &Logind, uid: u32) -> Option<String> {
    let sessions: Vec<LogindSession> = logind.sessions().await.ok()?;
    if let Ok(env_id) = std::env::var("XDG_SESSION_ID")
        && sessions
            .iter()
            .any(|s| s.id == env_id && s.uid == uid && s.is_graphical() && s.is_user_class())
    {
        return Some(env_id);
    }
    select_target(uid, &sessions, None)
        .ok()
        .map(|t| t.session_id)
}
