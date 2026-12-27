//! Leitores do registro, do Gerenciador de Serviços e da tabela TCP. Só leem: nenhuma escrita em
//! registro, firewall ou serviço acontece aqui.

// FFI direta só nestes dois módulos (tabela TCP e contas/direitos), mantidos isolados e pequenos.
#[allow(unsafe_code)]
mod accounts;
#[allow(unsafe_code)]
mod net;
pub mod service;

use windows_registry::{Key, LOCAL_MACHINE};
use windows_service::service::ServiceAccess;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use crate::certstore;
use crate::device_policy::{Redirection, SessionLimits};
use crate::diagnosis::{
    self, CertStore, FirewallSnapshot, Listener, Reading, Setting, Snapshot, StoredCertificate,
};
use crate::remote_access::{
    DENY_LOGON_RIGHT, LOGON_RIGHT, RemoteAccess, SID_REMOTE_DESKTOP_USERS, TargetAccount,
};

const TERMINAL_SERVER: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server";
const RDP_TCP: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp";
const TERMINAL_SERVICES_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const FIREWALL_LOCAL: &str =
    r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";
const FIREWALL_POLICY: &str = r"SOFTWARE\Policies\Microsoft\WindowsFirewall";
const CERTIFICATE_STORES: &str = r"SOFTWARE\Microsoft\SystemCertificates";

/// `ERROR_FILE_NOT_FOUND` e `ERROR_PATH_NOT_FOUND` como HRESULT: chave ou valor ausente.
const NOT_FOUND: [i32; 2] = [0x8007_0002_u32 as i32, 0x8007_0003_u32 as i32];

/// `target`: conta cuja permissão de logon por RDP será checada (`--user`), se informada.
pub fn collect(target: Option<&str>) -> Snapshot {
    let port = read_u32(RDP_TCP, "PortNumber");
    let configured_certificate = read_bytes(RDP_TCP, "SSLCertificateSHA1Hash");
    Snapshot {
        edition: read_string(CURRENT_VERSION, "EditionID"),
        build: read_string(CURRENT_VERSION, "CurrentBuild"),
        display_version: read_string(CURRENT_VERSION, "DisplayVersion"),
        deny_connections: terminal_services_setting(TERMINAL_SERVER, "fDenyTSConnections"),
        user_authentication: terminal_services_setting(RDP_TCP, "UserAuthentication"),
        security_layer: terminal_services_setting(RDP_TCP, "SecurityLayer"),
        listeners: diagnosis::configured_port(&port).and_then(listeners),
        port,
        termservice_pid: termservice_pid(),
        stored_certificates: stored_certificates(&configured_certificate),
        configured_certificate,
        firewall: firewall(),
        remote_access: remote_access(target),
        redirections: Redirection::ALL
            .iter()
            .map(|redirection| {
                (
                    *redirection,
                    terminal_services_setting(RDP_TCP, redirection.value_name()),
                )
            })
            .collect(),
        session_limits: SessionLimits {
            max_connection: terminal_services_setting(RDP_TCP, SessionLimits::MAX_CONNECTION),
            max_idle: terminal_services_setting(RDP_TCP, SessionLimits::MAX_IDLE),
            max_disconnection: terminal_services_setting(RDP_TCP, SessionLimits::MAX_DISCONNECTION),
        },
    }
}

fn remote_access(target: Option<&str>) -> RemoteAccess {
    RemoteAccess {
        rdu_member_count: accounts::local_group_member_count(SID_REMOTE_DESKTOP_USERS),
        logon_right: accounts::accounts_with_right(LOGON_RIGHT),
        deny_right: accounts::accounts_with_right(DENY_LOGON_RIGHT),
        target: target.map(|account| TargetAccount {
            sid: accounts::account_sid(account),
            local_group_sids: accounts::effective_local_group_sids(account),
        }),
    }
}

fn describe(err: &windows_result::Error) -> String {
    format!("{} ({})", err.message(), err.code())
}

fn reading<T>(result: windows_registry::Result<T>) -> Reading<T> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(err) if NOT_FOUND.contains(&err.code().0) => Ok(None),
        Err(err) => Err(describe(&err)),
    }
}

fn read<T>(path: &str, get: impl FnOnce(&Key) -> windows_registry::Result<T>) -> Reading<T> {
    match reading(LOCAL_MACHINE.open(path))? {
        Some(key) => reading(get(&key)),
        None => Ok(None),
    }
}

fn read_u32(path: &str, name: &str) -> Reading<u32> {
    read(path, |key| key.get_u32(name))
}

fn read_string(path: &str, name: &str) -> Reading<String> {
    read(path, |key| key.get_string(name))
}

fn read_bytes(path: &str, name: &str) -> Reading<Vec<u8>> {
    read(path, |key| key.get_bytes(name))
}

fn terminal_services_setting(local_path: &str, name: &str) -> Setting<u32> {
    Setting {
        local: read_u32(local_path, name),
        policy: read_u32(TERMINAL_SERVICES_POLICY, name),
    }
}

fn listeners(port: u16) -> Result<Vec<Listener>, String> {
    let entries = net::tcp_listeners(port)?;
    Ok(entries
        .into_iter()
        .map(|(address, pid)| Listener {
            address,
            pid,
            image: net::process_image_name(pid),
        })
        .collect())
}

fn termservice_pid() -> Reading<u32> {
    let describe = |err: windows_service::Error| match err {
        windows_service::Error::Winapi(io) => io.to_string(),
        other => other.to_string(),
    };
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(describe)?;
    let service = manager
        .open_service("TermService", ServiceAccess::QUERY_STATUS)
        .map_err(describe)?;
    let status = service.query_status().map_err(describe)?;
    Ok(status.process_id.filter(|pid| *pid != 0))
}

fn list_store(store: CertStore, name: &str) -> Result<Vec<StoredCertificate>, String> {
    let path = format!(r"{CERTIFICATE_STORES}\{name}\Certificates");
    let Some(key) = reading(LOCAL_MACHINE.open(&path))? else {
        return Ok(Vec::new());
    };
    let thumbprints: Vec<String> = key.keys().map_err(|err| describe(&err))?.collect();
    let mut certificates = Vec::new();
    for thumbprint in thumbprints {
        let blob = reading(
            key.open(&thumbprint)
                .and_then(|cert| cert.get_bytes("Blob")),
        )?;
        if let Some(blob) = blob {
            certificates.push(StoredCertificate {
                store,
                thumbprint,
                blob,
            });
        }
    }
    Ok(certificates)
}

fn stored_certificates(configured: &Reading<Vec<u8>>) -> Result<Vec<StoredCertificate>, String> {
    let mut found = list_store(CertStore::RemoteDesktop, "Remote Desktop")?;
    if let Ok(Some(hash)) = configured {
        let thumbprint = certstore::hex_lower(hash);
        let already_found = found
            .iter()
            .any(|certificate| certificate.thumbprint.eq_ignore_ascii_case(&thumbprint));
        if !already_found {
            let path = format!(r"{CERTIFICATE_STORES}\MY\Certificates\{thumbprint}");
            if let Some(blob) = read_bytes(&path, "Blob")? {
                found.push(StoredCertificate {
                    store: CertStore::Personal,
                    thumbprint,
                    blob,
                });
            }
        }
    }
    Ok(found)
}

fn firewall_profile(local_name: &str, policy_name: &str) -> Setting<u32> {
    Setting {
        local: read_u32(&format!(r"{FIREWALL_LOCAL}\{local_name}"), "EnableFirewall"),
        policy: read_u32(
            &format!(r"{FIREWALL_POLICY}\{policy_name}"),
            "EnableFirewall",
        ),
    }
}

fn firewall_rules() -> Result<Vec<String>, String> {
    let mut rules = Vec::new();
    for root in [FIREWALL_LOCAL, FIREWALL_POLICY] {
        let Some(key) = reading(LOCAL_MACHINE.open(format!(r"{root}\FirewallRules")))? else {
            continue;
        };
        let values = key.values().map_err(|err| describe(&err))?;
        rules.extend(values.filter_map(|(_, value)| String::try_from(value).ok()));
    }
    Ok(rules)
}

fn firewall() -> FirewallSnapshot {
    FirewallSnapshot {
        domain: firewall_profile("DomainProfile", "DomainProfile"),
        // No repositório local o perfil Privado ainda se chama "StandardProfile".
        private: firewall_profile("StandardProfile", "PrivateProfile"),
        public: firewall_profile("PublicProfile", "PublicProfile"),
        rules: firewall_rules(),
    }
}
