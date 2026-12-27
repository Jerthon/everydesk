use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::capability::{CapabilityStatus, HostCapabilities};
use crate::mode::{BackendId, SessionMode};
use crate::reason::ReasonCode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BindAddress {
    Any,
    Ip(IpAddr),
}

impl BindAddress {
    fn overlaps(self, other: BindAddress) -> bool {
        matches!((self, other), (Self::Any, _) | (_, Self::Any)) || self == other
    }
}

impl fmt::Display for BindAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Any => f.write_str("*"),
            Self::Ip(ip) => write!(f, "{ip}"),
        }
    }
}

impl FromStr for BindAddress {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "*" | "" => Ok(Self::Any),
            other => other
                .parse()
                .map(Self::Ip)
                .map_err(|_| format!("endereço inválido: {s}")),
        }
    }
}

impl Serialize for BindAddress {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for BindAddress {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

/// Um endpoint = um IP:porta. No servidor próprio ele pode oferecer mais de um modo, e o cliente escolhe o
/// da conexão; nos demais backends, um endpoint tem um modo só (ADR-022, T-255).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointSpec {
    pub id: String,
    pub bind: BindAddress,
    pub port: u16,
    pub backend: BackendId,
    /// Modo de quem não pede um: o mstsc, as versões do app de antes da T-255.
    pub mode: SessionMode,
    /// Os outros modos que o cliente pode pedir. Fora do JSON quando vazio: o endpoint de um modo só
    /// continua igual no disco e no heartbeat de um CP que não conhece o campo.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_modes: Vec<SessionMode>,
    #[serde(default)]
    pub owner_uid: Option<u32>,
    /// Confirmação do administrador para modos fora de PRIVATE_EXISTING (sessão separada ou visível).
    #[serde(default)]
    pub explicit_opt_in: bool,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// O titular também entra com a senha da própria conta (KRdp `SystemUserEnabled`, PAM `login`). O KRdp
    /// então só negocia TLS, sem NLA, inclusive para a senha de transporte, que continua valendo.
    #[serde(default)]
    pub system_login: bool,
}

fn default_enabled() -> bool {
    true
}

/// Servidor com uma configuração só, de um IP:porta: por titular (`owner`) ou para o host todo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerInstance {
    pub backend: BackendId,
    pub owner: Option<u32>,
}

impl fmt::Display for ServerInstance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let server = match (self.backend, self.owner) {
            (BackendId::Krdp, _) => "o KRdp".to_owned(),
            (BackendId::Grd, Some(_)) => "o perfil headless do GRD".to_owned(),
            (BackendId::Grd, None) => "o GRD de sistema".to_owned(),
            (BackendId::Xrdp, _) => "o xrdp".to_owned(),
            (backend, _) => format!("o {backend}"),
        };
        let scope = if self.owner.is_some() {
            "por conta"
        } else {
            "por host"
        };
        write!(f, "{server} atende um endpoint {scope}")
    }
}

impl EndpointSpec {
    /// O modo padrão primeiro.
    pub fn modes(&self) -> impl Iterator<Item = SessionMode> + '_ {
        std::iter::once(self.mode).chain(self.extra_modes.iter().copied())
    }

    pub fn offers(&self, mode: SessionMode) -> bool {
        self.modes().any(|m| m == mode)
    }

    /// Para auditoria e diagnóstico: `PRIVATE_EXISTING+SHARED_ASSISTANCE`, o padrão primeiro.
    pub fn modes_label(&self) -> String {
        self.modes()
            .map(SessionMode::as_str)
            .collect::<Vec<_>>()
            .join("+")
    }

    /// Dois endpoints na mesma instância disputariam a configuração, e só o último provisionado escutaria.
    /// O servidor próprio escuta nas portas de todos os endpoints da conta (T-198).
    pub fn server_instance(&self) -> Option<ServerInstance> {
        let owner = match (self.backend, self.mode) {
            (BackendId::Krdp, _) | (BackendId::Grd, SessionMode::VirtualHeadless) => {
                Some(self.owner_uid?)
            }
            (BackendId::Grd, SessionMode::RemoteLogin) | (BackendId::Xrdp, _) => None,
            _ => return None,
        };
        Some(ServerInstance {
            backend: self.backend,
            owner,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EndpointError {
    #[error("id inválido (use a-z, 0-9, '-' e '_', até 64 caracteres)")]
    InvalidId,
    #[error("id já existe: {0}")]
    DuplicateId(String),
    #[error("porta 0 não é permitida")]
    InvalidPort,
    #[error("o endereço {0} não serve para endpoint; para escutar em todos os endereços, use *")]
    UnspecifiedBind(IpAddr),
    #[error("AUTO não pode ser modo de endpoint")]
    AutoNotAllowed,
    #[error("backend {backend} não oferece {mode}")]
    ModeNotOffered {
        backend: BackendId,
        mode: SessionMode,
    },
    #[error("{0} atende um modo por endpoint; mais de um só no servidor próprio")]
    SingleMode(BackendId),
    #[error("o modo {0} aparece mais de uma vez no endpoint")]
    RepeatedMode(SessionMode),
    #[error(
        "com PRIVATE_EXISTING entre os modos, ele é o padrão do endpoint, o de quem não escolhe"
    )]
    PrivateNotDefault,
    #[error("conflito de IP/porta com o endpoint '{0}'")]
    Conflict(String),
    #[error("backend por usuário exige owner_uid")]
    OwnerRequired,
    #[error("{instance}; já existe o endpoint '{existing}'")]
    SingleInstance {
        instance: ServerInstance,
        existing: String,
    },
    #[error("o modo {0} exige confirmação explícita do administrador")]
    OptInRequired(SessionMode),
    #[error("login com a senha da conta só existe no KRdp, não em {0}")]
    SystemLoginUnsupported(BackendId),
    #[error("capacidade ausente: {0}")]
    Capability(ReasonCode),
}

impl EndpointError {
    pub fn reason(&self) -> Option<ReasonCode> {
        match self {
            Self::Conflict(_) => Some(ReasonCode::PortEndpointConflict),
            Self::SingleInstance { .. } => Some(ReasonCode::PortServerShared),
            Self::Capability(reason) => Some(*reason),
            _ => None,
        }
    }
}

/// PRIVATE_EXISTING exige suporte pleno; os demais aceitam o parcial. Vale para cada modo do endpoint: o
/// que perde um deles fecha inteiro, em vez de seguir oferecendo um modo que o servidor não cumpre.
pub fn capability_check(ep: &EndpointSpec, caps: &HostCapabilities) -> Result<(), ReasonCode> {
    ep.modes()
        .try_for_each(|mode| mode_check(ep.backend, mode, caps))
}

fn mode_check(
    backend: BackendId,
    mode: SessionMode,
    caps: &HostCapabilities,
) -> Result<(), ReasonCode> {
    let status = caps.status(backend, mode);
    let ok = match mode {
        SessionMode::PrivateExisting => status.is_supported(),
        _ => status.is_available(),
    };
    if ok {
        Ok(())
    } else {
        Err(match status {
            CapabilityStatus::Partial { reason } | CapabilityStatus::Unsupported { reason } => {
                reason
            }
            CapabilityStatus::Supported => ReasonCode::BackendError,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointSet {
    #[serde(default, rename = "endpoint")]
    endpoints: Vec<EndpointSpec>,
}

impl EndpointSet {
    pub fn iter(&self) -> impl Iterator<Item = &EndpointSpec> {
        self.endpoints.iter()
    }

    pub fn get(&self, id: &str) -> Option<&EndpointSpec> {
        self.endpoints.iter().find(|e| e.id == id)
    }

    /// Endpoints do titular `uid` neste backend, habilitados ou não.
    pub fn owned_by(&self, uid: u32, backend: BackendId) -> impl Iterator<Item = &EndpointSpec> {
        self.endpoints
            .iter()
            .filter(move |e| e.backend == backend && e.owner_uid == Some(uid))
    }

    pub fn len(&self) -> usize {
        self.endpoints.len()
    }

    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
    }

    pub fn validate_new(
        &self,
        ep: &EndpointSpec,
        caps: &HostCapabilities,
    ) -> Result<(), EndpointError> {
        let id_ok = !ep.id.is_empty()
            && ep.id.len() <= 64
            && ep
                .id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
        if !id_ok {
            return Err(EndpointError::InvalidId);
        }
        if self.get(&ep.id).is_some() {
            return Err(EndpointError::DuplicateId(ep.id.clone()));
        }
        if ep.port == 0 {
            return Err(EndpointError::InvalidPort);
        }
        if !ep.extra_modes.is_empty() && !ep.backend.mode_per_connection() {
            return Err(EndpointError::SingleMode(ep.backend));
        }
        // Quem não escolhe (o mstsc, o servidor de antes da T-255) nunca cai no compartilhado se o
        // endpoint oferece o privado.
        if ep.extra_modes.contains(&SessionMode::PrivateExisting) {
            return Err(EndpointError::PrivateNotDefault);
        }
        for (i, mode) in ep.modes().enumerate() {
            if !mode.is_endpoint_mode() {
                return Err(EndpointError::AutoNotAllowed);
            }
            if !ep.backend.modes_offered().contains(&mode) {
                return Err(EndpointError::ModeNotOffered {
                    backend: ep.backend,
                    mode,
                });
            }
            if ep.modes().take(i).any(|m| m == mode) {
                return Err(EndpointError::RepeatedMode(mode));
            }
        }
        if ep.backend.is_per_user_mode(ep.mode) && ep.owner_uid.is_none() {
            return Err(EndpointError::OwnerRequired);
        }
        if let Some(mode) = ep.modes().find(|&m| m != SessionMode::PrivateExisting)
            && !ep.explicit_opt_in
        {
            return Err(EndpointError::OptInRequired(mode));
        }
        // xrdp e Windows já usam a conta do sistema; GRD não tem o recurso.
        if ep.system_login && ep.backend != BackendId::Krdp {
            return Err(EndpointError::SystemLoginUnsupported(ep.backend));
        }
        // Mesmo desabilitado o endpoint reserva o IP:porta, para que habilitá-lo nunca gere conflito.
        if let Some(existing) = self
            .endpoints
            .iter()
            .find(|e| e.port == ep.port && e.bind.overlaps(ep.bind))
        {
            return Err(EndpointError::Conflict(existing.id.clone()));
        }
        if let Some(instance) = ep.server_instance()
            && let Some(existing) = self
                .endpoints
                .iter()
                .find(|e| e.server_instance() == Some(instance))
        {
            return Err(EndpointError::SingleInstance {
                instance,
                existing: existing.id.clone(),
            });
        }
        capability_check(ep, caps).map_err(EndpointError::Capability)
    }

    /// Endpoint criado agora: além de [`Self::validate_new`], recusa `0.0.0.0` e `::`, que não conflitam
    /// com os IPs específicos nem acham interface no firewall. Os já gravados passam só por
    /// `validate_new`, que o CP usa no heartbeat, e continuam carregando.
    pub fn validate_provision(
        &self,
        ep: &EndpointSpec,
        caps: &HostCapabilities,
    ) -> Result<(), EndpointError> {
        if let BindAddress::Ip(ip) = ep.bind
            && crate::unattended::canonical(ip).is_unspecified()
        {
            return Err(EndpointError::UnspecifiedBind(ip));
        }
        self.validate_new(ep, caps)
    }

    pub fn add(&mut self, ep: EndpointSpec, caps: &HostCapabilities) -> Result<(), EndpointError> {
        self.validate_provision(&ep, caps)?;
        self.endpoints.push(ep);
        Ok(())
    }

    pub fn remove(&mut self, id: &str) -> Option<EndpointSpec> {
        let pos = self.endpoints.iter().position(|e| e.id == id)?;
        Some(self.endpoints.remove(pos))
    }

    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> bool {
        match self.endpoints.iter_mut().find(|e| e.id == id) {
            Some(ep) => {
                ep.enabled = enabled;
                true
            }
            None => false,
        }
    }

    /// Pares (encoberto, o que vale) de endpoints habilitados na mesma instância de servidor, que só a
    /// configuração de antes da regra de instância única tem: escuta só o último habilitado.
    pub fn shadowed(&self) -> Vec<(&EndpointSpec, &EndpointSpec)> {
        let enabled: Vec<&EndpointSpec> = self.endpoints.iter().filter(|e| e.enabled).collect();
        enabled
            .iter()
            .enumerate()
            .filter_map(|(i, ep)| {
                let instance = ep.server_instance()?;
                let winner = enabled[i + 1..]
                    .iter()
                    .rev()
                    .find(|e| e.server_instance() == Some(instance))?;
                Some((*ep, *winner))
            })
            .collect()
    }

    pub fn is_shadowed(&self, id: &str) -> bool {
        self.shadowed().iter().any(|(ep, _)| ep.id == id)
    }

    /// Endpoints habilitados que perderam a capacidade (ex.: atualização do SO fora da matriz) e devem fechar.
    pub fn revalidate(&self, caps: &HostCapabilities) -> Vec<(String, ReasonCode)> {
        self.endpoints
            .iter()
            .filter(|e| e.enabled)
            .filter_map(|e| capability_check(e, caps).err().map(|r| (e.id.clone(), r)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::capability::BackendCapabilities;
    use crate::environment::EnvironmentFingerprint;

    fn caps(private: CapabilityStatus) -> HostCapabilities {
        let mut modes = BTreeMap::new();
        modes.insert(SessionMode::PrivateExisting, private);
        modes.insert(SessionMode::RemoteLogin, CapabilityStatus::Supported);
        modes.insert(
            SessionMode::VirtualHeadless,
            CapabilityStatus::Partial {
                reason: ReasonCode::PrivKnownPartial,
            },
        );
        HostCapabilities {
            schema_version: 1,
            environment: EnvironmentFingerprint::default(),
            backends: vec![
                BackendCapabilities {
                    backend: BackendId::Krdp,
                    version: None,
                    matrix_entry: None,
                    curtain_mechanism: None,
                    modes: modes.clone(),
                    features: BTreeMap::new(),
                    transport_nla: None,
                },
                BackendCapabilities {
                    backend: BackendId::Grd,
                    version: None,
                    matrix_entry: None,
                    curtain_mechanism: None,
                    modes,
                    features: BTreeMap::new(),
                    transport_nla: None,
                },
            ],
            remediation: vec![],
        }
    }

    fn private_ep(id: &str, port: u16) -> EndpointSpec {
        EndpointSpec {
            id: id.into(),
            bind: BindAddress::Any,
            port,
            backend: BackendId::Krdp,
            mode: SessionMode::PrivateExisting,
            extra_modes: Vec::new(),
            owner_uid: Some(1000),
            explicit_opt_in: false,
            enabled: true,
            system_login: false,
        }
    }

    #[test]
    fn owned_by_filters_owner_and_backend() {
        let other_backend = private_ep("krdp", 3389);
        let mut mine = private_ep("meu", 3390);
        mine.backend = BackendId::Everydesk;
        mine.enabled = false;
        let mut theirs = private_ep("outro", 3391);
        theirs.backend = BackendId::Everydesk;
        theirs.owner_uid = Some(1001);
        let set = EndpointSet {
            endpoints: vec![other_backend, mine, theirs],
        };
        let ids = |uid| {
            set.owned_by(uid, BackendId::Everydesk)
                .map(|e| e.id.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(1000), ["meu"]);
        assert_eq!(ids(1001), ["outro"]);
        assert!(ids(1002).is_empty());
    }

    #[test]
    fn private_existing_requires_full_support() {
        let mut set = EndpointSet::default();
        let partial = caps(CapabilityStatus::Partial {
            reason: ReasonCode::PrivKnownPartial,
        });
        assert_eq!(
            set.add(private_ep("p", 3389), &partial),
            Err(EndpointError::Capability(ReasonCode::PrivKnownPartial))
        );
        assert!(
            set.add(private_ep("p", 3389), &caps(CapabilityStatus::Supported))
                .is_ok()
        );
    }

    /// `0.0.0.0` e `::` não conflitam com IPs específicos na checagem nem acham interface no firewall: o
    /// endpoint novo é recusado com a orientação de usar `*`. O CP confere com `validate_new` os endpoints
    /// que o agente já tem, e esses continuam aceitos.
    #[test]
    fn unspecified_address_is_refused_only_for_new_endpoints() {
        let c = caps(CapabilityStatus::Supported);
        for addr in ["0.0.0.0", "::", "::ffff:0.0.0.0"] {
            let mut ep = private_ep("p", 3389);
            ep.bind = BindAddress::Ip(addr.parse().unwrap());
            let err = EndpointSet::default().add(ep.clone(), &c).unwrap_err();
            assert!(err.to_string().contains("use *"), "{err}");
            assert!(EndpointSet::default().validate_new(&ep, &c).is_ok());
        }
    }

    #[test]
    fn same_port_on_any_address_conflicts() {
        let c = caps(CapabilityStatus::Supported);
        let mut set = EndpointSet::default();
        set.add(private_ep("p", 3389), &c).unwrap();
        let mut other = private_ep("q", 3389);
        other.bind = BindAddress::Ip("192.168.0.10".parse().unwrap());
        assert_eq!(set.add(other, &c), Err(EndpointError::Conflict("p".into())));
    }

    #[test]
    fn separate_session_modes_need_opt_in() {
        let c = caps(CapabilityStatus::Supported);
        let mut set = EndpointSet::default();
        let mut ep = EndpointSpec {
            id: "login".into(),
            bind: BindAddress::Any,
            port: 3390,
            backend: BackendId::Grd,
            mode: SessionMode::RemoteLogin,
            extra_modes: Vec::new(),
            owner_uid: None,
            explicit_opt_in: false,
            enabled: true,
            system_login: false,
        };
        assert_eq!(
            set.add(ep.clone(), &c),
            Err(EndpointError::OptInRequired(SessionMode::RemoteLogin))
        );
        ep.explicit_opt_in = true;
        assert!(set.add(ep, &c).is_ok());
    }

    #[test]
    fn system_login_only_on_krdp() {
        let c = caps(CapabilityStatus::Supported);
        let grd = EndpointSpec {
            id: "login".into(),
            bind: BindAddress::Any,
            port: 3390,
            backend: BackendId::Grd,
            mode: SessionMode::RemoteLogin,
            extra_modes: Vec::new(),
            owner_uid: None,
            explicit_opt_in: true,
            enabled: true,
            system_login: true,
        };
        assert_eq!(
            EndpointSet::default().validate_new(&grd, &c),
            Err(EndpointError::SystemLoginUnsupported(BackendId::Grd))
        );
        let mut krdp = private_ep("p", 3389);
        krdp.system_login = true;
        assert!(EndpointSet::default().validate_new(&krdp, &c).is_ok());
    }

    #[test]
    fn own_server_serves_every_endpoint_of_the_account() {
        let c = caps(CapabilityStatus::Supported);
        let mut private = private_ep("privado", 3389);
        private.backend = BackendId::Everydesk;
        let set = EndpointSet {
            endpoints: vec![private.clone()],
        };
        let mut shared = private.clone();
        shared.id = "compartilhado".into();
        shared.port = 3388;
        shared.mode = SessionMode::SharedAssistance;
        shared.explicit_opt_in = true;
        assert_eq!(shared.server_instance(), None);
        assert!(!matches!(
            set.validate_new(&shared, &c),
            Err(EndpointError::SingleInstance { .. })
        ));
        shared.port = 3389;
        assert_eq!(
            set.validate_new(&shared, &c),
            Err(EndpointError::Conflict("privado".into()))
        );
    }

    /// O KRdp tem um `krdpserverrc` por conta: o privado e o compartilhado do mesmo titular trocariam a
    /// porta um do outro, e só o último criado escutaria.
    #[test]
    fn krdp_serves_one_endpoint_per_account() {
        let c = caps(CapabilityStatus::Supported);
        let mut set = EndpointSet::default();
        set.add(private_ep("privado", 3389), &c).unwrap();
        let mut shared = private_ep("compartilhado", 3388);
        shared.mode = SessionMode::SharedAssistance;
        shared.explicit_opt_in = true;
        assert_eq!(
            set.validate_new(&shared, &c),
            Err(EndpointError::SingleInstance {
                instance: ServerInstance {
                    backend: BackendId::Krdp,
                    owner: Some(1000),
                },
                existing: "privado".into(),
            })
        );
        shared.owner_uid = Some(1001);
        assert!(!matches!(
            set.validate_new(&shared, &c),
            Err(EndpointError::SingleInstance { .. })
        ));
    }

    #[test]
    fn grd_and_xrdp_instances() {
        let ep = |backend, mode, owner_uid| EndpointSpec {
            id: "e".into(),
            bind: BindAddress::Any,
            port: 3390,
            backend,
            mode,
            extra_modes: Vec::new(),
            owner_uid,
            explicit_opt_in: true,
            enabled: true,
            system_login: false,
        };
        let instance = |e: EndpointSpec| e.server_instance();
        let host = |backend| {
            Some(ServerInstance {
                backend,
                owner: None,
            })
        };
        // O perfil headless é do titular; o de sistema (GDM) e o xrdp.ini são do host.
        assert_eq!(
            instance(ep(BackendId::Grd, SessionMode::VirtualHeadless, Some(1000))),
            Some(ServerInstance {
                backend: BackendId::Grd,
                owner: Some(1000),
            })
        );
        assert_eq!(
            instance(ep(BackendId::Grd, SessionMode::RemoteLogin, None)),
            host(BackendId::Grd)
        );
        assert_eq!(
            instance(ep(BackendId::Xrdp, SessionMode::RemoteLogin, None)),
            host(BackendId::Xrdp)
        );
        assert_eq!(
            instance(ep(BackendId::Xrdp, SessionMode::VirtualHeadless, None)),
            host(BackendId::Xrdp)
        );
        assert_eq!(
            instance(ep(
                BackendId::WindowsNative,
                SessionMode::PrivateExisting,
                None
            )),
            None
        );
        let c = caps(CapabilityStatus::Supported);
        let mut set = EndpointSet::default();
        set.add(ep(BackendId::Grd, SessionMode::RemoteLogin, None), &c)
            .unwrap();
        let mut headless = ep(BackendId::Grd, SessionMode::VirtualHeadless, Some(1000));
        headless.id = "headless".into();
        headless.port = 3391;
        assert_eq!(set.validate_new(&headless, &c), Ok(()));
        let mut second_login = ep(BackendId::Grd, SessionMode::RemoteLogin, None);
        second_login.id = "login2".into();
        second_login.port = 3392;
        assert_eq!(
            set.validate_new(&second_login, &c).unwrap_err().to_string(),
            "o GRD de sistema atende um endpoint por host; já existe o endpoint 'e'"
        );
    }

    #[test]
    fn shadowed_keeps_the_last_enabled_of_each_instance() {
        let mut shared = private_ep("compartilhado", 3388);
        shared.mode = SessionMode::SharedAssistance;
        let private = private_ep("privado", 3389);
        let mut other_account = private_ep("outra-conta", 3390);
        other_account.owner_uid = Some(1001);
        let mut set = EndpointSet {
            endpoints: vec![shared, private, other_account],
        };
        let pairs = |set: &EndpointSet| {
            set.shadowed()
                .iter()
                .map(|(ep, winner)| (ep.id.clone(), winner.id.clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(pairs(&set), [("compartilhado".into(), "privado".into())]);
        assert!(set.is_shadowed("compartilhado"));
        assert!(!set.is_shadowed("privado"));
        // Desabilitado não escuta e não encobre ninguém.
        set.set_enabled("privado", false);
        assert!(pairs(&set).is_empty());
    }

    #[test]
    fn per_user_backend_needs_owner() {
        let c = caps(CapabilityStatus::Supported);
        let mut ep = private_ep("p", 3389);
        ep.owner_uid = None;
        assert_eq!(
            EndpointSet::default().validate_new(&ep, &c),
            Err(EndpointError::OwnerRequired)
        );
    }

    #[test]
    fn revalidate_flags_lost_capability() {
        let mut set = EndpointSet::default();
        set.add(private_ep("p", 3389), &caps(CapabilityStatus::Supported))
            .unwrap();
        let lost = caps(CapabilityStatus::Unsupported {
            reason: ReasonCode::PrivModeUnavailable,
        });
        assert_eq!(
            set.revalidate(&lost),
            vec![("p".to_owned(), ReasonCode::PrivModeUnavailable)]
        );
    }

    /// O servidor próprio no lugar do KRdp, com o compartilhado pleno.
    fn own_server_caps(private: CapabilityStatus) -> HostCapabilities {
        let mut c = caps(private);
        c.backends[0].backend = BackendId::Everydesk;
        c.backends[0]
            .modes
            .insert(SessionMode::SharedAssistance, CapabilityStatus::Supported);
        c
    }

    /// Um endpoint do servidor próprio com os dois modos: o cliente escolhe o da conexão (T-255).
    #[test]
    fn own_server_endpoint_offers_more_than_one_mode() {
        let c = own_server_caps(CapabilityStatus::Supported);
        let mut ep = private_ep("acesso", 3389);
        ep.backend = BackendId::Everydesk;
        ep.extra_modes = vec![SessionMode::SharedAssistance];
        assert_eq!(
            EndpointSet::default().validate_new(&ep, &c),
            Err(EndpointError::OptInRequired(SessionMode::SharedAssistance))
        );
        ep.explicit_opt_in = true;
        assert_eq!(EndpointSet::default().validate_new(&ep, &c), Ok(()));
        assert_eq!(
            ep.modes().collect::<Vec<_>>(),
            [SessionMode::PrivateExisting, SessionMode::SharedAssistance]
        );
        assert!(ep.offers(SessionMode::SharedAssistance));
        assert!(!ep.offers(SessionMode::RemoteLogin));

        let mut repeated = ep.clone();
        repeated.mode = SessionMode::SharedAssistance;
        repeated.extra_modes = vec![SessionMode::SharedAssistance];
        assert_eq!(
            EndpointSet::default().validate_new(&repeated, &c),
            Err(EndpointError::RepeatedMode(SessionMode::SharedAssistance))
        );
        let mut shared_first = ep.clone();
        shared_first.mode = SessionMode::SharedAssistance;
        shared_first.extra_modes = vec![SessionMode::PrivateExisting];
        assert_eq!(
            EndpointSet::default().validate_new(&shared_first, &c),
            Err(EndpointError::PrivateNotDefault)
        );
        let mut foreign = ep.clone();
        foreign.extra_modes = vec![SessionMode::RemoteLogin];
        assert!(matches!(
            EndpointSet::default().validate_new(&foreign, &c),
            Err(EndpointError::ModeNotOffered { .. })
        ));
        // O KRdp liga o modo à porta no `krdpserverrc`: não tem como atender os dois na mesma.
        let mut krdp = ep.clone();
        krdp.backend = BackendId::Krdp;
        assert_eq!(
            EndpointSet::default().validate_new(&krdp, &c),
            Err(EndpointError::SingleMode(BackendId::Krdp))
        );
    }

    /// O endpoint que perde um dos modos fecha inteiro.
    #[test]
    fn every_mode_of_the_endpoint_needs_its_capability() {
        let mut ep = private_ep("acesso", 3389);
        ep.backend = BackendId::Everydesk;
        ep.extra_modes = vec![SessionMode::SharedAssistance];
        let partial = own_server_caps(CapabilityStatus::Partial {
            reason: ReasonCode::PrivKnownPartial,
        });
        assert_eq!(
            capability_check(&ep, &partial),
            Err(ReasonCode::PrivKnownPartial)
        );
        ep.mode = SessionMode::SharedAssistance;
        ep.extra_modes.clear();
        assert_eq!(capability_check(&ep, &partial), Ok(()));
    }

    /// Sem modos extras o JSON e o TOML ficam como antes da T-255, que o CP antigo e a versão anterior do
    /// agente leem.
    #[test]
    fn single_mode_endpoint_keeps_the_old_format() {
        let ep = private_ep("p", 3389);
        let json = serde_json::to_value(&ep).unwrap();
        assert!(json.get("extra_modes").is_none());
        let mut both = ep.clone();
        both.extra_modes = vec![SessionMode::SharedAssistance];
        let json = serde_json::to_string(&both).unwrap();
        assert!(
            json.contains(r#""extra_modes":["SHARED_ASSISTANCE"]"#),
            "{json}"
        );
        assert_eq!(serde_json::from_str::<EndpointSpec>(&json).unwrap(), both);
    }

    #[test]
    fn toml_round_trip() {
        let mut set = EndpointSet::default();
        set.add(private_ep("p", 3389), &caps(CapabilityStatus::Supported))
            .unwrap();
        let text = toml::to_string(&set).unwrap();
        let back: EndpointSet = toml::from_str(&text).unwrap();
        assert_eq!(back, set);
    }
}
