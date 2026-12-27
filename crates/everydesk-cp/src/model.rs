use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

// Os enums abaixo viram texto nas colunas com CHECK do esquema; a macro garante que o texto
// gravado no banco e o nome serializado no JSON sejam sempre o mesmo.
macro_rules! text_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident = $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
        pub enum $name {
            $(#[serde(rename = $text)] $variant,)+
        }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            pub const fn as_str(self) -> &'static str {
                match self {
                    $($name::$variant => $text,)+
                }
            }
        }

        impl FromStr for $name {
            type Err = UnknownText;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $($text => Ok($name::$variant),)+
                    _ => Err(UnknownText(s.to_owned())),
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("valor desconhecido: {0}")]
pub struct UnknownText(pub String);

text_enum!(DeviceKind {
    Host = "host",
    Client = "client",
});

text_enum!(
    /// Cliente que originou a conexão.
    ClientKind {
        Everydesk = "everydesk",
        Mstsc = "mstsc",
        WindowsApp = "windows_app",
        Other = "other",
        Unknown = "unknown",
    }
);

text_enum!(
    /// Escopos de `access_grants`; `physical_share` nunca é concedido por padrão.
    GrantScope {
        View = "view",
        Control = "control",
        File = "file",
        Terminal = "terminal",
        Camera = "camera",
        AudioOut = "audio_out",
        MicrophoneIn = "microphone_in",
        HostMicrophone = "host_microphone",
        PhysicalShare = "physical_share",
        PhysicalInput = "physical_input",
    }
);

text_enum!(SubjectType {
    User = "user",
    Group = "group",
    Device = "device",
});

text_enum!(
    /// Causa de encerramento informada pelo agente; lista fechada para não aceitar texto livre.
    EndCause {
        ClientDisconnect = "client_disconnect",
        Revoked = "revoked",
        IdleTimeout = "idle_timeout",
        FailClosed = "fail_closed",
        LocalReclaim = "local_reclaim",
        Logout = "logout",
        HostShutdown = "host_shutdown",
        Error = "error",
    }
);

text_enum!(AgentHealth {
    Ok = "ok",
    Degraded = "degraded",
    FailClosed = "fail_closed",
});

text_enum!(
    /// Uso do RD Gateway pelo cliente; mesmos nomes de `everydesk_core::profile::RoutePreference`.
    /// `never` não existe aqui: host sem gateway é simplesmente host sem atribuição.
    GatewayRoute {
        GatewayAlways = "gateway_always",
        ExternalOnly = "external_only",
    }
);

text_enum!(
    /// Transporte do RD Gateway; mesmos nomes de `everydesk_core::profile::GatewayTransport`.
    GatewayTransport {
        Auto = "auto",
        Http = "http",
        Websocket = "websocket",
    }
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn database_text_matches_json_name() {
        for scope in GrantScope::ALL {
            let json = serde_json::to_string(scope).unwrap();
            assert_eq!(json, format!("\"{}\"", scope.as_str()));
            assert_eq!(scope.as_str().parse::<GrantScope>().unwrap(), *scope);
        }
        assert!("root".parse::<DeviceKind>().is_err());
    }

    #[test]
    fn gateway_enums_match_core_profile_names() {
        use everydesk_core::profile::{GatewayTransport as CoreTransport, RoutePreference};
        for (ours, core) in [
            (GatewayRoute::GatewayAlways, RoutePreference::GatewayAlways),
            (GatewayRoute::ExternalOnly, RoutePreference::ExternalOnly),
        ] {
            assert_eq!(
                serde_json::to_value(ours).unwrap(),
                serde_json::to_value(core).unwrap()
            );
        }
        for (ours, core) in [
            (GatewayTransport::Auto, CoreTransport::Auto),
            (GatewayTransport::Http, CoreTransport::Http),
            (GatewayTransport::Websocket, CoreTransport::Websocket),
        ] {
            assert_eq!(
                serde_json::to_value(ours).unwrap(),
                serde_json::to_value(core).unwrap()
            );
        }
    }
}
