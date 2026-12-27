//! Textos do console em português do Brasil (padrão) e inglês. Cada chave traz as duas versões
//! lado a lado: esquecer uma tradução é erro de compilação, não texto faltando na tela.

use std::borrow::Cow;
use std::fmt::Display;

use everydesk_core::{PrivacyState, ReasonCode};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Lang {
    #[default]
    PtBr,
    En,
}

impl Lang {
    pub const fn tag(self) -> &'static str {
        match self {
            Self::PtBr => "pt-BR",
            Self::En => "en",
        }
    }

    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "pt-BR" => Some(Self::PtBr),
            "en" => Some(Self::En),
            _ => None,
        }
    }

    /// Escolhe pelo `Accept-Language`: maior peso vence e o empate fica com a ordem do
    /// cabeçalho. Só o subtag primário conta (`pt-PT` também cai no português) e `*` vale o
    /// idioma padrão. `None` quando nenhum idioma suportado é aceito.
    pub fn negotiate(header: &str) -> Option<Self> {
        let mut best: Option<(Self, f32)> = None;
        // Limite de entradas: o cabeçalho vem do cliente e é lido em todo pedido do console.
        for item in header.split(',').take(32) {
            let mut parts = item.split(';');
            let tag = parts.next().unwrap_or_default().trim();
            let mut weight = 1.0_f32;
            for param in parts {
                let param = param.trim();
                if let Some(q) = param
                    .strip_prefix("q=")
                    .or_else(|| param.strip_prefix("Q="))
                {
                    weight = q.trim().parse::<f32>().unwrap_or(0.0).min(1.0);
                }
            }
            let primary = tag.split('-').next().unwrap_or_default();
            let lang = if primary.eq_ignore_ascii_case("pt") {
                Self::PtBr
            } else if primary.eq_ignore_ascii_case("en") {
                Self::En
            } else if primary == "*" {
                Self::default()
            } else {
                continue;
            };
            if weight > 0.0 && best.is_none_or(|(_, current)| weight > current) {
                best = Some((lang, weight));
            }
        }
        best.map(|(lang, _)| lang)
    }

    pub fn privacy_state(self, state: PrivacyState) -> &'static str {
        match self {
            Self::PtBr => state.label_pt(),
            Self::En => match state {
                PrivacyState::LocalOnly => "Local use only",
                PrivacyState::Preparing => "Preparing private session",
                PrivacyState::PrivateActive => "Private: physical screen protected",
                PrivacyState::SharedExplicit => "SHARED with the physical screen",
                PrivacyState::LockedDisconnected => "Private: disconnected and locked",
                PrivacyState::LocalReclaim => "Local takeover in progress",
                PrivacyState::Unsupported => "Private session not supported on this host",
                PrivacyState::ErrorFailClosed => "Blocked for safety",
            },
        }
    }

    /// Mensagem do código `ED-*`: o catálogo do core é a fonte em português.
    pub fn reason_message(self, reason: ReasonCode) -> &'static str {
        match self {
            Self::PtBr => reason.message(),
            Self::En => reason_en(reason.code()).map_or(reason.message(), |(message, _)| message),
        }
    }

    /// Texto de remediação de uma capacidade. Em português vale o texto que o agente enviou;
    /// em inglês ele é remontado a partir do código, como o core faz em `Remediation::new`.
    pub fn remediation(self, reason: ReasonCode, reported: &str) -> String {
        match (self, reason_en(reason.code())) {
            (Self::En, Some((message, Some(fix)))) => format!("{message} {fix}"),
            (Self::En, Some((message, None))) => message.to_owned(),
            _ => reported.to_owned(),
        }
    }
}

macro_rules! catalog {
    (
        $( $key:ident => $pt:literal, $en:literal; )*
        @formats
        $( $fkey:ident ( $($arg:ident),+ ) => $fpt:literal, $fen:literal; )*
    ) => {
        impl Lang {
            $(
                pub const fn $key(self) -> &'static str {
                    match self {
                        Self::PtBr => $pt,
                        Self::En => $en,
                    }
                }
            )*
            $(
                pub fn $fkey(self, $($arg: impl Display),+) -> String {
                    match self {
                        Self::PtBr => format!($fpt),
                        Self::En => format!($fen),
                    }
                }
            )*
        }

        #[cfg(test)]
        pub(super) const CATALOG: &[(&str, &str, &str)] = &[
            $( (stringify!($key), $pt, $en), )*
            $( (stringify!($fkey), $fpt, $fen), )*
        ];
    };
}

catalog! {
    skip_to_content => "Pular para o conteúdo", "Skip to content";
    menu_open => "Abrir menu", "Open menu";
    menu_close => "Fechar menu", "Close menu";
    nav_label => "Navegação principal", "Main navigation";
    nav_dashboard => "Painel", "Dashboard";
    nav_monitoring => "Monitoramento", "Monitoring";
    nav_hosts => "Hosts", "Hosts";
    nav_sessions => "Sessões", "Sessions";
    nav_devices => "Dispositivos", "Devices";
    nav_policies => "Políticas", "Policies";
    nav_gateways => "Gateways", "Gateways";
    nav_certificates => "Certificados", "Certificates";
    nav_users => "Usuários", "Users";
    nav_audit => "Auditoria", "Audit log";
    title_sessions => "Sessões ao vivo", "Live sessions";
    title_gateways => "RD Gateways", "RD Gateways";
    sign_out => "Sair", "Sign out";
    prefs_theme => "Tema", "Theme";
    prefs_language => "Idioma", "Language";
    prefs_auto => "Auto", "Auto";
    prefs_light => "Claro", "Light";
    prefs_dark => "Escuro", "Dark";
    prefs_theme_auto => "Seguir o tema do sistema", "Follow the system theme";
    prefs_system => "Sistema", "System";
    prefs_language_auto => "Auto (seguir o navegador)", "Auto (follow browser language)";
    summary => "Resumo", "Summary";
    section_operations => "Operação", "Operations";
    section_configuration => "Configuração", "Configuration";
    section_administration => "Administração", "Administration";
    unknown => "Desconhecido", "Unknown";

    col_actions => "Ações", "Actions";
    col_address => "Endereço", "Address";
    col_agent => "Agente", "Agent";
    col_audio => "Áudio", "Audio";
    col_author => "Autor", "Author";
    col_certificate => "Certificado", "Certificate";
    col_certificates => "Certificados", "Certificates";
    col_client => "Cliente", "Client";
    col_created => "Criado", "Created";
    col_default => "Padrão", "Default";
    col_devices => "Dispositivos", "Devices";
    col_endpoint => "Endpoint", "Endpoint";
    col_enrolled => "Enrollment", "Enrolled";
    col_expires => "Expira", "Expires";
    col_fingerprints => "Impressões SHA-256", "SHA-256 fingerprints";
    col_gateway => "Gateway", "Gateway";
    col_health => "Saúde", "Health";
    col_host => "Host", "Host";
    col_host_endpoint => "Host e endpoint", "Host and endpoint";
    col_hosts => "Hosts", "Hosts";
    col_id => "Id", "ID";
    col_kind => "Tipo", "Type";
    col_last_seen => "Último contato", "Last seen";
    col_live_sessions => "Sessões ao vivo", "Live sessions";
    col_logical_name => "Nome lógico", "Logical name";
    col_mfa => "Garantia de MFA", "MFA assurance";
    col_mode => "Modo", "Mode";
    col_name => "Nome", "Name";
    col_os => "Sistema", "OS";
    col_owner => "Dono", "Owner";
    col_pinned_cert => "Certificado fixado", "Pinned certificate";
    col_privacy => "Privacidade", "Privacy";
    col_profile => "Perfil", "Profile";
    col_published => "Publicada", "Published";
    col_reason => "Motivo", "Reason";
    col_route => "Rota", "Route";
    col_scopes => "Escopos", "Scopes";
    col_seat => "Seat", "Seat";
    col_session => "Sessão", "Session";
    col_sessions => "Sessões", "Sessions";
    col_private_session => "Sessão privada", "Private session";
    col_started => "Início", "Started";
    col_status => "Estado", "Status";
    col_subject => "Titular", "Subject";
    col_token => "Token", "Token";
    col_label => "Nome", "Name";
    col_transport => "Transporte", "Transport";
    col_updated => "Atualizado", "Updated";
    col_user => "Usuário", "User";
    col_valid_until => "Válido até", "Valid until";
    col_version => "Versão", "Version";

    action_apply => "Aplicar", "Apply";
    action_cancel => "Cancelar", "Cancel";
    action_delete => "Excluir", "Delete";
    action_revoke => "Revogar", "Revoke";
    action_save => "Salvar", "Save";

    status_online => "Online", "Online";
    status_offline => "Offline", "Offline";
    status_pending => "Pendente", "Pending";
    status_active => "Ativo", "Active";
    status_revoked => "Revogado", "Revoked";
    status_disabled => "Desativado", "Disabled";
    status_anonymized => "Anonimizado", "Anonymized";
    health_ok => "Saudável", "Healthy";
    health_degraded => "Degradado", "Degraded";
    health_fail_closed => "Falha fechada", "Fail-closed";
    health_none => "Sem heartbeat", "No heartbeat";
    pe_no_heartbeat => "sem heartbeat", "no heartbeat";
    version_unknown => "desconhecida", "unknown";
    role_admin => "Administrador", "Administrator";
    role_operator => "Operador", "Operator";
    kind_host => "Host", "Host";
    kind_client => "Cliente", "Client";
    client_other => "Outro", "Other";
    profile_corporate => "Corporativo", "Corporate";
    profile_personal => "Pessoal", "Personal";
    subject_user => "Usuário", "User";
    subject_group => "Grupo", "Group";
    subject_device => "Dispositivo", "Device";
    subject_group_oidc => "Grupo (claim OIDC)", "Group (OIDC claim)";
    subject_client_device => "Dispositivo cliente", "Client device";
    token_used => "Usado", "Used";
    token_expired => "Expirado", "Expired";
    token_available => "Disponível", "Available";
    token_no_expiry => "Sem validade", "No expiry";
    transport_auto => "Automático", "Automatic";
    route_gateway_always => "Sempre pelo gateway", "Always through the gateway";
    route_external_only => "Somente fora da rede interna", "Only outside the internal network";
    privacy_no_data => "sem dados", "no data";
    cap_supported => "Suportado", "Supported";
    cap_partial => "Parcial", "Partial";
    cap_unsupported => "Não suportado", "Not supported";
    env_distro => "Distribuição", "Distribution";
    env_kernel => "Kernel", "Kernel";
    env_desktop => "Desktop", "Desktop";
    env_session => "Sessão", "Session";
    env_compositor => "Compositor", "Compositor";
    env_display_manager => "Gerenciador de login", "Login manager";
    author_system => "sistema", "system";

    dash_hosts_online => "Hosts online", "Hosts online";
    dash_clients => "Clientes ativos", "Active clients";
    dash_clients_note => "dispositivos registrados para acessar", "devices enrolled to connect";
    dash_all_online => "todos online", "all online";
    dash_no_hosts => "nenhum host registrado", "no hosts enrolled";
    dash_revocation => "Propagação de revogação", "Revocation propagation";
    dash_p95_window => "p95 · 24\u{a0}h", "p95 · 24\u{a0}h";
    dash_target => "meta ≤ 5\u{a0}s", "target ≤ 5\u{a0}s";
    dash_live_sessions => "Sessões ao vivo", "Live sessions";
    dash_privacy_title => "Privacidade das sessões ao vivo", "Privacy of live sessions";
    dash_privacy_empty => "Nenhuma sessão ao vivo.", "No live sessions.";
    dash_denied_title => "Negações nas últimas 24\u{a0}h", "Denials in the last 24\u{a0}h";
    dash_denied_empty => "Nenhuma conexão negada.", "No denied connections.";
    dash_private_existing_title => "Sessão privada nos hosts", "Private session on hosts";
    pe_supported => "Suportada", "Supported";
    pe_partial => "Parcial", "Partial";
    pe_unsupported => "Não suportada", "Not supported";
    pe_unknown => "Sem informação", "No information";
    dash_no_active_hosts => "Nenhum host ativo.", "No active hosts.";
    dash_versions_title => "Versões de agente", "Agent versions";
    dash_no_active_devices => "Nenhum dispositivo ativo.", "No active devices.";
    dash_revocations_title => "Revogações confirmadas (24\u{a0}h)", "Confirmed revocations (24\u{a0}h)";
    dash_samples => "Amostras", "Samples";
    dash_max => "Máximo", "Maximum";
    dash_over_target => "Acima de 5\u{a0}s", "Over 5\u{a0}s";

    hosts_empty => "Nenhum host registrado.", "No hosts enrolled yet.";
    hosts_new_token => "Token de host", "Host token";
    hosts_info => "Para vincular outro computador, gere um token de host e registre-o no app, em Este computador → Dispositivos e Control Plane.", "To link another computer, create a host token and register it in the app under This computer → Devices and Control Plane.";
    hosts_empty_cta => "Gerar um token de enrollment", "Create an enrollment token";
    host_capabilities => "Capacidades", "Capabilities";
    host_backend => "Backend", "Backend";
    host_matrix_entry => "Entrada da matriz", "Matrix entry";
    host_curtain => "Cortina", "Curtain";
    host_mode_feature => "Modo ou recurso", "Mode or feature";
    host_remediation => "Remediação sugerida", "Suggested remediation";
    host_no_capabilities => "O agente ainda não enviou capacidades.", "The agent has not reported capabilities yet.";
    host_endpoints => "Endpoints", "Endpoints";
    endpoint_disabled => "Desativado", "Disabled";
    host_no_endpoints => "Nenhum endpoint reportado.", "No endpoints reported.";
    host_cert_diverges => "Diverge do fixado", "Differs from pinned";
    host_live_sessions => "Sessões ao vivo", "Live sessions";
    host_live_sessions_note => "Somente metadados e estado de privacidade; nenhum conteúdo de tela, áudio ou teclado passa pelo CP.", "Metadata and privacy state only; no screen, audio, or keyboard content goes through the CP.";
    host_no_live_sessions => "Nenhuma sessão ao vivo neste host.", "No live sessions on this host.";
    host_grants => "Acessos concedidos", "Access grants";
    host_no_grants => "Nenhum acesso vigente.", "No active grants.";
    host_new_grant => "Conceder acesso", "Grant access";
    host_gateway => "RD Gateway", "RD Gateway";
    host_gateway_note => "Endereço e política de rota entregues ao cliente EveryDesk na autorização. A conta do gateway é separada da conta do host e fica no cofre do cliente.", "Address and route policy sent to the EveryDesk client at authorization. The gateway account is separate from the host account and stays in the client's vault.";
    host_gateway_select => "Gateway do host", "Host gateway";
    host_gateway_none => "Nenhum (rota direta LAN/VPN)", "None (direct LAN/VPN route)";
    host_manage_gateways => "Gerenciar gateways", "Manage gateways";
    host_policy => "Política", "Policy";
    host_policy_select => "Política aplicada", "Applied policy";
    host_policy_default => "Padrão do CP", "CP default";
    host_revoke_title => "Revogar host", "Revoke host";
    host_revoke_note => "O agente perde o acesso ao CP na próxima requisição e as sessões ao vivo são revogadas.", "The agent loses access to the CP on its next request and live sessions are revoked.";
    host_revoke_action => "Revogar host", "Revoke host";
    grant_subject_type => "Tipo de titular", "Subject type";
    grant_device_id => "Id do dispositivo cliente", "Client device ID";
    grant_physical_share_hint => "nunca é concedido por padrão: marque só se o titular puder liberar a tela física.", "is never granted by default: select it only if the subject may release the physical screen.";
    grant_valid_days => "Validade em dias", "Validity in days";
    grant_valid_days_hint => "Vazio = sem prazo.", "Leave empty for no expiry.";
    grant_submit => "Conceder", "Grant";

    sessions_revoking => "Revogando…", "Revoking…";
    sessions_subtitle => "Só metadados e estado de privacidade, nunca o conteúdo da sessão.", "Metadata and privacy state only, never the session content.";
    sessions_refresh => "Atualiza a cada 5\u{a0}s", "Refreshes every 5\u{a0}s";
    sessions_info => "Revogar encerra o transporte no host em segundos; o host confirma ao Control Plane, e o tempo entra na propagação de revogação do painel.", "Revoking ends the transport on the host within seconds; the host confirms to the Control Plane, and the time counts toward the dashboard's revocation propagation.";
    sessions_empty => "Nenhuma sessão ao vivo.", "No live sessions.";

    pol_new => "Nova política", "New policy";
    pol_default_badge => "Padrão", "Default";
    pol_make_default => "Tornar padrão", "Make default";
    pol_empty => "Nenhuma política cadastrada.", "No policies yet.";
    pol_new_title => "Nova política", "New policy";
    pol_new_note => "Começa com os valores padrão do perfil escolhido; ajuste o documento depois de criar.", "Starts from the chosen profile's defaults; adjust the document after creating it.";
    pol_profile_hint => "Pessoal começa com a área de transferência e a confiança no primeiro acesso ligadas e 90 dias de auditoria; corporativo, com as duas desligadas, 60 minutos de inatividade e 180 dias de auditoria. Os dois liberam todos os modos que o host suporta. O perfil não muda depois de criar.", "Personal starts with the clipboard and trust on first use on and 90 days of audit; corporate starts with both off, a 60-minute idle timeout and 180 days of audit. Both allow every mode the host supports. The profile cannot change after creation.";
    pol_create => "Criar política", "Create policy";
    pol_document => "Documento", "Document";
    pol_invariants_note => "Os invariantes de privacidade abaixo são imutáveis: a validação recusa qualquer tentativa de desativá-los.", "The privacy invariants below are immutable: validation rejects any attempt to disable them.";
    pol_document_label => "Documento da política (JSON)", "Policy document (JSON)";
    pol_publish => "Validar e publicar nova versão", "Validate and publish new version";
    pol_history => "Histórico", "History";

    dev_new_token => "Cadastrar dispositivo", "Register device";
    dev_tokens_title => "Cadastros de dispositivos", "Device registrations";
    dev_tokens_empty => "Nenhum cadastro emitido.", "No registrations issued.";
    dev_devices_title => "Dispositivos", "Devices";
    dev_devices_empty => "Nenhum dispositivo registrado.", "No devices enrolled.";
    dev_new_token_title => "Cadastrar dispositivo", "Register device";
    dev_new_token_note => "O token aparece uma única vez, logo depois de gerado. Coloque-o no computador: ele vale para um só dispositivo e não expira, a menos que você defina uma validade. Depois do cadastro, o dispositivo fica no Control Plane até você revogá-lo.", "The token is shown only once, right after it is created. Put it on the computer: it works for a single device and does not expire unless you set a validity. After registration the device stays in the Control Plane until you revoke it.";
    dev_label => "Nome do cadastro", "Registration name";
    dev_label_hint => "Opcional. Ajuda a reconhecer o dispositivo na lista, como “Notebook da Maria”.", "Optional. Helps you recognize the device in the list, such as “Maria's laptop”.";
    dev_owner => "Dono do dispositivo", "Device owner";
    dev_owner_hint => "Só para clientes.", "Clients only.";
    dev_valid_hours => "Validade em horas", "Validity in hours";
    dev_valid_hours_hint => "Opcional. Em branco, o token não expira; ele vale até ser usado ou revogado. De 1 a 8760 horas.", "Optional. Left blank, the token does not expire: it works until used or revoked. From 1 to 8760 hours.";
    dev_token_no_expiry_note => "Sem validade: vale até ser usado ou revogado. Copie agora: ele não será exibido de novo.", "No expiry: it works until used or revoked. Copy it now; it won't be shown again.";
    dev_generate => "Gerar token", "Create token";

    users_lead => "Usuários são provisionados no primeiro acesso via OIDC. Desativar recusa o acesso e revoga nos hosts as sessões e liberações dinâmicas do usuário, mantendo os grants para a reativação. A anonimização remove identificadores diretos, revoga acessos, encerra sessões ao vivo e apaga IPs ligados ao titular (LGPD).", "Users are provisioned on their first OIDC sign-in. Disabling denies access and revokes the user's sessions and dynamic releases on hosts, while keeping grants for reactivation. Anonymization removes direct identifiers, revokes access, ends live sessions, and erases IP addresses linked to the person (LGPD).";
    users_you => "Você", "You";
    users_disable => "Desativar", "Disable";
    users_enable => "Reativar", "Re-enable";
    users_confirm => "Confirmo", "I confirm";
    users_anonymize => "Anonimizar", "Anonymize";

    gw_new => "Novo gateway", "New gateway";
    gw_lead => "Gateways RD entregues ao cliente EveryDesk na autorização da sessão. O CP guarda só endereço, transporte, certificado e política de rota: a conta do gateway é separada da conta do host e fica no cofre do cliente. Com a rota “Sempre pelo gateway”, o cliente sem gateway configurado falha fechado em vez de tentar a rota direta", "RD Gateways sent to the EveryDesk client when a session is authorized. The CP stores only the address, transport, certificate, and route policy: the gateway account is separate from the host account and stays in the client's vault. With the “Always through the gateway” route, a client without a configured gateway fails closed instead of trying the direct route";
    gw_empty => "Nenhum gateway cadastrado: os clientes usam a rota direta (LAN/VPN).", "No gateways yet: clients use the direct route (LAN/VPN).";
    gw_new_title => "Novo gateway", "New gateway";
    gw_host => "FQDN ou IP", "FQDN or IP address";
    gw_host_placeholder => "gateway.empresa.example", "gateway.company.example";
    gw_port => "Porta", "Port";
    gw_cert => "SHA-256 do certificado TLS", "TLS certificate SHA-256";
    gw_cert_hint => "Opcional. Vazio valida pela cadeia de CA.", "Optional. Leave empty to validate through the CA chain.";
    gw_create => "Cadastrar gateway", "Add gateway";
    gw_saved => "Gateway salvo. As próximas autorizações já usam a configuração nova.", "Gateway saved. New authorizations already use the new settings.";
    gw_details => "Detalhes", "Details";
    gw_edit => "Editar", "Edit";
    gw_assigned_hosts => "Hosts atribuídos", "Assigned hosts";
    gw_no_hosts => "Nenhum host usa este gateway. Atribua no detalhe de cada host.", "No hosts use this gateway. Assign it from each host's page.";
    gw_delete_title => "Excluir gateway", "Delete gateway";
    gw_delete_note => "Só é possível excluir um gateway sem hosts atribuídos.", "Only gateways without assigned hosts can be deleted.";
    gw_delete_action => "Excluir gateway", "Delete gateway";

    cert_lead_1 => "A primeira impressão anunciada por cada endpoint fica fixada e vai ao cliente EveryDesk na autorização (pré-fixação). Se o host passar a anunciar outra, a autorização é negada com", "The first fingerprint each endpoint announces is pinned and sent to the EveryDesk client at authorization (pre-pinning). If the host starts announcing a different one, authorization is denied with";
    cert_lead_2 => "até um administrador comparar as impressões fora de banda e aprovar a troca. Clientes Microsoft validam pela cadeia de CA do host.", "until an administrator compares the fingerprints out of band and approves the change. Microsoft clients validate through the host's CA chain.";
    cert_endpoints_title => "Endpoints dos hosts", "Host endpoints";
    cert_endpoints_empty => "Nenhum endpoint reportado pelos hosts ativos.", "No endpoints reported by active hosts.";
    cert_announced => "Anunciada", "Announced";
    cert_pinned => "Fixada", "Pinned";
    cert_approve => "Aprovar a anunciada", "Approve announced";
    cert_pin_placeholder => "SHA-256 a fixar", "SHA-256 to pin";
    cert_pin => "Fixar", "Pin";
    cert_gateways_title => "RD Gateways", "RD Gateways";
    cert_gateways_empty => "Nenhum gateway cadastrado.", "No gateways yet.";
    cert_ca_chain => "Validação pela cadeia de CA", "Validated through the CA chain";
    cert_state_pinned => "Fixado", "Pinned";
    cert_state_divergent => "Divergente", "Mismatch";
    cert_state_denied => "Autorização negada (ED-CERT-001)", "Authorization denied (ED-CERT-001)";
    cert_state_unpinned => "Anunciado, ainda sem fixação", "Announced, not pinned yet";
    cert_state_not_announced => "Fixado; host sem certificado anunciado", "Pinned; host announces no certificate";
    cert_state_none => "Sem certificado", "No certificate";

    mon_degraded => "Saúde degradada", "Degraded health";
    mon_degraded_note => "hosts com alerta do agente", "hosts with agent warnings";
    mon_fail_closed => "Em falha fechada", "Fail-closed";
    mon_fail_closed_note => "hosts bloqueados por segurança", "hosts blocked for safety";
    mon_cert_alerts => "Certificado divergente", "Certificate mismatch";
    mon_cert_alerts_note => "todos os endpoints conferem", "all endpoints match";
    mon_review_certs => "Revisar certificados", "Review certificates";
    mon_matrix_divergent => "Matriz divergente", "Matrix mismatch";
    mon_matrix_divergent_note => "entrada do agente diferente da do CP", "agent entry differs from the CP";
    mon_live_note => "Atualiza a cada 15\u{a0}s", "Refreshes every 15\u{a0}s";
    mon_hosts_note => "Último heartbeat, versões, estados de privacidade das sessões ao vivo e entrada da matriz avaliada pelo agente e pela matriz publicada no CP. Nenhum conteúdo de sessão passa pelo CP.", "Last heartbeat, versions, privacy states of live sessions, and the matrix entry as evaluated by the agent and by the matrix published in the CP. No session content goes through the CP.";
    mon_col_heartbeat => "Último heartbeat", "Last heartbeat";
    mon_col_environment => "Ambiente", "Environment";
    mon_col_backends => "Backends", "Backends";
    mon_diverges => "Matriz diverge", "Matrix differs";
    mon_no_capabilities => "Sem capacidades", "No capabilities";
    mon_cert_ok => "OK", "OK";
    mon_entry_none => "nenhuma", "none";
    mon_inventory_title => "Inventário de versões × matriz", "Version inventory × matrix";
    mon_col_combination => "Combinação (sistema · ambiente · backend → entrada)", "Combination (OS · environment · backend → entry)";
    mon_versions_title => "Versões do agente", "Agent versions";
    mon_channel_unconfigured => "Canal não configurado: a coluna da matriz do CP fica vazia e vale a avaliação de cada agente.", "Channel not configured: the CP matrix column stays empty and each agent's own evaluation applies.";
    mon_matrix_missing => "Nenhuma matriz publicada no canal.", "No matrix published on the channel.";
    age_never => "nunca", "never";

    audit_type => "Tipo (prefixo)", "Type (prefix)";
    audit_actor => "Ator", "Actor";
    audit_actor_placeholder => "user:… ou device:…", "user:… or device:…";
    audit_target => "Alvo", "Target";
    audit_filter => "Filtrar", "Filter";
    audit_clear => "Limpar", "Clear";
    audit_when => "Quando", "When";
    audit_kind => "Tipo", "Type";
    audit_data => "Dados", "Data";
    audit_source => "Origem", "Source";
    audit_empty => "Nenhum evento encontrado.", "No events found.";
    audit_older => "Eventos mais antigos", "Older events";

    auth_validate_failed => "Não foi possível validar o login.", "Could not validate the sign-in.";
    auth_too_many => "Muitas tentativas de login. Aguarde alguns minutos.", "Too many sign-in attempts. Wait a few minutes.";
    auth_idp_failed => "O provedor de identidade não concluiu o login.", "The identity provider did not complete the sign-in.";
    auth_expired => "Login expirado ou inválido. Tente novamente.", "Sign-in expired or invalid. Try again.";
    auth_mfa_required => "O console exige autenticação multifator (MFA). Entre novamente com MFA.", "The console requires multi-factor authentication (MFA). Sign in again with MFA.";
    auth_mfa_retry => "Entrar novamente com MFA", "Sign in again with MFA";
    auth_staff_only => "O console é restrito a administradores e operadores.", "The console is restricted to administrators and operators.";
    auth_logged_out_title => "Sessão encerrada", "Signed out";
    auth_logged_out => "Você saiu do console do EveryDesk.", "You have signed out of the EveryDesk console.";
    auth_sign_in_again => "Entrar novamente", "Sign in again";
    auth_signing_in => "Entrando", "Signing in";
    auth_login_done => "Login concluído", "Signed in";
    auth_login_done_note => "Abrindo o console…", "Opening the console…";
    auth_open_console => "Abrir o console", "Open the console";

    back_to_console => "Voltar ao console", "Back to the console";
    err_title_server => "Algo deu errado", "Something went wrong";
    err_title_client => "Não foi possível concluir", "Couldn't complete the request";
    err_csrf_invalid => "Token CSRF inválido. Recarregue a página e tente novamente.", "Invalid CSRF token. Reload the page and try again.";
    err_csrf_missing => "Token CSRF ausente.", "Missing CSRF token.";
    err_forbidden => "Seu papel não permite esta ação.", "Your role does not allow this action.";
    err_unauthorized => "Falha de autenticação.", "Authentication failed.";
    err_not_found => "Recurso não encontrado.", "Not found.";
    err_too_many_requests => "Muitas tentativas; aguarde e tente novamente.", "Too many attempts; wait and try again.";
    err_payload_too_large => "O envio excede o limite permitido.", "The request is larger than allowed.";
    err_unavailable => "Serviço dependente indisponível; tente novamente.", "A required service is unavailable; try again.";
    err_internal => "Erro interno. Os detalhes ficaram no log do servidor.", "Internal error. The details were written to the server log.";
    err_host_not_found => "Host não encontrado.", "Host not found.";
    err_policy_not_found => "Política não encontrada.", "Policy not found.";
    err_gateway_not_found => "Gateway não encontrado.", "Gateway not found.";
    err_invalid_user => "Usuário inválido.", "Invalid user.";
    err_invalid_device => "Dispositivo inválido.", "Invalid device.";
    err_invalid_policy => "Política inválida.", "Invalid policy.";
    err_invalid_owner => "Dono inválido.", "Invalid owner.";
    err_invalid_gateway => "Gateway inválido.", "Invalid gateway.";
    err_valid_days => "A validade deve ter de 1 a 3650 dias.", "Validity must be between 1 and 3650 days.";
    err_valid_hours => "Informe a validade em horas, como número inteiro.", "Enter the validity in whole hours.";
    err_anonymize_confirm => "Marque a confirmação para anonimizar o usuário.", "Check the confirmation box to anonymize the user.";
    err_fingerprint_required => "Informe a impressão SHA-256 a fixar.", "Enter the SHA-256 fingerprint to pin.";
    err_invalid_preference => "Preferência inválida.", "Invalid preference.";

    @formats
    dash_updated_at(time) => "Atualizado às {time}", "Updated at {time}";
    dash_offline(count) => "{count} offline", "{count} offline";
    pol_saved(version) => "Versão {version} publicada e enviada aos agentes conectados.", "Version {version} published and sent to connected agents.";
    dev_token_created(kind) => "Token de enrollment criado ({kind}).", "Enrollment token created ({kind}).";
    dev_token_valid_until(expires) => "Válido até {expires}. Copie agora: ele não será exibido de novo.", "Valid until {expires}. Copy it now; it won't be shown again.";
    cert_divergent_alert(count) => "{count} endpoint(s) com certificado diferente do fixado. Confira com o responsável pelo host antes de aprovar.", "{count} endpoint(s) with a certificate that differs from the pinned one. Check with the host's owner before approving.";
    cert_last_announce(at) => "Último anúncio em {at}", "Last announced {at}";
    cert_pin_label(endpoint) => "SHA-256 a fixar em {endpoint}", "SHA-256 to pin on {endpoint}";
    cert_pinned_auto(at) => "Fixada em {at}, automaticamente (primeiro anúncio do host)", "Pinned {at}, automatically (host's first announcement)";
    cert_pinned_by(at, who) => "Fixada em {at} por {who}", "Pinned {at} by {who}";
    mon_entries(agent, cp) => "agente: {agent} / CP: {cp}", "agent: {agent} / CP: {cp}";
    mon_cert_divergent(count) => "{count} divergente(s)", "{count} mismatched";
    mon_matrix_verified(entries, sha) => "Matriz do canal verificada: {entries} entradas, SHA-256 {sha}…", "Channel matrix verified: {entries} entries, SHA-256 {sha}…";
    mon_matrix_rejected(err) => "Matriz do canal recusada: {err}", "Channel matrix rejected: {err}";
    age_seconds(n) => "há {n}\u{a0}s", "{n}\u{a0}s ago";
    age_minutes(n) => "há {n}\u{a0}min", "{n}\u{a0}min ago";
    age_hours(n) => "há {n}\u{a0}h", "{n}\u{a0}h ago";
    age_days(n) => "há {n}\u{a0}d", "{n}\u{a0}d ago";
    ep_audio(output, input) => "saída {output} · entrada {input}", "out {output} · in {input}";
    ep_curtain(mechanism, at) => "{mechanism} (verificada {at})", "{mechanism} (verified {at})";
    ep_seat(seat, session) => "{seat} / sessão {session}", "{seat} / session {session}";
    policy_default_option(name) => "{name} (padrão)", "{name} (default)";
    err_invalid_form(err) => "Formulário inválido: {err}", "Invalid form: {err}";
    err_invalid_json(err) => "JSON inválido: {err}", "Invalid JSON: {err}";
}

impl Lang {
    /// Escolhe a forma pelo texto do número para aceitar qualquer inteiro (inclusive referências,
    /// como o askama passa os campos).
    fn counted(self, n: impl Display, pt: [&str; 2], en: [&str; 2]) -> String {
        let n = n.to_string();
        let [one, many] = match self {
            Self::PtBr => pt,
            Self::En => en,
        };
        format!("{n} {}", if n == "1" { one } else { many })
    }

    pub fn count_sessions(self, n: impl Display) -> String {
        self.counted(n, ["sessão", "sessões"], ["session", "sessions"])
    }

    pub fn count_devices(self, n: impl Display) -> String {
        self.counted(n, ["dispositivo", "dispositivos"], ["device", "devices"])
    }

    pub fn count_tokens(self, n: impl Display) -> String {
        self.counted(n, ["token", "tokens"], ["token", "tokens"])
    }

    pub fn count_hosts(self, n: impl Display) -> String {
        self.counted(n, ["host", "hosts"], ["host", "hosts"])
    }

    pub fn count_total(self, n: impl Display) -> String {
        self.counted(n, ["no total", "no total"], ["total", "total"])
    }

    pub fn hosts_summary(self, total: i64, online: i64, live: i64) -> String {
        let enrolled = self.counted(
            total,
            ["registrado", "registrados"],
            ["enrolled", "enrolled"],
        );
        let live = self.counted(
            live,
            ["sessão ao vivo", "sessões ao vivo"],
            ["live session", "live sessions"],
        );
        format!("{enrolled} · {online} online · {live}")
    }

    pub fn sessions_split(self, private: i64, shared: i64) -> String {
        let private = self.counted(private, ["privada", "privadas"], ["private", "private"]);
        let shared = self.counted(
            shared,
            ["compartilhada", "compartilhadas"],
            ["shared", "shared"],
        );
        format!("{private} · {shared}")
    }
}

/// Inglês dos códigos `ED-*` (mensagem e remediação). O catálogo do core só tem português; um
/// teste garante que todo código tenha tradução aqui.
#[rustfmt::skip]
fn reason_en(code: &str) -> Option<(&'static str, Option<&'static str>)> {
    let entry = match code {
        "ED-PRIV-001" => ("Private mode is not available on this host: the backend does not take the session off the physical screen.", Some("Use the EveryDesk server in a KDE Plasma session (with Plasma Login, SDDM or GDM) or KRdp 6.8+ with Plasma Login or SDDM; the diagnostics show why.")),
        "ED-PRIV-002" => ("The physical console curtain check failed.", Some("The session was locked for safety; check the backend log.")),
        "ED-PRIV-003" => ("A physical output is showing the protected session again.", Some("Fail-closed applied; report the detected combination.")),
        "ED-PRIV-004" => ("Audio is playing on physical speakers during the private session.", Some("Fail-closed applied; check the session's audio routing.")),
        "ED-PRIV-005" => ("This backend version does not support sharing with the physical screen.", None),
        "ED-PRIV-006" => ("The compatibility matrix records that this mode or feature does not work on this combination.", Some("The diagnostics show the matrix entry; use another backend or endpoint.")),
        "ED-PRIV-007" => ("The handoff was not confirmed in time.", Some("Fail-closed applied; try connecting again.")),
        "ED-PRIV-008" => ("The host's physical microphone or camera was opened by the product.", Some("Fail-closed applied.")),
        "ED-PRIV-009" => ("The session should be locked but is not.", Some("Fail-closed applied.")),
        "ED-PRIV-010" => ("The virtual output is inactive or bound to another session.", None),
        "ED-PRIV-011" => ("The compatibility matrix records partial support on this combination; it does not enable private mode.", None),
        "ED-PRIV-012" => ("Sharing can only start from an active private session.", None),
        "ED-PRIV-013" => ("Previous state unknown after the agent restarted.", Some("Fail-closed applied until the next check.")),
        "ED-PRIV-014" => ("A privacy check went without data for too long.", Some("Make sure the session agent is running.")),
        "ED-SESS-001" => ("No graphical session for the user on seat0.", Some("Sign in locally or use an explicit REMOTE_LOGIN endpoint, if one is provisioned.")),
        "ED-SESS-002" => ("More than one graphical session matches the user.", Some("Close the duplicate sessions.")),
        "ED-SESS-003" => ("The authenticated identity does not match the session owner.", None),
        "ED-SESS-004" => ("A remote connection is already active for this session.", Some("Close the previous connection.")),
        "ED-SESS-005" => ("Policy does not allow taking over an unlocked local session.", Some("Lock the session before leaving.")),
        "ED-SESS-006" => ("A local takeover is in progress.", None),
        "ED-POL-001" => ("Access denied by policy (subject, source network, or time window).", Some("Review the unattended access settings.")),
        "ED-POL-002" => ("Lab mode is forbidden by this policy.", None),
        "ED-POL-003" => ("Lab mode is on: uncertified combinations are allowed for testing.", Some("Never use it in production.")),
        "ED-POL-004" => ("Unattended access is not enabled on this host.", Some("Enable it with `everydeskctl unattended enable`.")),
        "ED-POL-005" => ("Invalid policy document.", None),
        "ED-PORT-001" => ("The port is already used by another service.", Some("Choose another port or IP address.")),
        "ED-PORT-002" => ("The RDP port is exposed on a public interface or zone.", Some("Adjust the firewall zone or use a VPN.")),
        "ED-PORT-003" => ("An endpoint already exists on this IP address and port.", None),
        "ED-PORT-004" => ("The port is open to the whole firewall zone; the source restriction has no effect.", Some("Remove the port or the rdp service from the zone and let the agent allow only the permitted sources.")),
        "ED-VPN-001" => ("A public source network is configured without an active VPN covering it.", Some("Prefer WireGuard/Headscale with MFA on the VPN server; avoid exposing RDP to the Internet.")),
        "ED-PORT-005" => ("The host firewall is not managed by the agent; the source restriction only applies at authorization.", Some("Enable firewalld (systemctl enable --now firewalld).")),
        "ED-PORT-006" => ("This endpoint's server already serves another endpoint and only listens on its port.", Some("Remove one of the two: KRdp and GRD headless serve one endpoint per account; system GRD and xrdp, one per host. The built-in server serves several.")),
        "ED-CERT-001" => ("The pinned certificate changed.", Some("Compare the fingerprints out of band before pinning again.")),
        "ED-CERT-002" => ("Untrusted certificate chain.", Some("Install the corporate CA or pin the certificate explicitly.")),
        "ED-CERT-003" => ("The host name does not match the certificate.", Some("Use the FQDN listed in the certificate.")),
        "ED-CERT-004" => ("Policy does not allow pinning untrusted certificates.", Some("Use a CA-issued certificate or pre-pinning through the Control Plane.")),
        "ED-AUTH-001" => ("Authentication failed.", Some("Check the user name and the password. If the password changed on the remote computer, update the one saved in this connection.")),
        "ED-DIR-001" => ("Domain account not resolved: the controller is unavailable or the account does not exist.", Some("Check the network path to the domain controller and `everydeskctl domain status`.")),
        "ED-AUTH-002" => ("Account expired, locked, or without remote logon rights.", Some("Contact your administrator.")),
        "ED-AUTH-003" => ("The account is not enabled for remote access on the remote computer.", Some("On the remote computer, confirm the account password for remote access: in EveryDesk, under This computer › Status, with `everydeskctl account-password confirm`, or by locking and unlocking the screen once. On Windows, the account needs the right to log on through Remote Desktop Services.")),
        "ED-GW-001" => ("Authentication failed at the RD Gateway.", None),
        "ED-GW-002" => ("The RD Gateway denied access by policy (CAP/RAP).", Some("The gateway's CAP allows accounts; its RAP, computers and ports. With RAP in the detail, the computer must be in its group, with the address in the form it expects (FQDN or IP), and a computer outside the domain gets in through a gateway-managed group: ask the gateway administrator to allow it.")),
        "ED-GW-003" => ("Invalid RD Gateway certificate.", None),
        "ED-AUD-001" => ("This backend version does not support the microphone (AUDIO_INPUT).", None),
        "ED-AUD-002" => ("This backend version does not support audio output (RDPSND).", None),
        "ED-SEL-001" => ("SELinux/AppArmor denial detected.", Some("Install the EveryDesk policy module.")),
        "ED-PWR-001" => ("The power policy will suspend the host.", Some("Open the power assistant.")),
        "ED-BKD-001" => ("Backend not installed.", None),
        "ED-BKD-002" => ("Could not determine the backend version.", None),
        "ED-BKD-003" => ("The backend returned an error.", None),
        "ED-BKD-004" => ("The backend does not expose enough events for verification.", None),
        "ED-BKD-005" => ("The backend does not offer this mode or feature on this host.", Some("Use another backend or endpoint; the diagnostics show why.")),
        "ED-BKD-006" => ("The backend does not allow choosing the listening IP address.", Some("Use '*' and restrict sources with the firewall, or choose another backend.")),
        "ED-BKD-007" => ("The backend does not offer NLA: the password is only requested after TLS, on the server's login screen.", Some("EveryDesk clients refuse the connection; use a backend with NLA or Microsoft clients only.")),
        "ED-BKD-008" => ("Feature negotiated between client and server when connecting.", None),
        "ED-PRB-001" => ("An environment probe failed.", None),
        "ED-MTX-001" => ("Invalid compatibility matrix signature.", Some("Reinstall the matrix from the official channel.")),
        "ED-MTX-002" => ("Malformed compatibility matrix.", None),
        "ED-MTX-003" => ("No trusted key configured for the matrix.", None),
        "ED-NET-001" => ("The host did not respond on the network.", Some("Check the connection, the VPN, and whether the host is powered on.")),
        "ED-NET-002" => ("The connection timed out.", Some("Check the network and try again.")),
        "ED-NET-003" => ("Could not resolve the host name.", Some("Check the address or the network's DNS.")),
        "ED-PROTO-001" => ("RDP protocol error.", Some("Update the client or the server and try again.")),
        "ED-PROTO-002" => ("The server refused the security negotiation (NLA).", Some("If the remote computer accepts the account password (without NLA), select “Sign in with the computer account password” in the connection. Otherwise, enable NLA on the server: the client never lowers security on its own.")),
        "ED-ENG-001" => ("Feature not supported by this build's RDP engine.", Some("Use a build with the required engine.")),
        "ED-VLT-001" => ("System credential vault unavailable.", Some("The credential is kept for this session only; check the system keyring.")),
        "ED-ROUTE-001" => ("The route requires an RD Gateway, but the profile has no gateway configured.", Some("Configure the gateway or change the route preference.")),
        "ED-CLI-001" => ("Operation cancelled by the user.", None),
        "ED-CLI-002" => ("Invalid or missing connection profile.", Some("Review the profile.")),
        "ED-CLI-003" => ("Policy does not allow manual certificate pinning.", Some("In the corporate profile, pinning comes from the Control Plane.")),
        "ED-UPD-001" => ("Update manifest has no valid signature from a trusted key.", Some("The update was refused; reinstall from the official channel.")),
        "ED-UPD-002" => ("The offered version is older than the installed one and there is no signed rollback directive.", None),
        "ED-UPD-003" => ("The downloaded package does not match the size or SHA-256 in the signed manifest.", Some("Try again; if it persists, report the distribution channel.")),
        "ED-UPD-004" => ("Document expired or older than the last one accepted (possible replay).", Some("Check the system clock and the update channel.")),
        "ED-UPD-005" => ("The update failed to install; the previous version was kept or restored.", Some("Check the installer log.")),
        "ED-CLI-004" => ("The session will expire soon.", Some("Save your work; when it expires, the session is locked and disconnected.")),
        "ED-CLI-005" => ("Session ended: the access period is over.", Some("Request new access to continue.")),
        "ED-CLI-006" => ("Session ended due to inactivity.", Some("Connect again when you need to.")),
        "ED-CLI-007" => ("View-only mode: keyboard and mouse input are not sent to the host.", None),
        "ED-CLI-008" => ("This input type is blocked by the session policy.", None),
        "ED-SSH-001" => ("The SSH host key changed.", Some("Compare the fingerprint out of band before accepting; in the corporate profile, the new key comes from the Control Plane.")),
        "ED-SSH-002" => ("Unknown SSH host key, and policy does not allow trust on first use.", Some("Pre-pin the host key fingerprint in the profile or through the Control Plane.")),
        "ED-SSH-003" => ("The SSH server rejected the authentication.", Some("Check the user name and the password or key stored in the profile.")),
        "ED-SSH-004" => ("SSH private key invalid or missing from the vault.", Some("Import the key in OpenSSH format; it is stored in the system vault.")),
        "ED-SSH-005" => ("Policy does not allow an SSH terminal for this access.", None),
        "ED-SSH-006" => ("File transfer blocked by policy.", None),
        "ED-SSH-007" => ("File exceeds the policy size limit.", None),
        "ED-SSH-008" => ("Could not read or write the local transfer file.", Some("Check the path, permissions, and disk space.")),
        _ => return None,
    };
    Some(entry)
}

/// Mensagens de validação que a API devolve só em português. Enquanto a API não expõe um código
/// por mensagem, o console traduz pelo texto conhecido e mantém o original quando não reconhece.
pub fn api_message(t: Lang, message: &str) -> Cow<'_, str> {
    if t == Lang::PtBr {
        return Cow::Borrowed(message);
    }
    api_message_en(message).map_or(Cow::Borrowed(message), Cow::Owned)
}

fn api_message_en(message: &str) -> Option<String> {
    let exact = match message {
        "port deve estar entre 1 e 65535" => Some("Port must be between 1 and 65535."),
        "host deve ser um FQDN ou endereço IP" => Some("Host must be an FQDN or an IP address."),
        "cert_sha256 deve ser um SHA-256 em hexadecimal (64 dígitos, com ou sem ':')" => {
            Some("The fingerprint must be a hexadecimal SHA-256 (64 digits, with or without ':').")
        }
        "já existe um gateway com esse nome" => Some("A gateway with this name already exists."),
        "o host ainda não anunciou certificado neste endpoint; informe a impressão a fixar" => {
            Some(
                "The host has not announced a certificate on this endpoint yet; enter the fingerprint to pin.",
            )
        }
        "valid_hours deve estar entre 1 e 8760" => {
            Some("Validity must be between 1 and 8760 hours.")
        }
        "owner_user_id não é um usuário ativo" => {
            Some("The selected owner is not an active user.")
        }
        "dispositivo já revogado" => Some("Device already revoked."),
        "informe ao menos um escopo" => Some("Select at least one scope."),
        "microfone físico do host é recurso P2 e não pode ser concedido" => {
            Some("The host's physical microphone cannot be granted.")
        }
        "valid_until precisa estar no futuro" => Some("The expiry must be in the future."),
        "informe subject_id, ou group_name para grupos" => {
            Some("Choose a user or client device, or enter a group name.")
        }
        "titular ou host inexistente ou inativo" => {
            Some("Subject or host does not exist or is inactive.")
        }
        "um administrador não pode desativar a própria conta" => {
            Some("Administrators cannot disable their own account.")
        }
        "um administrador não pode anonimizar a própria conta" => {
            Some("Administrators cannot anonymize their own account.")
        }
        "usuário já anonimizado" => Some("User already anonymized."),
        "sessão já encerrada ou revogada" => Some("Session already ended or revoked."),
        "nome de política inválido (1 a 100 caracteres)" => {
            Some("Invalid policy name (1 to 100 characters).")
        }
        "informe o nome ao criar uma política" => Some("Enter a name to create a policy."),
        "já existe uma política com esse nome" => Some("A policy with this name already exists."),
        "microfone físico do host é recurso P2 e não está disponível" => {
            Some("The host's physical microphone is not available.")
        }
        "permissão insuficiente" => Some("Insufficient permissions."),
        _ => None,
    };
    if let Some(text) = exact {
        return Some(text.to_owned());
    }
    if let Some(rest) = message.strip_prefix("gateway atribuído a ")
        && let Some(count) =
            rest.strip_suffix(" dispositivo(s); remova as atribuições antes de excluir")
    {
        return Some(format!(
            "Gateway is assigned to {count} device(s); remove the assignments before deleting it."
        ));
    }
    if let Some(rest) = message.strip_prefix("usuário está '")
        && let Some((current, expected)) = rest.split_once("', não '")
    {
        let expected = expected.strip_suffix('\'').unwrap_or(expected);
        return Some(format!("User is '{current}', not '{expected}'."));
    }
    if let Some(rest) = message.strip_suffix(" caracteres, sem caracteres de controle)")
        && let Some((field, max)) = rest.split_once(" inválido (1 a ")
    {
        return Some(format!(
            "Invalid {field} (1 to {max} characters, no control characters)."
        ));
    }
    if let Some(field) = message.strip_prefix('\'').and_then(|rest| {
        rest.strip_suffix("' é invariante de privacidade e não pode ser desativado")
    }) {
        return Some(format!(
            "'{field}' is a privacy invariant and cannot be disabled."
        ));
    }
    if let Some((field, range)) = message
        .strip_prefix('\'')
        .and_then(|rest| rest.split_once("' fora do intervalo "))
    {
        return Some(format!("'{field}' is outside the range {range}."));
    }
    if let Some(version) = message
        .strip_prefix("schema_version ")
        .and_then(|rest| rest.strip_suffix(" não suportado"))
    {
        return Some(format!("schema_version {version} is not supported."));
    }
    if let Some(detail) = message.strip_prefix("política malformada: ") {
        return Some(format!("Malformed policy: {detail}"));
    }
    message
        .strip_prefix("JSON inválido: ")
        .map(|detail| format!("Invalid JSON: {detail}"))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn negotiation_follows_weights_and_order() {
        let cases = [
            ("en-US,en;q=0.9,pt-BR;q=0.8", Some(Lang::En)),
            ("pt-BR,pt;q=0.9,en;q=0.8", Some(Lang::PtBr)),
            ("pt-PT", Some(Lang::PtBr)),
            ("fr-FR,fr;q=0.9,en;q=0.5", Some(Lang::En)),
            ("de, en;q=0.5, pt;q=0.6", Some(Lang::PtBr)),
            ("en;q=0.7, pt;q=0.7", Some(Lang::En)),
            ("EN-gb", Some(Lang::En)),
            ("en;Q=0.2, pt;q=0.1", Some(Lang::En)),
            ("*", Some(Lang::PtBr)),
            ("fr-FR", None),
            ("en;q=0", None),
            ("en;q=abc", None),
            ("", None),
        ];
        for (header, expected) in cases {
            assert_eq!(Lang::negotiate(header), expected, "{header}");
        }
    }

    #[test]
    fn tags_round_trip() {
        for lang in [Lang::PtBr, Lang::En] {
            assert_eq!(Lang::from_tag(lang.tag()), Some(lang));
        }
        assert_eq!(Lang::from_tag("pt"), None);
        assert_eq!(Lang::from_tag("EN"), None);
    }

    fn placeholders(text: &str) -> BTreeSet<&str> {
        text.split('{')
            .skip(1)
            .filter_map(|part| part.split_once('}').map(|(name, _)| name))
            .collect()
    }

    #[test]
    fn catalogs_cover_the_same_keys() {
        let mut keys = BTreeSet::new();
        for (key, pt, en) in CATALOG {
            assert!(keys.insert(*key), "chave repetida: {key}");
            assert!(!pt.trim().is_empty(), "{key} sem texto em português");
            assert!(!en.trim().is_empty(), "{key} sem texto em inglês");
            assert_eq!(
                placeholders(pt),
                placeholders(en),
                "{key}: parâmetros diferentes"
            );
            // Acento em texto inglês denuncia cópia do português esquecida na tradução.
            assert!(
                !en.chars().any(|c| "áàâãéêíóôõúçÁÀÂÃÉÊÍÓÔÕÚÇ".contains(c)),
                "{key} parece não traduzido: {en}"
            );
        }
    }

    #[test]
    fn every_reason_code_has_english_text() {
        for reason in ReasonCode::ALL {
            let entry = reason_en(reason.code());
            let Some((message, fix)) = entry else {
                panic!("{} sem tradução em inglês", reason.code());
            };
            assert_eq!(
                fix.is_some(),
                reason.remediation().is_some(),
                "{}: remediação só em um idioma",
                reason.code()
            );
            assert_ne!(message, reason.message());
        }
        assert_eq!(reason_en("ED-XXX-999"), None);
    }

    #[test]
    fn counts_use_singular_and_plural() {
        assert_eq!(Lang::PtBr.count_sessions(1), "1 sessão");
        assert_eq!(Lang::PtBr.count_sessions(2), "2 sessões");
        assert_eq!(Lang::En.count_sessions(0usize), "0 sessions");
        assert_eq!(Lang::En.count_devices(1), "1 device");
        assert_eq!(Lang::PtBr.count_total(4), "4 no total");
        assert_eq!(
            Lang::PtBr.hosts_summary(1, 1, 2),
            "1 registrado · 1 online · 2 sessões ao vivo"
        );
        assert_eq!(
            Lang::En.hosts_summary(4, 3, 1),
            "4 enrolled · 3 online · 1 live session"
        );
        assert_eq!(
            Lang::PtBr.sessions_split(1, 2),
            "1 privada · 2 compartilhadas"
        );
        assert_eq!(Lang::En.sessions_split(2, 1), "2 private · 1 shared");
    }

    #[test]
    fn privacy_labels_follow_language() {
        let state = PrivacyState::PrivateActive;
        assert_eq!(Lang::PtBr.privacy_state(state), state.label_pt());
        assert_eq!(
            Lang::En.privacy_state(state),
            "Private: physical screen protected"
        );
    }

    #[test]
    fn remediation_is_rebuilt_in_english() {
        let reported = "Texto vindo do agente.";
        assert_eq!(
            Lang::PtBr.remediation(ReasonCode::CertPinMismatch, reported),
            reported
        );
        assert_eq!(
            Lang::En.remediation(ReasonCode::CertPinMismatch, reported),
            "The pinned certificate changed. Compare the fingerprints out of band before pinning again."
        );
    }

    #[test]
    fn api_validation_messages_are_translated() {
        let gateway = crate::api::gateways::GatewayInput {
            name: "Sede".into(),
            host: "nome inválido!".into(),
            port: None,
            transport: None,
            route: None,
            cert_sha256: None,
        };
        let messages = [
            gateway.validate().map(|_| ()).unwrap_err().to_string(),
            crate::api::gateways::parse_fingerprint("zz")
                .unwrap_err()
                .to_string(),
            crate::api::check_text("name", "", 100)
                .unwrap_err()
                .to_string(),
            crate::policy::parse_document(serde_json::json!({"x": 1}))
                .unwrap_err()
                .to_string(),
        ];
        for message in messages {
            assert_eq!(api_message(Lang::PtBr, &message), message.as_str());
            let english = api_message(Lang::En, &message);
            assert_ne!(english, message.as_str(), "sem tradução: {message}");
        }
        assert_eq!(
            api_message(Lang::En, "texto novo da API"),
            "texto novo da API"
        );
        assert_eq!(
            api_message(Lang::En, "usuário está 'disabled', não 'active'"),
            "User is 'disabled', not 'active'."
        );
        assert_eq!(
            api_message(
                Lang::En,
                "'lock_on_disconnect' é invariante de privacidade e não pode ser desativado"
            ),
            "'lock_on_disconnect' is a privacy invariant and cannot be disabled."
        );
    }
}
