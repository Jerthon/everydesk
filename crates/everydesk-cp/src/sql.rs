//! Fragmentos SQL compartilhados. São macros para que as consultas sejam montadas com `concat!`
//! e continuem `&'static str`: nenhum texto entra no SQL em tempo de execução, só via bind.

/// Grant vigente que alcança o usuário (direto, grupo local ou grupo OIDC do token) ou o
/// dispositivo cliente. Parâmetros: `$1` host, `$2` usuário, `$3` grupos do token, `$4` dispositivo.
macro_rules! grant_match_sql {
    () => {
        "g.host_device_id = $1 \
         AND g.revoked_at IS NULL AND g.valid_from <= now() \
         AND (g.valid_until IS NULL OR g.valid_until > now()) \
         AND ( (g.subject_type = 'user' AND g.subject_id = $2) \
            OR (g.subject_type = 'device' AND g.subject_id = $4) \
            OR (g.subject_type = 'group' AND g.subject_id IN ( \
                   SELECT ug.group_id FROM user_groups ug WHERE ug.user_id = $2 \
                   UNION SELECT gr.id FROM groups gr WHERE gr.source = 'oidc' AND gr.name = ANY($3))) )"
    };
}

/// Sessão ao vivo: não encerrada e já reportada pelo agente, ou autorizada há menos de 5 min
/// (validade do token de conexão).
macro_rules! live_session_sql {
    () => {
        "s.ended_at IS NULL \
         AND (s.last_reported_at IS NOT NULL OR s.started_at > now() - interval '5 minutes')"
    };
}

/// Sessão que uma revogação ainda precisa alcançar: aberta, ou já encerrada com a liberação
/// dinâmica vigente, porque o agente mantém o IP do cliente liberado no firewall até `valid_until`
/// e o cliente poderia reconectar nesse intervalo.
macro_rules! revocable_session_sql {
    () => {
        "s.revoked_at IS NULL AND (s.ended_at IS NULL OR s.grant_valid_until > now())"
    };
}

macro_rules! session_columns_sql {
    () => {
        "s.id, s.user_id, s.host_device_id, s.client_device_id, s.endpoint_id, s.client_kind, s.mode, \
         s.result, s.deny_reason_code, s.started_at, s.ended_at, s.end_cause, s.privacy_state, \
         s.revoked_at, s.revocation_propagation_ms"
    };
}

macro_rules! policy_columns_sql {
    () => {
        "id, name, profile, document, version, signed_at, is_default"
    };
}

macro_rules! endpoint_columns_sql {
    () => {
        "id, local_id, backend, address, port, protocol, cert_sha256, pinned_cert_sha256, \
         allowed_modes, realm, audio_out_status, audio_in_status, private_existing_capability, \
         curtain_mechanism, curtain_verified_at, enabled"
    };
}

/// Agrega as linhas de uma subconsulta num array JSON (vazio quando não há linhas).
macro_rules! jsonb_rows_sql {
    ($query:literal) => {
        concat!(
            "SELECT coalesce(jsonb_agg(to_jsonb(t)), '[]'::jsonb) FROM (",
            $query,
            ") t"
        )
    };
}
