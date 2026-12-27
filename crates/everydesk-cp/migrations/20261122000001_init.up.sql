-- Esquema inicial do Control Plane (SPEC §8.2). Nenhuma tabela guarda senhas, tickets ou conteúdo de sessão.

CREATE TABLE users (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    oidc_issuer text NOT NULL,
    oidc_subject text NOT NULL,
    display_name text,
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'anonymized')),
    mfa_assurance text,
    directory_identity text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (oidc_issuer, oidc_subject)
);

CREATE TABLE groups (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL,
    source text NOT NULL CHECK (source IN ('local', 'oidc', 'ad')),
    UNIQUE (source, name)
);

CREATE TABLE user_groups (
    user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    group_id uuid NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, group_id)
);

CREATE TABLE policies (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL UNIQUE,
    profile text NOT NULL CHECK (profile IN ('personal', 'corporate')),
    document jsonb NOT NULL,
    version integer NOT NULL CHECK (version > 0),
    signed_at timestamptz NOT NULL DEFAULT now(),
    is_default boolean NOT NULL DEFAULT false,
    updated_by uuid REFERENCES users (id) ON DELETE SET NULL
);

-- Garante uma única política padrão sem depender de lógica na aplicação.
CREATE UNIQUE INDEX policies_single_default ON policies (is_default) WHERE is_default;

CREATE TABLE policy_versions (
    policy_id uuid NOT NULL REFERENCES policies (id) ON DELETE CASCADE,
    version integer NOT NULL,
    document jsonb NOT NULL,
    created_by uuid REFERENCES users (id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (policy_id, version)
);

CREATE TABLE devices (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_user_id uuid REFERENCES users (id) ON DELETE SET NULL,
    kind text NOT NULL CHECK (kind IN ('host', 'client')),
    os text NOT NULL,
    os_version text NOT NULL,
    logical_hostname text,
    pubkey bytea NOT NULL CHECK (length(pubkey) = 32),
    pubkey_fingerprint text NOT NULL UNIQUE,
    status text NOT NULL CHECK (status IN ('pending', 'active', 'revoked')),
    agent_version text,
    capabilities jsonb,
    private_existing_status text,
    health text,
    last_seen_at timestamptz,
    policy_id uuid REFERENCES policies (id) ON DELETE SET NULL,
    enrolled_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz
);

CREATE INDEX devices_kind_status ON devices (kind, status);
CREATE INDEX devices_owner ON devices (owner_user_id) WHERE owner_user_id IS NOT NULL;

CREATE TABLE enrollment_tokens (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    -- Só o SHA-256 do token é persistido: o valor em claro aparece uma única vez, na criação.
    token_hash bytea NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    kind text NOT NULL CHECK (kind IN ('host', 'client')),
    owner_user_id uuid REFERENCES users (id) ON DELETE SET NULL,
    created_by uuid REFERENCES users (id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    used_by_device uuid REFERENCES devices (id) ON DELETE SET NULL,
    revoked_at timestamptz
);

CREATE TABLE host_endpoints (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    device_id uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    local_id text NOT NULL,
    backend text NOT NULL,
    address text NOT NULL,
    port integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
    protocol text NOT NULL DEFAULT 'rdp',
    cert_sha256 text,
    allowed_modes text[] NOT NULL,
    realm text,
    audio_out_status text,
    audio_in_status text,
    private_existing_capability text,
    curtain_mechanism text,
    curtain_verified_at timestamptz,
    physical_seat text,
    session_id text,
    virtual_outputs jsonb,
    device_state jsonb,
    enabled boolean NOT NULL DEFAULT true,
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (device_id, local_id)
);

CREATE TABLE access_grants (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    subject_type text NOT NULL CHECK (subject_type IN ('user', 'group', 'device')),
    subject_id uuid NOT NULL,
    host_device_id uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    scopes text[] NOT NULL CHECK (
        cardinality(scopes) > 0
        AND scopes <@ ARRAY['view', 'control', 'file', 'terminal', 'camera', 'audio_out',
                            'microphone_in', 'host_microphone', 'physical_share', 'physical_input']::text[]
    ),
    valid_from timestamptz NOT NULL DEFAULT now(),
    valid_until timestamptz,
    origin text NOT NULL DEFAULT 'admin',
    created_by uuid REFERENCES users (id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz
);

CREATE INDEX access_grants_host ON access_grants (host_device_id) WHERE revoked_at IS NULL;
CREATE INDEX access_grants_subject ON access_grants (subject_type, subject_id) WHERE revoked_at IS NULL;

CREATE TABLE session_connections (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid REFERENCES users (id) ON DELETE SET NULL,
    host_device_id uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    client_device_id uuid REFERENCES devices (id) ON DELETE SET NULL,
    endpoint_id uuid REFERENCES host_endpoints (id) ON DELETE SET NULL,
    grant_id uuid REFERENCES access_grants (id) ON DELETE SET NULL,
    client_kind text NOT NULL CHECK (client_kind IN ('everydesk', 'mstsc', 'windows_app', 'other', 'unknown')),
    started_at timestamptz NOT NULL DEFAULT now(),
    ended_at timestamptz,
    mode text,
    result text NOT NULL CHECK (result IN ('authorized', 'denied', 'reported')),
    deny_reason_code text,
    codec text,
    bytes_in bigint,
    bytes_out bigint,
    end_cause text,
    source_ip inet,
    privacy_state text,
    privacy_transitions jsonb NOT NULL DEFAULT '[]'::jsonb,
    last_reported_at timestamptz,
    grant_valid_until timestamptz,
    revoked_at timestamptz,
    revoked_by uuid REFERENCES users (id) ON DELETE SET NULL,
    revocation_propagation_ms integer
);

CREATE INDEX session_connections_live ON session_connections (host_device_id) WHERE ended_at IS NULL;
CREATE INDEX session_connections_user ON session_connections (user_id, started_at DESC);
CREATE INDEX session_connections_client ON session_connections (client_device_id) WHERE ended_at IS NULL;
CREATE INDEX session_connections_started ON session_connections (started_at);

CREATE TABLE events (
    id bigserial PRIMARY KEY,
    ts timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    actor text NOT NULL,
    type text NOT NULL,
    target text,
    data jsonb NOT NULL DEFAULT '{}'::jsonb,
    source_ip inet
);

CREATE INDEX events_ts ON events (ts);
CREATE INDEX events_actor ON events (actor, id DESC);

CREATE TABLE agent_versions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    version text NOT NULL,
    channel text NOT NULL,
    artifact_sha256 text NOT NULL,
    signature text NOT NULL,
    released_at timestamptz NOT NULL,
    revoked boolean NOT NULL DEFAULT false,
    UNIQUE (version, channel)
);

CREATE TABLE console_sessions (
    id_hash bytea PRIMARY KEY CHECK (length(id_hash) = 32),
    user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    roles text[] NOT NULL,
    mfa boolean NOT NULL,
    csrf_token text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE console_login_states (
    state_hash bytea PRIMARY KEY CHECK (length(state_hash) = 32),
    pkce_verifier text NOT NULL,
    nonce text NOT NULL,
    expires_at timestamptz NOT NULL
);

-- `events` é append-only (SPEC §8.2). Alterar exige ligar `everydesk.retention` na transação (intenção
-- explícita do job) e, quando o papel everydesk_retention existe, ser membro dele: assim o papel da
-- aplicação não contorna a regra só com SET. Sem esse papel, instalações de papel único ficam
-- protegidas apenas contra alterações acidentais.
CREATE FUNCTION everydesk_events_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF coalesce(current_setting('everydesk.retention', true), '') <> 'on' THEN
        RAISE EXCEPTION 'events é append-only; alterações só pelo job de retenção'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'everydesk_retention') THEN
        IF NOT pg_has_role(current_user, 'everydesk_retention', 'MEMBER') THEN
            RAISE EXCEPTION 'events só pode ser alterado pelo papel everydesk_retention'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    END IF;
    IF TG_LEVEL = 'STATEMENT' THEN
        RETURN NULL;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER events_append_only
    BEFORE UPDATE OR DELETE ON events
    FOR EACH ROW EXECUTE FUNCTION everydesk_events_guard();

CREATE TRIGGER events_no_truncate
    BEFORE TRUNCATE ON events
    FOR EACH STATEMENT EXECUTE FUNCTION everydesk_events_guard();

-- Papéis opcionais criados pelo operador antes da migração: o da aplicação perde UPDATE/DELETE em
-- `events`; o de retenção recebe só o necessário para expurgo e truncamento de IP.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'everydesk_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON
            users, groups, user_groups, policies, policy_versions, devices, enrollment_tokens,
            host_endpoints, access_grants, session_connections, agent_versions,
            console_sessions, console_login_states
            TO everydesk_app;
        GRANT SELECT, INSERT ON events TO everydesk_app;
        REVOKE UPDATE, DELETE, TRUNCATE ON events FROM everydesk_app;
        GRANT USAGE, SELECT ON SEQUENCE events_id_seq TO everydesk_app;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'everydesk_retention') THEN
        GRANT SELECT, UPDATE, DELETE ON
            events, session_connections, enrollment_tokens, console_sessions, console_login_states
            TO everydesk_retention;
        GRANT SELECT, UPDATE ON users, devices, access_grants TO everydesk_retention;
        -- DELETE com WHERE também lê a coluna filtrada, o que exige SELECT.
        GRANT SELECT, DELETE ON user_groups TO everydesk_retention;
        GRANT SELECT, INSERT ON events TO everydesk_retention;
        GRANT USAGE, SELECT ON SEQUENCE events_id_seq TO everydesk_retention;
    END IF;
END
$$;
