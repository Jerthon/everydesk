-- Gateways RD distribuídos aos clientes EveryDesk e fixação de certificado por endpoint (SPEC §8.8).
-- Nenhuma coluna guarda credencial de gateway: a identidade do gateway fica no cofre do cliente (SEC-12).

CREATE TABLE gateways (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL UNIQUE,
    host text NOT NULL,
    port integer NOT NULL DEFAULT 443 CHECK (port BETWEEN 1 AND 65535),
    transport text NOT NULL DEFAULT 'auto' CHECK (transport IN ('auto', 'http', 'websocket')),
    route text NOT NULL DEFAULT 'gateway_always' CHECK (route IN ('gateway_always', 'external_only')),
    cert_sha256 text CHECK (cert_sha256 ~ '^[0-9a-f]{64}$'),
    created_by uuid REFERENCES users (id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- RESTRICT: apagar um gateway em uso faria os clientes daqueles hosts tentarem a rota direta.
ALTER TABLE devices ADD COLUMN gateway_id uuid REFERENCES gateways (id) ON DELETE RESTRICT;
CREATE INDEX devices_gateway ON devices (gateway_id) WHERE gateway_id IS NOT NULL;

ALTER TABLE host_endpoints
    ADD COLUMN pinned_cert_sha256 text CHECK (pinned_cert_sha256 ~ '^[0-9a-f]{64}$'),
    ADD COLUMN cert_pinned_at timestamptz,
    ADD COLUMN cert_pinned_by uuid REFERENCES users (id) ON DELETE SET NULL;

-- Endpoints já registrados ficam fixados no último certificado que anunciaram.
UPDATE host_endpoints SET pinned_cert_sha256 = cert_sha256, cert_pinned_at = updated_at
WHERE cert_sha256 ~ '^[0-9a-f]{64}$';

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'everydesk_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON gateways TO everydesk_app;
    END IF;
END
$$;
