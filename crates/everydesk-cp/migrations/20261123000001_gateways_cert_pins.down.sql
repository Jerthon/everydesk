ALTER TABLE host_endpoints
    DROP COLUMN cert_pinned_by,
    DROP COLUMN cert_pinned_at,
    DROP COLUMN pinned_cert_sha256;
DROP INDEX IF EXISTS devices_gateway;
ALTER TABLE devices DROP COLUMN gateway_id;
DROP TABLE gateways;
