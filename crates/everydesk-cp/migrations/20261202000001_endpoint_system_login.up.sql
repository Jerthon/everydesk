-- Endpoint KRdp em que o titular entra com a senha da conta (SystemUserEnabled) só negocia TLS, sem NLA.
-- O cliente EveryDesk só aceita TLS quando sabe disso; no fluxo do CP, quem sabe é o host (SPEC §8.8).
ALTER TABLE host_endpoints ADD COLUMN system_login boolean NOT NULL DEFAULT false;
