-- A cada conexão o agente recebe as pendências do host, inclusive de sessões já encerradas cuja
-- liberação ainda vale; o índice parcial session_connections_live só cobre as abertas, e sem este
-- cada reconexão varria a tabela de sessões inteira.
CREATE INDEX session_connections_host ON session_connections (host_device_id, started_at);
