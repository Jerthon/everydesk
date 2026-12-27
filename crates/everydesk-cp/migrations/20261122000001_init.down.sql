DROP TRIGGER IF EXISTS events_no_truncate ON events;
DROP TRIGGER IF EXISTS events_append_only ON events;
DROP FUNCTION IF EXISTS everydesk_events_guard();

DROP TABLE IF EXISTS console_login_states;
DROP TABLE IF EXISTS console_sessions;
DROP TABLE IF EXISTS agent_versions;
DROP TABLE IF EXISTS events;
DROP TABLE IF EXISTS session_connections;
DROP TABLE IF EXISTS access_grants;
DROP TABLE IF EXISTS host_endpoints;
DROP TABLE IF EXISTS enrollment_tokens;
DROP TABLE IF EXISTS devices;
DROP TABLE IF EXISTS policy_versions;
DROP TABLE IF EXISTS policies;
DROP TABLE IF EXISTS user_groups;
DROP TABLE IF EXISTS groups;
DROP TABLE IF EXISTS users;
