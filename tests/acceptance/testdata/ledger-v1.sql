-- The ledger of schema version 1, used by the M3 lifecycle test to simulate an
-- installation that was created by an older build. It is the version 1
-- migration of internal/store, plus one device row that must survive the
-- upgrade to the current schema version.
CREATE TABLE IF NOT EXISTS devices (
	id TEXT PRIMARY KEY,
	code TEXT NOT NULL,
	alias TEXT NOT NULL,
	address TEXT NOT NULL,
	port INTEGER NOT NULL,
	username TEXT NOT NULL,
	platform TEXT NOT NULL DEFAULT '',
	adoption TEXT NOT NULL,
	reachability TEXT NOT NULL,
	host_key_algorithm TEXT NOT NULL DEFAULT '',
	host_key_fingerprint TEXT NOT NULL DEFAULT '',
	host_key_confirmed_at TEXT NOT NULL DEFAULT '',
	observed_algorithm TEXT NOT NULL DEFAULT '',
	observed_fingerprint TEXT NOT NULL DEFAULT '',
	observed_at TEXT NOT NULL DEFAULT '',
	key_ref TEXT NOT NULL DEFAULT '',
	public_key TEXT NOT NULL DEFAULT '',
	key_comment TEXT NOT NULL DEFAULT '',
	unsupported_reason TEXT NOT NULL DEFAULT '',
	remote_cleanup_pending INTEGER NOT NULL DEFAULT 0,
	source TEXT NOT NULL DEFAULT 'manual',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	last_seen TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS leads (
	id TEXT PRIMARY KEY,
	hostname TEXT NOT NULL,
	address TEXT NOT NULL,
	port INTEGER NOT NULL,
	service_type TEXT NOT NULL DEFAULT '',
	source TEXT NOT NULL DEFAULT '',
	state TEXT NOT NULL,
	note TEXT NOT NULL DEFAULT '',
	discovered_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS audit_events (
	id TEXT PRIMARY KEY,
	time TEXT NOT NULL,
	client_code TEXT NOT NULL DEFAULT '',
	device_code TEXT NOT NULL DEFAULT '',
	action TEXT NOT NULL DEFAULT '',
	decision TEXT NOT NULL DEFAULT '',
	result_code TEXT NOT NULL DEFAULT '',
	request_id TEXT NOT NULL DEFAULT '',
	policy_version TEXT NOT NULL DEFAULT '',
	duration_ms INTEGER NOT NULL DEFAULT 0,
	note TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS approvals (
	request_id TEXT PRIMARY KEY,
	client TEXT NOT NULL,
	device_id TEXT NOT NULL,
	action TEXT NOT NULL,
	normalized_args TEXT NOT NULL,
	policy_version TEXT NOT NULL,
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL DEFAULT '',
	single_use INTEGER NOT NULL DEFAULT 1,
	decision TEXT NOT NULL,
	decided_at TEXT NOT NULL DEFAULT '',
	consumed_at TEXT NOT NULL DEFAULT '',
	canceled_at TEXT NOT NULL DEFAULT ''
);
INSERT INTO devices (id, code, alias, address, port, username, adoption, reachability, source, created_at, updated_at)
VALUES ('dev-legacy', 'node-legacy', 'legacy', '127.0.0.1', 2222, 'hometower', 'managed', 'offline', 'manual', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
INSERT INTO audit_events (id, time, client_code, device_code, action, decision, result_code, policy_version, note)
VALUES ('aud-legacy', '2026-01-01T00:00:00Z', 'operator', 'node-legacy', 'device_add', 'auto_allowed', 'ok', 'm1-local-1', 'legacy event');
PRAGMA user_version = 1;
