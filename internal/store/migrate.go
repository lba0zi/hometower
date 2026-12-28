package store

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
)

type migration struct {
	Version    int
	Statements []string
}

// migrations is the ordered, versioned schema history. A statement is never
// edited once it has shipped: a change is a new version.
var migrations = []migration{
	{
		Version: 1,
		Statements: []string{
			`CREATE TABLE IF NOT EXISTS devices (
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
			)`,
			`CREATE TABLE IF NOT EXISTS leads (
				id TEXT PRIMARY KEY,
				hostname TEXT NOT NULL,
				address TEXT NOT NULL,
				port INTEGER NOT NULL,
				service_type TEXT NOT NULL DEFAULT '',
				source TEXT NOT NULL DEFAULT '',
				state TEXT NOT NULL,
				note TEXT NOT NULL DEFAULT '',
				discovered_at TEXT NOT NULL DEFAULT ''
			)`,
			`CREATE TABLE IF NOT EXISTS audit_events (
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
			)`,
			`CREATE TABLE IF NOT EXISTS approvals (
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
			)`,
		},
	},
	{
		Version: 2,
		Statements: []string{
			"ALTER TABLE devices ADD COLUMN cleanup_note TEXT NOT NULL DEFAULT ''",
			"CREATE INDEX IF NOT EXISTS idx_devices_adoption ON devices(adoption)",
			"CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_events(time)",
		},
	},
	{
		Version: 3,
		Statements: []string{
			"ALTER TABLE devices ADD COLUMN cleanup_verification TEXT NOT NULL DEFAULT ''",
		},
	},
	{
		Version: 4,
		Statements: []string{
			// A client credential. Only the SHA-256 hash of a high entropy
			// local token is ever stored: the plaintext token exists once, in
			// the response that created the client.
			`CREATE TABLE IF NOT EXISTS clients (
				id TEXT PRIMARY KEY,
				code TEXT NOT NULL,
				display_name TEXT NOT NULL DEFAULT '',
				token_hash TEXT NOT NULL,
				revoked INTEGER NOT NULL DEFAULT 0,
				created_at TEXT NOT NULL,
				revoked_at TEXT NOT NULL DEFAULT ''
			)`,
			`CREATE UNIQUE INDEX IF NOT EXISTS idx_clients_token_hash ON clients(token_hash)`,
			// One authorization record per (client, device).
			`CREATE TABLE IF NOT EXISTS grants (
				client_id TEXT NOT NULL,
				device_id TEXT NOT NULL,
				actions TEXT NOT NULL DEFAULT '[]',
				revoked INTEGER NOT NULL DEFAULT 0,
				policy_version TEXT NOT NULL DEFAULT '',
				updated_at TEXT NOT NULL,
				PRIMARY KEY (client_id, device_id)
			)`,
			// The preset inspection whitelist of one managed device.
			`CREATE TABLE IF NOT EXISTS device_policies (
				device_id TEXT PRIMARY KEY,
				allowed_mounts TEXT NOT NULL DEFAULT '[]',
				allowed_services TEXT NOT NULL DEFAULT '[]',
				updated_at TEXT NOT NULL
			)`,
			// The single row holding the monotonic local policy counter. Every
			// grant change, whitelist change or revocation bumps it, so an
			// approval created under an older policy can never authorize a
			// call.
			`CREATE TABLE IF NOT EXISTS policy_state (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				counter INTEGER NOT NULL,
				updated_at TEXT NOT NULL
			)`,
			`INSERT OR IGNORE INTO policy_state (id, counter, updated_at) VALUES (1, 1, '')`,
			// A tiny scratch table used to prove, before any tool call runs,
			// that an audit record can really be written right now.
			`CREATE TABLE IF NOT EXISTS audit_probe (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				at TEXT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_grants_client ON grants(client_id)`,
		},
	},
	{
		Version: 5,
		Statements: []string{
			// The operating system family of a managed device. It decides
			// which fixed read-only command an inspection runs. Every device
			// that existed before this version is a Linux device.
			"ALTER TABLE devices ADD COLUMN os_family TEXT NOT NULL DEFAULT 'linux'",
			// The transport used to reach the device. Every device that
			// existed before this version is reached over SSH.
			"ALTER TABLE devices ADD COLUMN protocol TEXT NOT NULL DEFAULT 'ssh'",
		},
	},
	{
		Version: 6,
		Statements: []string{
			// Enriched discovery lead fields. Older leads simply keep the
			// empty defaults and remain fully readable.
			"ALTER TABLE leads ADD COLUMN device_name TEXT NOT NULL DEFAULT ''",
			"ALTER TABLE leads ADD COLUMN vendor TEXT NOT NULL DEFAULT ''",
			"ALTER TABLE leads ADD COLUMN mac_prefix TEXT NOT NULL DEFAULT ''",
			"ALTER TABLE leads ADD COLUMN device_kind TEXT NOT NULL DEFAULT ''",
			"ALTER TABLE leads ADD COLUMN os_hint TEXT NOT NULL DEFAULT ''",
			"ALTER TABLE leads ADD COLUMN protocol_hint TEXT NOT NULL DEFAULT ''",
			"ALTER TABLE leads ADD COLUMN services TEXT NOT NULL DEFAULT '[]'",
			"ALTER TABLE leads ADD COLUMN sources TEXT NOT NULL DEFAULT '[]'",
		},
	},
	{
		Version: 7,
		Statements: []string{
			// Per client opt-in onboarding co-pilot permissions. Both default
			// to off so existing clients keep exactly the four original tools.
			"ALTER TABLE clients ADD COLUMN allow_discovery_read INTEGER NOT NULL DEFAULT 0",
			"ALTER TABLE clients ADD COLUMN allow_onboarding_request INTEGER NOT NULL DEFAULT 0",
			// Pending agent onboarding proposals. A proposal is never a
			// registration or an authorization; only an explicit operator
			// decision on the local console can turn it into a device.
			`CREATE TABLE IF NOT EXISTS onboarding_proposals (
				id TEXT PRIMARY KEY,
				client_id TEXT NOT NULL,
				client_name TEXT NOT NULL DEFAULT '',
				lead_id TEXT NOT NULL,
				lead_ref TEXT NOT NULL,
				device_name TEXT NOT NULL DEFAULT '',
				vendor TEXT NOT NULL DEFAULT '',
				device_kind TEXT NOT NULL DEFAULT '',
				os_hint TEXT NOT NULL DEFAULT '',
				protocol_hint TEXT NOT NULL DEFAULT '',
				port INTEGER NOT NULL DEFAULT 0,
				suggested_alias TEXT NOT NULL DEFAULT '',
				suggested_username TEXT NOT NULL DEFAULT '',
				note TEXT NOT NULL DEFAULT '',
				status TEXT NOT NULL,
				device_id TEXT NOT NULL DEFAULT '',
				created_at TEXT NOT NULL,
				expires_at TEXT NOT NULL DEFAULT '',
				decided_at TEXT NOT NULL DEFAULT ''
			)`,
			"CREATE INDEX IF NOT EXISTS idx_proposals_status ON onboarding_proposals(status)",
			"CREATE INDEX IF NOT EXISTS idx_proposals_client ON onboarding_proposals(client_id)",
			"CREATE INDEX IF NOT EXISTS idx_proposals_lead ON onboarding_proposals(lead_id)",
		},
	},
	{
		Version: 8,
		Statements: []string{
			// Operator display metadata and temporary pause on a device.
			"ALTER TABLE devices ADD COLUMN group_name TEXT NOT NULL DEFAULT ''",
			"ALTER TABLE devices ADD COLUMN paused INTEGER NOT NULL DEFAULT 0",
			"ALTER TABLE devices ADD COLUMN paused_at TEXT NOT NULL DEFAULT ''",
			"ALTER TABLE devices ADD COLUMN last_failure TEXT NOT NULL DEFAULT ''",
			// Operator corrections and recognition evidence on discovery leads.
			"ALTER TABLE leads ADD COLUMN alias TEXT NOT NULL DEFAULT ''",
			"ALTER TABLE leads ADD COLUMN group_name TEXT NOT NULL DEFAULT ''",
			"ALTER TABLE leads ADD COLUMN kind_override TEXT NOT NULL DEFAULT ''",
			"ALTER TABLE leads ADD COLUMN os_override TEXT NOT NULL DEFAULT ''",
			"ALTER TABLE leads ADD COLUMN evidence TEXT NOT NULL DEFAULT '[]'",
			"ALTER TABLE leads ADD COLUMN last_discovered_at TEXT NOT NULL DEFAULT ''",
			// Revocation time of a grant so the device detail can show it.
			"ALTER TABLE grants ADD COLUMN revoked_at TEXT NOT NULL DEFAULT ''",
		},
	},
	{
		Version: 9,
		Statements: []string{
			// M2 client pause state and the finite local registry of read-only
			// ordinary text files. Paths exist only in the local ledger and are
			// never projected to the agent channel or into audit records.
			"ALTER TABLE clients ADD COLUMN paused INTEGER NOT NULL DEFAULT 0",
			"ALTER TABLE clients ADD COLUMN paused_at TEXT NOT NULL DEFAULT ''",
			`CREATE TABLE IF NOT EXISTS registered_files (
				id TEXT PRIMARY KEY,
				device_id TEXT NOT NULL,
				label TEXT NOT NULL DEFAULT '',
				path TEXT NOT NULL,
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL
			)`,
			"CREATE UNIQUE INDEX IF NOT EXISTS idx_registered_files_device_path ON registered_files(device_id, path)",
			"CREATE INDEX IF NOT EXISTS idx_registered_files_device ON registered_files(device_id)",
		},
	},
	{
		Version: 10,
		Statements: []string{
			// M3 configuration change pilot: explicit per-file owner opt-in
			// (off by default, old files stay read-only), and one durable row
			// per change request. File bodies are kept in owner-only blobs,
			// never in this table or audit events.
			"ALTER TABLE registered_files ADD COLUMN allow_change INTEGER NOT NULL DEFAULT 0",
			`CREATE TABLE IF NOT EXISTS change_requests (
				request_id TEXT PRIMARY KEY,
				kind TEXT NOT NULL,
				requester_kind TEXT NOT NULL DEFAULT 'client',
				client_id TEXT NOT NULL DEFAULT '',
				client_code TEXT NOT NULL DEFAULT '',
				device_id TEXT NOT NULL,
				device_code TEXT NOT NULL DEFAULT '',
				file_ref TEXT NOT NULL,
				file_label TEXT NOT NULL DEFAULT '',
				base_sha256 TEXT NOT NULL,
				base_size INTEGER NOT NULL DEFAULT 0,
				new_sha256 TEXT NOT NULL,
				new_size INTEGER NOT NULL DEFAULT 0,
				policy_version TEXT NOT NULL,
				restore_of TEXT NOT NULL DEFAULT '',
				status TEXT NOT NULL,
				result_code TEXT NOT NULL DEFAULT '',
				outcome TEXT NOT NULL DEFAULT '',
				message TEXT NOT NULL DEFAULT '',
				file_written INTEGER NOT NULL DEFAULT 0,
				read_back_verified INTEGER NOT NULL DEFAULT 0,
				service_effect TEXT NOT NULL DEFAULT '',
				binding TEXT NOT NULL,expires_at TEXT NOT NULL,
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL,
				applied_at TEXT NOT NULL DEFAULT ''
			)`,
			"CREATE INDEX IF NOT EXISTS idx_change_requests_device ON change_requests(device_id)",
			"CREATE INDEX IF NOT EXISTS idx_change_requests_client ON change_requests(client_id)",
			"CREATE INDEX IF NOT EXISTS idx_change_requests_status ON change_requests(status)",
		},
	},
	{
		Version: 11,
		Statements: []string{
			// Never infer a privileged key location for an existing device.
			"ALTER TABLE devices ADD COLUMN ssh_profile TEXT NOT NULL DEFAULT '' CHECK (ssh_profile IN ('', 'openwrt'))",
		},
	},
	{
		Version: 12,
		Statements: []string{
			// Presence only. Secrets and their encodings never enter the ledger.
			`CREATE TABLE IF NOT EXISTS root_password_state (
				device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE RESTRICT,
				state TEXT NOT NULL CHECK (state IN ('saved','cleanup'))
			)`,
		},
	},
	{
		Version: 13,
		Statements: []string{
			// Legacy grants retain their original approval requirements.
			`ALTER TABLE grants ADD COLUMN access_rules TEXT NOT NULL DEFAULT '[]'`,
		},
	},
	{
		Version: 14,
		Statements: []string{
			`CREATE TABLE inspections (
				device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
				revision TEXT NOT NULL, schedule TEXT NOT NULL
			)`,
			// A new endpoint, pin or credential never inherits an opt-in.
			`CREATE TRIGGER reset_inspection AFTER UPDATE ON devices WHEN
				NEW.adoption != 'managed' OR OLD.address != NEW.address OR OLD.port != NEW.port OR
				OLD.username != NEW.username OR OLD.key_ref != NEW.key_ref OR OLD.public_key != NEW.public_key OR
				OLD.host_key_fingerprint != NEW.host_key_fingerprint OR OLD.host_key_algorithm != NEW.host_key_algorithm OR
				OLD.os_family != NEW.os_family OR OLD.protocol != NEW.protocol OR OLD.ssh_profile != NEW.ssh_profile
				BEGIN DELETE FROM inspections WHERE device_id=OLD.id; END`,
			`CREATE TRIGGER delete_inspection AFTER DELETE ON devices
				BEGIN DELETE FROM inspections WHERE device_id=OLD.id; END`,
		},
	},
	{Version: 15, Statements: []string{
		`CREATE TABLE resource_history(device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 metric TEXT NOT NULL, minute INTEGER NOT NULL, sampled INTEGER NOT NULL,
 value REAL NOT NULL, low REAL NOT NULL, high REAL NOT NULL, total REAL NOT NULL, n INTEGER NOT NULL,
 PRIMARY KEY(device_id,metric,minute)) WITHOUT ROWID`,
		`CREATE INDEX resource_expiry ON resource_history(minute)`,
		`CREATE TRIGGER reset_resources AFTER UPDATE ON devices WHEN
				NEW.adoption != 'managed' OR OLD.address != NEW.address OR OLD.port != NEW.port OR
				OLD.username != NEW.username OR OLD.key_ref != NEW.key_ref OR OLD.public_key != NEW.public_key OR
				OLD.host_key_fingerprint != NEW.host_key_fingerprint OR OLD.host_key_algorithm != NEW.host_key_algorithm OR
				OLD.os_family != NEW.os_family OR OLD.protocol != NEW.protocol OR OLD.ssh_profile != NEW.ssh_profile
				BEGIN DELETE FROM resource_history WHERE device_id=OLD.id; END`,
		`CREATE TRIGGER delete_resources AFTER DELETE ON devices BEGIN DELETE FROM resource_history WHERE device_id=OLD.id; END`,
		`CREATE TRIGGER reset_volumes AFTER UPDATE OF allowed_mounts ON device_policies WHEN OLD.allowed_mounts != NEW.allowed_mounts
 BEGIN DELETE FROM resource_history WHERE device_id=OLD.device_id AND metric LIKE 'disk:%'; END`,
		`CREATE TRIGGER delete_volumes AFTER DELETE ON device_policies BEGIN DELETE FROM resource_history WHERE device_id=OLD.device_id AND metric LIKE 'disk:%'; END`,
	}},
}

// SchemaVersion returns the version currently recorded in the ledger file.
func (s *Store) SchemaVersion() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.schemaVersionLocked()
}

func (s *Store) schemaVersionLocked() (int, error) {
	if s.db == nil {
		return 0, errors.New("store: the ledger is closed")
	}
	var version int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return 0, fmt.Errorf("store: read the schema version: %w", err)
	}
	return version, nil
}

func (s *Store) migrate() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	version, err := s.schemaVersionLocked()
	if err != nil {
		return err
	}
	if version > SchemaVersion {
		return fmt.Errorf("store: the ledger is at schema version %d, this build understands %d", version, SchemaVersion)
	}
	if version == SchemaVersion {
		return nil
	}
	if version > 0 {
		// An upgrade of an existing ledger always leaves a restorable copy.
		if _, err := s.backupLocked(); err != nil {
			return fmt.Errorf("store: refusing to migrate without a backup: %w", err)
		}
	}
	for _, step := range migrations {
		if step.Version <= version {
			continue
		}
		tx, err := s.db.Begin()
		if err != nil {
			return fmt.Errorf("store: begin migration %d: %w", step.Version, err)
		}
		for _, statement := range step.Statements {
			if _, err := tx.Exec(statement); err != nil {
				tx.Rollback()
				return fmt.Errorf("store: migration %d failed: %w", step.Version, err)
			}
		}
		if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", step.Version)); err != nil {
			tx.Rollback()
			return fmt.Errorf("store: record migration %d: %w", step.Version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("store: commit migration %d: %w", step.Version, err)
		}
	}
	return nil
}

// Backup copies the ledger file to a timestamped sibling and returns its path.
// A ledger that does not exist yet has nothing to back up.
func (s *Store) Backup() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.backupLocked()
}

var uniqueFileCounter atomic.Uint64

// uniqueFileSuffix returns a process-unique suffix for a private temporary or
// backup file. It does not depend on the store clock, so two backups taken in
// the same second never share a name.
func uniqueFileSuffix() string {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return fmt.Sprintf("%d-%d", uniqueFileCounter.Add(1), time.Now().UnixNano())
	}
	return fmt.Sprintf("%d-%d-%s", uniqueFileCounter.Add(1), time.Now().UnixNano(), hex.EncodeToString(buf[:]))
}

func (s *Store) backupLocked() (string, error) {
	source, err := os.Open(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("store: open the ledger for backup: %w", err)
	}
	defer source.Close()

	dir := filepath.Dir(s.path)
	base := filepath.Base(s.path)
	var (
		tmpName string
		target  *os.File
	)
	for attempt := 0; attempt < 8; attempt++ {
		tmpName = filepath.Join(dir, fmt.Sprintf(".%s.backup.%s.tmp", base, uniqueFileSuffix()))
		target, err = os.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, ledgerFileMode)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("store: create the backup: %w", err)
		}
		break
	}
	if target == nil {
		return "", errors.New("store: could not create a unique backup temporary file")
	}
	cleanup := func() {
		_ = target.Close()
		_ = os.Remove(tmpName)
	}
	// The backup holds the same sensitive ledger bytes, so owner-only
	// permissions / the protected owner+SYSTEM DACL are applied before any
	// byte is written.
	if err := ensurePrivateFile(tmpName); err != nil {
		cleanup()
		return "", err
	}
	if _, err := io.Copy(target, source); err != nil {
		cleanup()
		return "", fmt.Errorf("store: write the backup: %w", err)
	}
	if err := target.Sync(); err != nil {
		cleanup()
		return "", fmt.Errorf("store: sync the backup: %w", err)
	}
	if err := target.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", fmt.Errorf("store: close the backup: %w", err)
	}

	now := s.now().UTC()
	name := fmt.Sprintf("%s.%s-%s.bak", s.path, now.Format("20060102T150405Z"), uniqueFileSuffix())
	if err := os.Rename(tmpName, name); err != nil {
		_ = os.Remove(tmpName)
		return "", fmt.Errorf("store: move the backup into place: %w", err)
	}
	return name, nil
}

// openSQLiteForStore opens a ledger file with the single-connection settings
// the store expects.
func openSQLiteForStore(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA busy_timeout = 5000"); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// verifySQLiteFile checks that a copied backup is a complete SQLite database
// whose integrity check passes before it may replace the live ledger.
func verifySQLiteFile(path string) error {
	raw, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("store: verify the backup copy: %w", err)
	}
	header := make([]byte, 16)
	_, readErr := io.ReadFull(raw, header)
	_ = raw.Close()
	if readErr != nil {
		return fmt.Errorf("store: the backup is empty or truncated, refusing to restore it")
	}
	if !bytes.Equal(header, []byte("SQLite format 3\x00")) {
		return fmt.Errorf("store: the backup is not a SQLite database, refusing to restore it")
	}
	db, err := openSQLiteForStore(path)
	if err != nil {
		return fmt.Errorf("store: open the backup copy for verification: %w", err)
	}
	defer db.Close()
	var result string
	if err := db.QueryRow("PRAGMA integrity_check").Scan(&result); err != nil {
		return fmt.Errorf("store: verify the backup integrity: %w", err)
	}
	if result != "ok" {
		return fmt.Errorf("store: the backup failed its integrity check: %s", result)
	}
	return nil
}

// RestoreFrom replaces the ledger with a backup copy and reopens it.
//
// The restore copies into a unique private temporary file in the destination
// directory, applies owner-only permissions / the protected DACL, syncs and
// verifies the copy, and only then atomically renames it over the live
// ledger. The destination is never truncated upfront: a corrupt, unreadable
// or failing backup leaves the original database byte for byte intact.
//
// The restored ledger keeps the schema version it had when the backup was
// taken; it is not migrated again, so an operator can inspect the old state.
func (s *Store) RestoreFrom(backup string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	source, err := os.Open(filepath.Clean(backup))
	if err != nil {
		return fmt.Errorf("store: open the backup: %w", err)
	}
	defer source.Close()
	info, err := source.Stat()
	if err != nil {
		return fmt.Errorf("store: inspect the backup: %w", err)
	}
	if info.IsDir() {
		return fmt.Errorf("store: the backup path is a directory, refusing to restore it")
	}

	dir := filepath.Dir(s.path)
	base := filepath.Base(s.path)
	var (
		tmpName string
		out     *os.File
	)
	for attempt := 0; attempt < 8; attempt++ {
		tmpName = filepath.Join(dir, fmt.Sprintf(".%s.restore.%s.tmp", base, uniqueFileSuffix()))
		out, err = os.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, ledgerFileMode)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("store: create the restore temporary file: %w", err)
		}
		break
	}
	if out == nil {
		return errors.New("store: could not create a unique restore temporary file")
	}
	cleanup := func() {
		_ = out.Close()
		_ = os.Remove(tmpName)
	}
	if err := ensurePrivateFile(tmpName); err != nil {
		cleanup()
		return err
	}
	if _, err := io.Copy(out, source); err != nil {
		cleanup()
		return fmt.Errorf("store: copy the backup: %w", err)
	}
	if err := out.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("store: sync the restored ledger: %w", err)
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("store: close the restored ledger: %w", err)
	}
	if err := ensurePrivateFile(tmpName); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := verifySQLiteFile(tmpName); err != nil {
		_ = os.Remove(tmpName)
		return err
	}

	if s.db != nil {
		if err := s.db.Close(); err != nil {
			_ = os.Remove(tmpName)
			return fmt.Errorf("store: close before restore: %w", err)
		}
		s.db = nil
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		_ = os.Remove(tmpName)
		if db, reopenErr := openSQLiteForStore(s.path); reopenErr == nil {
			s.db = db
		}
		return fmt.Errorf("store: replace the ledger with the backup: %w", err)
	}
	if err := ensurePrivateFile(s.path); err != nil {
		if db, reopenErr := openSQLiteForStore(s.path); reopenErr == nil {
			s.db = db
		}
		return err
	}
	db, err := openSQLiteForStore(s.path)
	if err != nil {
		return fmt.Errorf("store: reopen after restore: %w", err)
	}
	s.db = db
	return nil
}

// LedgerBytes returns the raw bytes of the ledger file. It exists so a test
// can assert that no private key material is stored.
func (s *Store) LedgerBytes() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := os.ReadFile(s.path)
	if err != nil {
		return nil, fmt.Errorf("store: read the ledger file: %w", err)
	}
	return data, nil
}

// Now returns the clock the ledger uses.
func (s *Store) Now() time.Time { return s.now().UTC() }
