package store

import (
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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

func (s *Store) backupLocked() (string, error) {
	source, err := os.Open(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("store: open the ledger for backup: %w", err)
	}
	defer source.Close()

	name := fmt.Sprintf("%s.%s.bak", s.path, s.now().UTC().Format("20060102T150405Z"))
	target, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, ledgerFileMode)
	if err != nil {
		return "", fmt.Errorf("store: create the backup: %w", err)
	}
	if _, err := io.Copy(target, source); err != nil {
		target.Close()
		return "", fmt.Errorf("store: write the backup: %w", err)
	}
	if err := target.Close(); err != nil {
		return "", fmt.Errorf("store: close the backup: %w", err)
	}
	return name, nil
}

// RestoreFrom replaces the ledger with a backup copy and reopens it.
//
// The restored ledger keeps the schema version it had when the backup was
// taken; it is not migrated again, so an operator can inspect the old state.
func (s *Store) RestoreFrom(backup string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.db != nil {
		if err := s.db.Close(); err != nil {
			return fmt.Errorf("store: close before restore: %w", err)
		}
		s.db = nil
	}
	if err := copyFile(backup, s.path); err != nil {
		return err
	}
	db, err := sql.Open("sqlite", s.path)
	if err != nil {
		return fmt.Errorf("store: reopen after restore: %w", err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA busy_timeout = 5000"); err != nil {
		db.Close()
		return fmt.Errorf("store: set busy timeout after restore: %w", err)
	}
	if err := tighten(s.path); err != nil {
		db.Close()
		return err
	}
	s.db = db
	return nil
}

func copyFile(source, target string) error {
	in, err := os.Open(filepath.Clean(source))
	if err != nil {
		return fmt.Errorf("store: open the backup: %w", err)
	}
	defer in.Close()
	out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, ledgerFileMode)
	if err != nil {
		return fmt.Errorf("store: recreate the ledger: %w", err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return fmt.Errorf("store: restore the ledger: %w", err)
	}
	if err := out.Close(); err != nil {
		return fmt.Errorf("store: close the restored ledger: %w", err)
	}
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
