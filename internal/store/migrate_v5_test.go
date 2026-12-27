package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/lba0zi/hometower/internal/domain"
)

// buildV4Ledger writes a real schema 4 ledger file holding one device, using
// the shipped migration statements, so the version 5 upgrade runs against a
// file that is exactly what version 4 produced.
func buildV4Ledger(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open raw: %v", err)
	}
	defer db.Close()
	for _, step := range migrations {
		if step.Version > 4 {
			continue
		}
		for _, statement := range step.Statements {
			if _, err := db.Exec(statement); err != nil {
				t.Fatalf("v%d statement: %v", step.Version, err)
			}
		}
	}
	if _, err := db.Exec("PRAGMA user_version = 4"); err != nil {
		t.Fatalf("set the version: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO devices
		(id, code, alias, address, port, username, adoption, reachability, source, created_at, updated_at)
		VALUES ('dev-legacy','node-legacy','legacy','127.0.0.1',2222,'hometower','managed','offline','manual',
		        '2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("seed the device: %v", err)
	}
}

func TestSchemaV5UpgradesAVersion4LedgerAndKeepsTheDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	buildV4Ledger(t, path)

	ledger, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer ledger.Close()

	version, err := ledger.SchemaVersion()
	if err != nil {
		t.Fatalf("version: %v", err)
	}
	if version != SchemaVersion || SchemaVersion != 11 {
		t.Fatalf("expected schema %d (11), got %d", SchemaVersion, version)
	}

	backups, err := ledger.Backups()
	if err != nil {
		t.Fatalf("backups: %v", err)
	}
	if len(backups) != 1 {
		t.Fatalf("the upgrade must leave exactly one backup, got %d", len(backups))
	}
	info, err := os.Stat(backups[0])
	if err != nil {
		t.Fatalf("stat backup: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("the backup must stay 0600, got %v", info.Mode().Perm())
	}

	device, err := ledger.Device("dev-legacy")
	if err != nil {
		t.Fatalf("the device must survive the upgrade: %v", err)
	}
	if device.OSFamily != domain.OSFamilyLinux {
		t.Fatalf("a pre-existing device must default to linux, got %q", device.OSFamily)
	}
	if device.Protocol != domain.ProtocolSSH {
		t.Fatalf("a pre-existing device must default to ssh, got %q", device.Protocol)
	}
	if device.Alias != "legacy" || device.Port != 2222 {
		t.Fatalf("the old data must be preserved, got %+v", device)
	}
}

func TestSaveDevicePersistsTheOSFamilyAndTheProtocol(t *testing.T) {
	ledger := openTemp(t)
	defer ledger.Close()

	device := sampleDevice()
	device.OSFamily = domain.OSFamilyMacOS
	device.Protocol = domain.ProtocolSSH
	if err := ledger.SaveDevice(device); err != nil {
		t.Fatalf("save: %v", err)
	}
	stored, err := ledger.Device(device.ID)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if stored.OSFamily != domain.OSFamilyMacOS || stored.Protocol != domain.ProtocolSSH {
		t.Fatalf("the family and the protocol must round trip, got %+v", stored)
	}

	// A device that never stated a family is a Linux SSH device, so an older
	// record can never become an unknown one.
	blank := sampleDevice()
	blank.ID = "dev-2"
	if err := ledger.SaveDevice(blank); err != nil {
		t.Fatalf("save blank: %v", err)
	}
	storedBlank, err := ledger.Device("dev-2")
	if err != nil {
		t.Fatalf("read blank: %v", err)
	}
	if storedBlank.OSFamily != domain.OSFamilyLinux || storedBlank.Protocol != domain.ProtocolSSH {
		t.Fatalf("an unset family must persist as linux/ssh, got %+v", storedBlank)
	}
}
