package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"github.com/lba0zi/hometower/internal/domain"
)

// Created by the original release code via tests/scripts/check-v012-upgrade.sh.
func TestV012ActualLedger(t *testing.T) {
	dir := os.Getenv("HT_UPGRADE_FIXTURE")
	if dir == "" {
		t.Skip("requires original release fixture")
	}
	// Always upgrade a disposable copy.
	data, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), FileName)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	backups, err := filepath.Glob(path + ".*.bak")
	if err != nil || len(backups) != 1 {
		t.Fatal("migration backup missing")
	}
	if v, err := s.SchemaVersion(); err != nil || v != 10 {
		t.Fatal("schema")
	}
	for _, id := range []string{"linux", "macos", "windows", "android"} {
		d, err := s.Device(id)
		if err != nil || d.Alias != "Synthetic "+id || string(d.OSFamily) != id || (id == "android" && d.Protocol != domain.ProtocolADBTLS) || d.Paused || d.Adoption != "managed" {
			t.Fatalf("device %s: %+v %v", id, d, err)
		}
	}
	for _, id := range []string{"a", "b"} {
		c, err := s.Client(id)
		if err != nil || c.Revoked != (id == "b") || c.AllowDiscoveryRead || c.AllowOnboardingRequest || c.Paused {
			t.Fatal("identity changed")
		}
		g, err := s.Grant(id, "linux")
		if err != nil || len(g.Actions) != 1 || g.Allows(domain.ActionDeviceProfile) != (id == "a") || g.Allows(domain.ActionFileRead) || g.Allows(domain.ActionFileDownload) || g.Allows(domain.ActionConfigUpdate) {
			t.Fatal("grant changed")
		}
	}
	if f, err := s.AllRegisteredFiles(); err != nil || len(f) != 0 {
		t.Fatal("unexpected registrations")
	}
}

func TestV9FileUpgradeRemainsReadOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	buildV8Ledger(t, path)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range migrations {
		if migration.Version == 9 {
			for _, stmt := range migration.Statements {
				if _, err := db.Exec(stmt); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if _, err := db.Exec("PRAGMA user_version = 9"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO registered_files (id,device_id,label,path,created_at,updated_at) VALUES ('file-abcd','dev-1','Home','/fixture/hometower-pilot/display.json','','')"); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	f, err := s.RegisteredFile("dev-1", "file-abcd")
	if err != nil || f.AllowChange || f.Label != "Home" {
		t.Fatal("registration changed or expanded")
	}
}
