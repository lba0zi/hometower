package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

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
	defer func() {
		if s != nil {
			s.Close()
		}
	}()
	backups, err := filepath.Glob(path + ".*.bak")
	if err != nil || len(backups) != 1 {
		t.Fatal("migration backup missing")
	}
	if v, err := s.SchemaVersion(); err != nil || v != 15 {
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
	if dst := os.Getenv("HT_ROLLBACK_DIR"); dst != "" {
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		s = nil
		for name, source := range map[string]string{"backup": backups[0], "upgraded": path} {
			b, err := os.ReadFile(source)
			if err != nil {
				t.Fatal(err)
			}
			out, err := os.OpenFile(filepath.Join(dst, name, FileName), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = out.Write(b); err != nil {
				t.Fatal(err)
			}
			if err = out.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestV13InspectionUpgrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range migrations {
		if migration.Version > 13 {
			break
		}
		for _, stmt := range migration.Statements {
			if _, err := db.Exec(stmt); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, stmt := range []string{
		`INSERT INTO devices (id,code,alias,address,port,username,adoption,reachability,source,created_at,updated_at,key_ref,os_family)
		VALUES ('fixture','dev','Fixture','node.example',22,'user','managed','online','manual','','','device-ref','linux')`,
		`INSERT INTO clients (id,code,token_hash,created_at) VALUES ('synthetic','test','fixture','')`,
		`INSERT INTO grants (client_id,device_id,actions,access_rules,updated_at) VALUES
		('synthetic','fixture','["service_health"]','[{"action":"service_health","service":"agent","mode":"permanent"}]','')`,
		`PRAGMA user_version=13`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if d, err := s.Device("fixture"); err != nil || d.KeyRef != "device-ref" {
		t.Fatal("credential reference changed", err)
	}
	if g, err := s.Grant("synthetic", "fixture"); err != nil ||
		g.ReadMode(domain.ActionServiceHealth, "agent", time.Now()) != domain.AccessPermanent ||
		g.ReadMode(domain.ActionServiceHealth, "other", time.Now()) != domain.AccessAsk {
		t.Fatal("service grants changed", err)
	}
	if v, err := s.Inspection("fixture"); err != nil || v.Settings.Mode != "manual" || v.Revision != "" {
		t.Fatal("upgrade scheduled a device", err)
	}
	if rows, err := s.ScheduledInspections(); err != nil || len(rows) > 0 {
		t.Fatal("upgrade must not start a schedule", err)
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

// The router layout is never inferred, including for pre-existing root
// devices with names that look like firmware. A reopened ledger must keep
// an explicit choice, the binding, and the paused state.
func TestV10OpenWrtProfileUpgrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range migrations {
		if step.Version > 10 {
			break
		}
		for _, stmt := range step.Statements {
			if _, err = db.Exec(stmt); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err = db.Exec(`INSERT INTO devices (id,code,alias,address,port,username,adoption,reachability,source,created_at,updated_at,paused,host_key_fingerprint)
 VALUES('old','old-id','iStoreOS','router.example',22,'root','managed','online','manual','','',1,'fixture')`); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("PRAGMA user_version = 10"); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	d, err := store.Device("old")
	if err != nil || d.SSHProfile != "" || !d.Paused || d.HostKeyFingerprint != "fixture" {
		t.Fatal("legacy entry changed", err)
	}
	d.ID, d.Code, d.SSHProfile = "new", "new-id", domain.SSHProfileOpenWrt
	if err = store.SaveDevice(d); err != nil {
		t.Fatal(err)
	}
	if err = store.Close(); err != nil {
		t.Fatal(err)
	}
	fresh, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	for _, id := range []string{"new", "old"} {
		entry, err := fresh.Device(id)
		if err != nil || (entry.SSHProfile == domain.SSHProfileOpenWrt) != (id == "new") || !entry.Paused || entry.HostKeyFingerprint != "fixture" {
			t.Fatal("lost device metadata after restart", err)
		}
	}
}
