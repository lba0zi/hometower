package store

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func TestV11DoesNotOptIn(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range migrations {
		if step.Version > 11 {
			break
		}
		for _, stmt := range step.Statements {
			if _, err := db.Exec(stmt); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err = db.Exec(`INSERT INTO devices(id,code,alias,address,port,username,adoption,reachability,source,created_at,updated_at,ssh_profile)
 VALUES('r','r','r','router.example',22,'root','managed','online','manual','','','openwrt')`); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("PRAGMA user_version=11"); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	ledger, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()
	d, err := ledger.Device("r")
	if err != nil || d.SSHProfile != "openwrt" || d.Adoption != "managed" {
		t.Fatal("device changed", err)
	}
	state, err := ledger.RootPasswordState("r")
	if state != "" || err != nil {
		t.Fatal("unexpected consent", err)
	}
	if err = ledger.SetRootPasswordState("r", "invalid"); err == nil {
		t.Fatal("invalid state accepted")
	}
}
