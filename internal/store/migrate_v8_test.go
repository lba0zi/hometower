package store

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
)

func buildV7Ledger(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open raw: %v", err)
	}
	defer db.Close()
	for _, step := range migrations {
		if step.Version > 7 {
			continue
		}
		for _, statement := range step.Statements {
			if _, err := db.Exec(statement); err != nil {
				t.Fatalf("v%d statement: %v", step.Version, err)
			}
		}
	}
	if _, err := db.Exec("PRAGMA user_version = 7"); err != nil {
		t.Fatalf("set version: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO devices
		(id, code, alias, address, port, username, adoption, reachability, source, created_at, updated_at)
		VALUES ('dev-v7','node-v7','legacy-name','192.0.2.40',22,'hometower','managed','online','manual',
		        '2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("seed device: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO leads
		(id, device_name, hostname, address, port, service_type, source, device_kind, os_hint, protocol_hint, services, sources, state, discovered_at)
		VALUES ('lead-v7','Legacy Printer','printer.example','192.0.2.41',0,'_smb._tcp.local.','mdns','network','','','["SMB"]','["mdns"]','pending','2026-01-02T00:00:00Z')`); err != nil {
		t.Fatalf("seed lead: %v", err)
	}
}

func TestSchemaV8UpgradeKeepsV7DataAndAddsM1Fields(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	buildV7Ledger(t, path)

	ledger, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer ledger.Close()
	version, err := ledger.SchemaVersion()
	if err != nil || version != SchemaVersion {
		t.Fatalf("expected schema %d, got %d (%v)", SchemaVersion, version, err)
	}
	if SchemaVersion != 13 {
		t.Fatalf("expected schema version 13, got %d", SchemaVersion)
	}
	device, err := ledger.Device("dev-v7")
	if err != nil {
		t.Fatalf("read upgraded device: %v", err)
	}
	if device.Alias != "legacy-name" || device.Paused || device.Group != "" || device.LastFailure != nil {
		t.Fatalf("v8 defaults or old data are wrong: %+v", device)
	}
	lead, err := ledger.Lead("lead-v7")
	if err != nil {
		t.Fatalf("read upgraded lead: %v", err)
	}
	if lead.DeviceName != "Legacy Printer" || lead.Alias != "" || lead.Group != "" || lead.KindOverride != "" {
		t.Fatalf("v8 lead defaults or old data are wrong: %+v", lead)
	}

	// The new fields round trip and a zero revoked_at stays empty.
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	device.Group = "Office"
	device.Paused = true
	device.PausedAt = now
	device.LastFailure = &domain.OperationFailure{Code: "ssh_unreachable", Stage: "reachability", Message: "safe", NextStep: "retry", Outcome: domain.OutcomeDisconnected, Retryable: true}
	if err := ledger.SaveDevice(device); err != nil {
		t.Fatalf("save device: %v", err)
	}
	again, err := ledger.Device("dev-v7")
	if err != nil {
		t.Fatalf("read saved device: %v", err)
	}
	if again.Group != "Office" || !again.Paused || again.LastFailure == nil || again.LastFailure.Code != "ssh_unreachable" {
		t.Fatalf("new device fields did not round trip: %+v", again)
	}
	lead.Alias = "Office Printer"
	lead.Group = "Office"
	lead.KindOverride = "network"
	lead.OSOverride = domain.OSFamilyLinux
	lead.Evidence = []string{"vendor:Brother", "operator-correction"}
	lead.LastDiscoveredAt = now
	if err := ledger.SaveLead(lead); err != nil {
		t.Fatalf("save lead: %v", err)
	}
	againLead, err := ledger.Lead("lead-v7")
	if err != nil {
		t.Fatalf("read saved lead: %v", err)
	}
	if againLead.Alias != "Office Printer" || againLead.Group != "Office" ||
		againLead.KindOverride != "network" || againLead.OSOverride != domain.OSFamilyLinux ||
		len(againLead.Evidence) != 2 || !againLead.LastDiscoveredAt.Equal(now) {
		t.Fatalf("new lead fields did not round trip: %+v", againLead)
	}
}
