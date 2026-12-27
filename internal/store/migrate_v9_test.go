package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
)

func buildV8Ledger(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open raw: %v", err)
	}
	defer db.Close()
	for _, step := range migrations {
		if step.Version > 8 {
			continue
		}
		for _, statement := range step.Statements {
			if _, err := db.Exec(statement); err != nil {
				t.Fatalf("v%d statement: %v", step.Version, err)
			}
		}
	}
	if _, err := db.Exec("PRAGMA user_version = 8"); err != nil {
		t.Fatalf("set version: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO clients
		(id, code, display_name, token_hash, revoked, created_at, allow_discovery_read, allow_onboarding_request)
		VALUES ('cli-v8','client-v8','legacy agent', ?, 0, '2026-01-01T00:00:00Z', 0, 0)`,
		strings.Repeat("a", 64)); err != nil {
		t.Fatalf("seed client: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO grants
		(client_id, device_id, actions, revoked, policy_version, updated_at)
		VALUES ('cli-v8','dev-1','["device_profile"]',0,'m2-local-1','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("seed grant: %v", err)
	}
}

func TestSchemaV9AddsClientPauseAndRegisteredFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	buildV8Ledger(t, path)

	ledger, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer ledger.Close()
	version, err := ledger.SchemaVersion()
	if err != nil || version != SchemaVersion {
		t.Fatalf("expected schema %d, got %d (%v)", SchemaVersion, version, err)
	}
	if SchemaVersion != 12 {
		t.Fatalf("expected schema version 12, got %d", SchemaVersion)
	}
	client, err := ledger.Client("cli-v8")
	if err != nil {
		t.Fatalf("read upgraded client: %v", err)
	}
	if client.Code != "client-v8" || client.Paused || !client.PausedAt.IsZero() {
		t.Fatalf("v9 client defaults or old data are wrong: %+v", client)
	}
	grant, err := ledger.Grant("cli-v8", "dev-1")
	if err != nil {
		t.Fatalf("read legacy grant: %v", err)
	}
	if len(grant.Actions) != 1 || grant.Actions[0] != domain.ActionDeviceProfile {
		t.Fatalf("upgrade must not expand old grants with file actions: %+v", grant)
	}
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	client.Paused = true
	client.PausedAt = now
	if err := ledger.SaveClient(client); err != nil {
		t.Fatalf("save paused client: %v", err)
	}
	again, err := ledger.Client("cli-v8")
	if err != nil || !again.Paused || !again.PausedAt.Equal(now) {
		t.Fatalf("client pause did not round trip: %+v (%v)", again, err)
	}

	file := domain.RegisteredFile{
		Ref: "file-0123456789ab", DeviceID: "dev-1", Label: "Demo config",
		Path: "/srv/example/config.json", CreatedAt: now, UpdatedAt: now,
	}
	if err := ledger.SaveRegisteredFile(file); err != nil {
		t.Fatalf("save registered file: %v", err)
	}
	if existing, err := ledger.RegisteredFileByPath("dev-1", file.Path); err != nil || existing.Ref != file.Ref {
		t.Fatalf("file by path: %+v (%v)", existing, err)
	}
	got, err := ledger.RegisteredFile("dev-1", file.Ref)
	if err != nil || got.Label != file.Label || got.Path != file.Path {
		t.Fatalf("registered file round trip: %+v (%v)", got, err)
	}
	files, err := ledger.AllRegisteredFiles()
	if err != nil || len(files) != 1 {
		t.Fatalf("all registered files: %+v (%v)", files, err)
	}
	if err := ledger.DeleteRegisteredFile("dev-1", file.Ref); err != nil {
		t.Fatalf("delete file: %v", err)
	}
	if _, err := ledger.RegisteredFile("dev-1", file.Ref); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted file must be gone, got %v", err)
	}
	if err := ledger.DeleteRegisteredFile("dev-1", file.Ref); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleting a missing file must report not found, got %v", err)
	}
}
