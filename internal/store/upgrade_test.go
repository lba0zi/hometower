package store

import (
	"github.com/lba0zi/hometower/internal/domain"
	"os"
	"path/filepath"
	"testing"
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
