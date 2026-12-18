package store

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestRapidBackupsUseUniquePrivateFiles(t *testing.T) {
	ledger := openTemp(t)
	ledger.SetClock(func() time.Time { return time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC) })
	if err := ledger.SaveDevice(sampleDevice()); err != nil {
		t.Fatalf("save device: %v", err)
	}
	first, err := ledger.Backup()
	if err != nil || first == "" {
		t.Fatalf("first backup: %q %v", first, err)
	}
	second, err := ledger.Backup()
	if err != nil || second == "" {
		t.Fatalf("second backup: %q %v", second, err)
	}
	if first == second {
		t.Fatalf("two backups in the same second must not share a path: %q", first)
	}
	backups, err := ledger.Backups()
	if err != nil || len(backups) != 2 {
		t.Fatalf("expected two listed backups, got %v %v", backups, err)
	}
	for _, path := range []string{first, second} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat backup %s: %v", path, err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Fatalf("backup %s must be 0600, got %v", path, info.Mode().Perm())
		}
	}
}

func TestFailedRestoreLeavesTheDestinationDatabaseIntact(t *testing.T) {
	dir := t.TempDir()
	ledger, err := Open(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}
	defer ledger.Close()
	if err := ledger.SaveDevice(sampleDevice()); err != nil {
		t.Fatalf("save device: %v", err)
	}
	original, err := os.ReadFile(ledger.Path())
	if err != nil {
		t.Fatalf("read original ledger: %v", err)
	}

	corrupt := filepath.Join(dir, "corrupt.bak")
	if err := os.WriteFile(corrupt, []byte("this is not a sqlite database"), 0o600); err != nil {
		t.Fatalf("write corrupt backup: %v", err)
	}
	truncated := filepath.Join(dir, "truncated.bak")
	if err := os.WriteFile(truncated, []byte("SQLite format 3\x00"), 0o600); err != nil {
		t.Fatalf("write truncated backup: %v", err)
	}
	sources := []string{
		filepath.Join(dir, "missing.bak"),
		dir,
		corrupt,
		truncated,
	}
	for _, source := range sources {
		if err := ledger.RestoreFrom(source); err == nil {
			t.Fatalf("restore from %s must fail", source)
		}
		after, readErr := os.ReadFile(ledger.Path())
		if readErr != nil {
			t.Fatalf("read ledger after failed restore from %s: %v", source, readErr)
		}
		if !bytes.Equal(after, original) {
			t.Fatalf("a failed restore from %s must leave the ledger byte for byte intact", source)
		}
		if _, err := ledger.Device("dev-1"); err != nil {
			t.Fatalf("the original ledger must stay usable after failed restore from %s: %v", source, err)
		}
	}
}
