//go:build !windows

// The owner-only modes of the ledger are POSIX mode bits, and syscall.Umask
// does not exist on Windows: there the hardening is the NTFS ACL of
// perms_windows.go, which no mode bit can express.
package store

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// withPermissiveUmask runs the test with a umask that would leave a new file
// world readable, so the test proves the ledger tightens the permissions
// itself instead of relying on the umask.
func withPermissiveUmask(t *testing.T) {
	t.Helper()
	previous := syscall.Umask(0)
	t.Cleanup(func() { syscall.Umask(previous) })
}

func assertOwnerOnly(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("%s must be 0600, got %v", path, info.Mode().Perm())
	}
}

func TestNewLedgerIsOwnerOnly(t *testing.T) {
	withPermissiveUmask(t)
	dir := t.TempDir()

	ledger, err := OpenInDir(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer ledger.Close()

	assertOwnerOnly(t, filepath.Join(dir, FileName))
}

func TestRestoredLedgerIsOwnerOnly(t *testing.T) {
	withPermissiveUmask(t)
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)

	ledger, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer ledger.Close()

	if err := ledger.SaveDevice(sampleDevice()); err != nil {
		t.Fatalf("save device: %v", err)
	}
	ledger.SetClock(func() time.Time { return time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC) })
	backup, err := ledger.Backup()
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	if backup == "" {
		t.Fatal("a backup was expected")
	}
	assertOwnerOnly(t, backup)

	// Loosen the file on purpose, so the restore has to tighten it again.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("loosen: %v", err)
	}
	if err := ledger.RestoreFrom(backup); err != nil {
		t.Fatalf("restore: %v", err)
	}
	assertOwnerOnly(t, path)
}
