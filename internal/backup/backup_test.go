package backup

import (
	"archive/tar"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/store"
)

func write(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(name, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func setup(t *testing.T) (string, string, []byte) {
	t.Helper()
	base := t.TempDir()
	dir := filepath.Join(base, "source data")
	db, err := store.OpenInDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.SaveBlob("body-123", []byte("stored configuration text")); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	return dir, filepath.Join(base, "backup.htb"), []byte("test passphrase for a synthetic backup")
}

func TestOfflineBackup(t *testing.T) {
	dir, out, pass := setup(t)
	files := []string{store.FileName, "blobs/body-123", "hometower.db.tasks", "hometower.db.plans", "hometower.db.discovery", "hometower.db.sftp-key-dev-0123456789abcdef"}
	for _, p := range []string{"commands", "alerts", "directories"} {
		files = append(files, "hometower.db."+p+"-"+strings.Repeat("a", 64))
	}
	for _, p := range files[2:] {
		write(t, filepath.Join(dir, p), []byte("example sidecar"))
	}
	write(t, filepath.Join(dir, "unrelated"), []byte("do not copy"))
	if err := Create(dir, out, pass); err != nil {
		t.Fatal(err)
	}
	archive, err := os.ReadFile(out)
	if err != nil || bytes.Contains(archive, []byte("stored configuration text")) || bytes.Contains(archive, []byte("example sidecar")) {
		t.Fatal("unencrypted backup", err)
	}
	if err = Verify(out, pass); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(filepath.Dir(dir), "restored")
	if err = Restore(out, dest, pass); err != nil {
		t.Fatal(err)
	}
	for _, p := range files {
		a, e := os.ReadFile(filepath.Join(dir, p))
		if e != nil {
			t.Fatal(e)
		}
		b, e := os.ReadFile(filepath.Join(dest, p))
		if e != nil || !bytes.Equal(a, b) {
			t.Fatalf("mismatch for %s: %v", p, e)
		}
	}
	if _, e := os.Stat(filepath.Join(dest, "unrelated")); !os.IsNotExist(e) {
		t.Fatal("unrelated file exported")
	}
	if err = Restore(out, dest, pass); !errors.Is(err, os.ErrExist) {
		t.Fatal("restore reused existing directory", err)
	}
	if err = Create(dir, out, pass); !errors.Is(err, os.ErrExist) {
		t.Fatal("overwrote archive", err)
	}
	db, err := store.OpenInDir(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if b, e := db.ReadBlob("body-123"); e != nil || string(b) != "stored configuration text" {
		t.Fatal("restored blob", e)
	}
	if err = Verify(out, []byte("wrong passphrase")); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	archive[len(archive)-1] ^= 1
	write(t, out, archive)
	bad := filepath.Join(filepath.Dir(dir), "tampered")
	if err = Restore(out, bad, pass); err == nil {
		t.Fatal("tampered archive accepted")
	}
	if _, e := os.Stat(bad); !os.IsNotExist(e) {
		t.Fatal("failed restore created destination")
	}
}

func TestControllerLockAndBoundaries(t *testing.T) {
	dir, out, pass := setup(t)
	lock, e := Lock(dir)
	if e != nil {
		t.Fatal(e)
	}
	if err := Create(dir, out, pass); err == nil {
		t.Fatal("backed up a running controller")
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if err := Create(dir, filepath.Join(dir, "unexpected"), pass); err == nil {
		t.Fatal("wrote archive into source")
	}
	journal := filepath.Join(dir, store.FileName+"-wal")
	write(t, journal, nil)
	if err := Create(dir, out, pass); err == nil {
		t.Fatal("accepted outstanding journal")
	}
	if err := os.Remove(journal); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(filepath.Join(dir, store.FileName), filepath.Join(dir, "blobs", "redirect")); err != nil {
			t.Fatal(err)
		}
		if err := Create(dir, out, pass); err == nil {
			t.Fatal("symbolic link followed")
		}
	}
}

func TestExtractRejectsUnexpectedPaths(t *testing.T) {
	for _, name := range []string{"../outside", "key.pem", "blobs/../outside", "blobs/link/sub", "/etc/path", "blobs/.hidden", "hometower.db.exe"} {
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		if err := w.WriteHeader(&tar.Header{Name: name, Size: 0, Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		if err := extract(dir, b.Bytes()); err == nil {
			t.Fatal("bad path", name)
		}
		if entries, e := os.ReadDir(dir); e != nil || len(entries) != 0 {
			t.Fatal("unexpected writes", name)
		}
	}
}
