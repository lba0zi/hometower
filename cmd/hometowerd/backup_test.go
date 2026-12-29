package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/lba0zi/hometower/internal/store"
)

func TestBackupCommand(t *testing.T) {
	base := t.TempDir()
	data := filepath.Join(base, "source")
	file := filepath.Join(base, "snapshot.htb")
	dest := filepath.Join(base, "target")
	db, err := store.OpenInDir(data)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	stream, err := os.CreateTemp(base, "stdin-*")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if _, err = stream.WriteString("fixture for offline CLI round trip\n"); err != nil {
		t.Fatal(err)
	}
	prior := os.Stdin
	defer func() { os.Stdin = prior }()
	os.Stdin = stream
	for _, args := range [][]string{
		{"backup", "create", "--data-dir", data, "--file", file},
		{"backup", "verify", "--file", file},
		{"backup", "restore", "--data-dir", dest, "--file", file},
	} {
		if _, err = stream.Seek(0, 0); err != nil {
			t.Fatal(err)
		}
		if err = run(args); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = os.Stat(filepath.Join(dest, store.FileName)); err != nil {
		t.Fatal(err)
	}
	if err = run([]string{"backup", "restore", "--file", file}); err == nil {
		t.Fatal("missing destination accepted")
	}
	if err = run([]string{"backup", "verify", "--file", file}); err == nil {
		t.Fatal("empty passphrase accepted")
	}
}
