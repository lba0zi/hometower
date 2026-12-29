package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/backup"
	"github.com/lba0zi/hometower/internal/store"
)

func TestOfflineInstallSwitchAndRollback(t *testing.T) {
	base := t.TempDir()
	prefix := filepath.Join(base, "managed")
	dir := filepath.Join(base, "data")
	db, e := store.OpenInDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	pass := []byte("synthetic offline maintenance test")
	install := func(op, v string) error {
		return installBundle(op, prefix, dir, installedBuild{Version: v}, map[string][]byte{"hometowerd": []byte(v), "hometower-mcp": []byte(v), "docs/assets/readme": []byte("example")}, pass)
	}
	current := filepath.Join(prefix, "current")
	expect := func(v string) {
		t.Helper()
		info, e := checkedInstall(current)
		if e != nil || info.Version != v {
			t.Fatal(info, e)
		}
	}
	if e = install("install", "v0.2.9"); e != nil {
		t.Fatal(e)
	}
	if install("install", "v0.2.10") == nil || install("update", "v0.2.9") == nil || install("update", "v0.2.8") == nil || install("rollback", "v0.2.10") == nil {
		t.Fatal("failed to enforce installation or version constraints")
	}
	expect("v0.2.9")
	lock, e := backup.Lock(dir)
	if e != nil {
		t.Fatal(e)
	}
	if install("update", "v0.2.10") == nil {
		t.Fatal("updated live controller")
	}
	lock.Close()
	expect("v0.2.9")
	if e = install("update", "v0.2.10"); e != nil {
		t.Fatal(e)
	}
	expect("v0.2.10")
	matches, _ := filepath.Glob(filepath.Join(prefix, "previous-*.htb"))
	if len(matches) != 1 {
		t.Fatal(matches)
	}
	if e = backup.Verify(matches[0], pass); e != nil {
		t.Fatal(e)
	}
	prior := strings.TrimSuffix(matches[0], ".htb")
	if old, e := checkedInstall(prior); e != nil || old.Version != "v0.2.9" {
		t.Fatal(old, e)
	}
	if e = install("rollback", "v0.2.9"); e != nil {
		t.Fatal(e)
	}
	expect("v0.2.9")
	// Simulate both a missing staged directory and a candidate corrupt after staging.
	stage := filepath.Join(prefix, "bad-stage")
	failed := filepath.Join(prefix, "fallback")
	if activateBuild(stage, current, failed) == nil {
		t.Fatal("missing stage accepted")
	}
	expect("v0.2.9")
	if e = os.Mkdir(stage, 0700); e != nil {
		t.Fatal(e)
	}
	if activateBuild(stage, current, failed) == nil {
		t.Fatal("invalid stage accepted")
	}
	expect("v0.2.9")
	if e = os.WriteFile(filepath.Join(current, "hometowerd"), []byte("altered"), 0600); e != nil {
		t.Fatal(e)
	}
	if install("update", "v1.0.0") == nil {
		t.Fatal("modified build accepted")
	}
}

func TestMaintenanceExports(t *testing.T) {
	base := t.TempDir()
	report := filepath.Join(base, "report.json")
	if e := run([]string{"maintain", "doctor", "--out", report}); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(report)
	if e != nil || !json.Valid(raw) || strings.Contains(string(raw), base) {
		t.Fatal(e, string(raw))
	}
	if e = run([]string{"maintain", "doctor", "--out", report}); e == nil {
		t.Fatal("overwrote report")
	}
	prefix := filepath.Join(base, "dir with spaces")
	data := filepath.Join(base, "data")
	dest := filepath.Join(base, "template")
	if e = run([]string{"maintain", "startup", "--prefix", prefix, "--data-dir", data, "--out", dest}); e != nil {
		t.Fatal(e)
	}
	body, e := os.ReadFile(dest)
	if e != nil || !strings.Contains(string(body), "--discovery=false") || !strings.Contains(string(body), "127.0.0.1:8080") {
		t.Fatal(e, string(body))
	}
	if _, e = os.Stat(prefix); !os.IsNotExist(e) {
		t.Fatal("created install dir")
	}
	if _, e = startupTemplate(runtime.GOOS, prefix+"\nExecStart=unexpected", data); e == nil {
		t.Fatal("injected directive")
	}
	if runtime.GOOS != "windows" {
		for _, platform := range []string{"linux", "darwin", "windows"} {
			if _, e = startupTemplate(platform, prefix, data); e != nil {
				t.Fatal(e)
			}
		}
	}
}
