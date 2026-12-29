package control

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/backup"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/store"
)

func TestOfflineBackupPlanRestore(t *testing.T) {
	m, db, srv, d := inspectionTargetWithID(t, false, "dev-fixture")
	now := time.Now().UTC()
	m.now = func() time.Time { return now }
	root := planFixtureRoot(t)
	srv.SetFileRoot(root)
	content := []byte("synthetic private configuration\n")
	if e := os.WriteFile(filepath.Join(root, "example.txt"), content, 0600); e != nil {
		t.Fatal(e)
	}
	f, _, e := m.RegisterFile(d.ID, "/fixture/example.txt", "Example")
	if e != nil {
		t.Fatal(e)
	}
	view, _ := m.Inspection(d.ID)
	r := TaskRequest{Action: "schedule", Operation: planBackup, Order: []string{d.ID}, Versions: map[string]string{d.ID: view.Version}, Minutes: 10080, Parallel: 1, Ref: f.Ref, Confirm: d.Code + " " + f.Ref}
	if _, e = m.UpdateTasks(r); e != nil {
		t.Fatal(e)
	}
	now = now.Add(7 * 24 * time.Hour)
	tickPlan(m)
	before := nextPlan(t, m)
	if before.Latest == "" || srv.ExecCount() != 1 {
		t.Fatal("missing initial snapshot", m.tasks.history)
	}
	src, base := filepath.Dir(db.Path()), t.TempDir()
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	dest, out := filepath.Join(base, "restored"), filepath.Join(base, "plan.htb")
	pass := []byte("synthetic offline test passphrase")
	if e = backup.Create(src, out, pass); e != nil {
		t.Fatal(e)
	}
	if e = backup.Verify(out, pass); e != nil {
		t.Fatal(e)
	}
	if e = backup.Restore(out, dest, pass); e != nil {
		t.Fatal(e)
	}
	for _, suffix := range []string{".plans", ".tasks", ".sftp-key-" + d.ID} {
		original, err := os.ReadFile(filepath.Join(src, store.FileName+suffix))
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(dest, store.FileName+suffix))
		if err != nil || !bytes.Equal(original, got) || bytes.Contains(got, content) {
			t.Fatalf("invalid restored %s: %v", suffix, err)
		}
	}

	// A missing key must not destroy or silently replace the old reference.
	check := func(ring keyring.Store, expectedErr error) {
		t.Helper()
		restored, e := store.OpenInDir(dest)
		if e != nil {
			t.Fatal(e)
		}
		defer restored.Close()
		fresh, e := New(Config{Store: restored, Keyring: ring, Now: m.now})
		if e != nil {
			t.Fatal(e)
		}
		p := nextPlan(t, fresh)
		if p.Stale || p.ID != before.ID || p.Revision != before.Revision || p.Latest != before.Latest || !p.Next.Equal(before.Next) {
			t.Fatal("restored plan differs", p)
		}
		rows, e := fresh.Tasks()
		if e != nil || len(rows) != 1 || rows[0].State != "success" || rows[0].PlanID != p.ID {
			t.Fatal("missing task history", e, rows)
		}
		data, e := fresh.ReadTaskSnapshot(t.Context(), p.ID, p.Revision)
		if expectedErr == nil {
			if e != nil || !bytes.Equal(data, content) {
				t.Fatal("original key failed", e)
			}
		} else if !errors.Is(e, expectedErr) || len(data) != 0 {
			t.Fatal("snapshot did not fail closed", e)
		}
		if srv.ExecCount() != 1 {
			t.Fatal("snapshot download contacted SSH")
		}
	}
	check(keyring.NewMemory(), keyring.ErrSecretNotFound)
	locked := keyring.NewMemory()
	locked.SetLocked(true)
	check(locked, keyring.ErrKeyringLocked)
	check(m.keyring, nil)
}
