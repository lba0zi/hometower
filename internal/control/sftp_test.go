package control

import (
	"bytes"
	"context"
	"errors"
	"github.com/lba0zi/hometower/internal/keyring"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/transfer"
)

func TestSFTPOwner(t *testing.T) {
	m, db, srv, d := inspectionFixture(t)
	v, _ := m.Inspection(d.ID)
	run := func(q transfer.Request, want string) transfer.Result {
		t.Helper()
		q.Version = v.Version
		r, err := m.Files(context.Background(), d.ID, q)
		if want == "denied" {
			if err == nil {
				t.Fatal("unexpected access", r.Outcome)
			}
			return r
		}
		if err != nil || r.Outcome != want {
			t.Fatalf("%s: %s %v, want %s", q.Action, r.Outcome, err, want)
		}
		return r
	}
	list := transfer.Request{Action: "list"}
	run(list, "unavailable")
	srv.EnableSFTP()
	run(list, "ok")
	mkdir := transfer.Request{Action: "mkdir", Name: "test"}
	mkdir.Confirm = run(mkdir, "preview").Token
	if mkdir.Confirm == "" {
		t.Fatal("empty confirmation")
	}
	run(mkdir, "ok")
	run(mkdir, "denied")
	run(transfer.Request{Action: "list", Dir: "../test"}, "denied")
	run(transfer.Request{Action: "list", Dir: ".ssh"}, "denied")
	data := bytes.Repeat([]byte{0, 255, 33, 45}, 20000)
	upload := transfer.Request{Action: "upload", Dir: "test", Name: "样本.bin", Data: data}
	upload.Confirm = run(upload, "preview").Token
	bad := upload
	bad.Data = []byte("other")
	run(bad, "changed")
	run(upload, "denied")
	upload.Confirm = ""
	upload.Confirm = run(upload, "preview").Token
	run(upload, "ok")
	upload.Confirm = ""
	run(upload, "exists")
	rename := transfer.Request{Action: "rename", Dir: "test", Name: upload.Name, Dest: "new.bin"}
	rename.Confirm = run(rename, "preview").Token
	run(rename, "ok")
	got := run(transfer.Request{Action: "download", Dir: "test", Name: rename.Dest}, "ok")
	if !bytes.Equal(got.Data, data) {
		t.Fatal("binary mismatch")
	}
	list.Dir = "test"
	if rows := run(list, "ok").Entries; len(rows) != 1 || rows[0].Name != rename.Dest {
		t.Fatal("unexpected listing", rows)
	}
	upload.Confirm = run(upload, "preview").Token
	m.mu.Lock()
	m.inspections[d.ID].files.expires = time.Time{}
	m.mu.Unlock()
	run(upload, "denied")
	del := transfer.Request{Action: "delete", Dir: "test", Name: rename.Dest}
	del.Confirm = run(del, "preview").Token
	overwrite := transfer.Request{Action: "overwrite", Dir: "test", Name: rename.Dest, Data: []byte("private draft"), Confirm: del.Confirm}
	run(overwrite, "changed")
	run(del, "denied")
	del.Confirm = ""
	del.Confirm = run(del, "preview").Token
	run(del, "ok")
	run(del, "denied")
	backups := run(transfer.Request{Action: "versions", Dir: "test"}, "ok").Versions
	if len(backups) != 1 {
		t.Fatal("expected one backup")
	}
	restore := transfer.Request{Action: "restore", Dir: "test", Name: rename.Dest, Backup: backups[0].ID}
	restore.Confirm = run(restore, "preview").Token
	run(restore, "ok")
	run(restore, "denied")
	events, err := db.AuditEvents(100)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range events {
		if strings.Contains(ev.Note, backups[0].ID) || strings.Contains(ev.Note, "private draft") || strings.Contains(ev.Note, "样本") || strings.Contains(ev.Note, "new.bin") || strings.Contains(ev.Note, upload.Confirm) {
			t.Fatal("private file details in audit")
		}
	}
	db.SetAuditFault(errors.New("offline"))
	before := srv.Logins()
	run(list, "denied")
	if srv.Logins() != before {
		t.Fatal("dial without audit")
	}
	db.SetAuditFault(nil)
	if _, err := m.EngageEmergencyStop(); err != nil {
		t.Fatal(err)
	}
	run(list, "denied")
}

func TestSFTPBackupKeyFailureDoesNotReplaceKey(t *testing.T) {
	m, db, _, d := inspectionFixture(t)
	ctx := context.Background()
	ring := m.keyring.(*keyring.Memory)
	if _, err := m.backupKey(ctx, d.ID, false); err == nil {
		t.Fatal("read created key")
	}
	key, err := m.backupKey(ctx, d.ID, true)
	if err != nil || len(key) != 32 {
		t.Fatal("new key", err)
	}
	pointer := db.Path() + ".sftp-key-" + d.ID
	data, err := os.ReadFile(pointer)
	if err != nil || len(data) != 32 || bytes.Equal(data, key) {
		t.Fatal("invalid key reference", err)
	}
	restarted := &Manager{store: db, keyring: ring}
	if next, err := restarted.backupKey(ctx, d.ID, false); err != nil || !bytes.Equal(key, next) {
		t.Fatal("cannot reopen key", err)
	}
	ring.SetLocked(true)
	if _, err := m.backupKey(ctx, d.ID, true); err == nil {
		t.Fatal("locked key accepted")
	}
	ring.SetLocked(false)
	if err := ring.Delete(ctx, "hometower:sftp:"+d.ID+":"+string(data)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.backupKey(ctx, d.ID, true); err == nil {
		t.Fatal("missing key regenerated")
	}
	if after, err := os.ReadFile(pointer); err != nil || !bytes.Equal(data, after) {
		t.Fatal("reference replaced")
	}
}
