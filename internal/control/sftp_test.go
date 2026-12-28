package control

import (
	"bytes"
	"context"
	"errors"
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
	events, err := db.AuditEvents(100)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range events {
		if strings.Contains(ev.Note, "样本") || strings.Contains(ev.Note, "new.bin") || strings.Contains(ev.Note, upload.Confirm) {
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
