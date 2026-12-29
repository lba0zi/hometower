package control

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/store"
	"github.com/lba0zi/hometower/internal/testssh"
	"github.com/lba0zi/hometower/internal/transfer"
)

func desktopFixture(t *testing.T, family domain.OSFamily) (*Manager, *store.Store, *testssh.Server, domain.OnboardDevice, PlatformRequest, string) {
	t.Helper()
	m, db, srv, d := inspectionFixture(t)
	d.OSFamily = family
	if err := db.SaveDevice(d); err != nil {
		t.Fatal(err)
	}
	d, err := db.Device(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = m.SetDevicePolicy(d.ID, nil, []string{"demo", "other", "sshd", "com.apple.test", "WinDefend"}); err != nil {
		t.Fatal(err)
	}
	v, err := m.Inspection(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	return m, db, srv, d, platformRequest(d, ""), v.Version
}

func TestDesktopServiceLifecycle(t *testing.T) {
	for _, family := range []domain.OSFamily{domain.OSFamilyMacOS, domain.OSFamilyWindows} {
		for _, verb := range []string{"start", "stop", "restart"} {
			t.Run(string(family)+"/"+verb, func(t *testing.T) {
				m, db, srv, d, binding, version := desktopFixture(t, family)
				status := executor.DesktopServiceCommand(family, "demo", "status")
				send := executor.DesktopServiceCommand(family, "demo", verb)
				active, inactive := "demo Running\r\n", "demo Stopped\r\n"
				list := "demo Running\r\nother Stopped\r\n"
				if family == domain.OSFamilyMacOS {
					active = "system/demo = {\n\tstate = running\n}\n"
					inactive = "system/demo = {\n\tstate = waiting\n}\n"
					list = "PID Status Label\n123 0 demo\n- 0 other\n"
				}
				before, after := active, active
				if verb == "start" {
					before = inactive
				}
				if verb == "stop" {
					after = inactive
				}
				srv.SetOutput(executor.PlatformCommand(family, "services", ""), list)
				srv.SetOutput(status, before)
				srv.SetOutput(send, "")
				srv.SetDelay(send, 150*time.Millisecond)
				ctx := t.Context()
				run := func(q ServiceRequest) (ServiceResponse, error) { return m.OwnerService(ctx, d.ID, q, &binding) }
				if got, err := run(ServiceRequest{Version: version, Action: "list"}); err != nil || len(got.Rows) != 2 {
					t.Fatal(got, err)
				}
				q := ServiceRequest{Version: version, Action: "status", Name: "demo"}
				if got, err := run(q); err != nil || got.Outcome != "checked" {
					t.Fatal(got, err)
				}
				q.Action = verb
				prev, err := run(q)
				if err != nil || prev.Outcome != "preview" || prev.Token == "" || srv.ExecCountFor(send) != 0 {
					t.Fatal(prev, err)
				}
				q.Confirm = prev.Token
				wrong := q
				wrong.Name = "other"
				if _, err = run(wrong); err == nil {
					t.Fatal("redirected ticket")
				}
				done := make(chan ServiceResponse, 1)
				go func() { got, _ := run(q); done <- got }()
				for limit := time.Now().Add(10 * time.Second); srv.ExecCountFor(send) == 0 && time.Now().Before(limit); {
					time.Sleep(time.Millisecond)
				}
				srv.SetOutput(status, after)
				if out := <-done; out.Outcome != "verified" || srv.ExecCountFor(send) != 1 {
					t.Fatal(out)
				}
				if _, err = run(q); err == nil {
					t.Fatal("ticket replay")
				}
				rows, err := db.AuditEvents(1)
				if err != nil || len(rows) != 1 || rows[0].Decision != domain.AuditDecisionApproved || rows[0].Action != "service_"+verb || rows[0].ClientCode != "operator" {
					t.Fatal(rows, err)
				}
			})
		}
	}
}

func TestDesktopManagementGuards(t *testing.T) {
	for _, family := range []domain.OSFamily{domain.OSFamilyMacOS, domain.OSFamilyWindows} {
		t.Run(string(family), func(t *testing.T) {
			m, db, srv, d, binding, version := desktopFixture(t, family)
			ctx := t.Context()
			svc := ServiceRequest{Version: version, Action: "stop", Name: "demo"}
			file := transfer.Request{Version: version, Action: "upload", Name: "demo.txt", Data: []byte("text")}
			if serviceAllowed(d) {
				t.Fatal("Linux grant predicate widened")
			}
			if _, err := m.ManageService(ctx, d.ID, svc); err == nil {
				t.Fatal("unbound service access")
			}
			if _, err := m.Files(ctx, d.ID, file); err == nil {
				t.Fatal("unbound file access")
			}
			deny := func(b PlatformRequest) {
				t.Helper()
				if _, err := m.OwnerService(ctx, d.ID, svc, &b); err == nil {
					t.Fatal("unexpected service access")
				}
				if _, err := m.OwnerFiles(ctx, d.ID, file, &b); err == nil {
					t.Fatal("unexpected file access")
				}
			}
			bad := binding
			bad.Fingerprint += "changed"
			deny(bad)
			bad = binding
			bad.UpdatedAt = bad.UpdatedAt.Add(time.Minute)
			deny(bad)
			bad = binding
			bad.Protocol = domain.ProtocolADBTLS
			deny(bad)
			unsafe := "com.apple.test"
			if family == domain.OSFamilyWindows {
				unsafe = "WinDefend"
			}
			for _, name := range []string{unsafe, "sshd", "x;echo", "../demo", "missing"} {
				q := svc
				q.Name = name
				if _, err := m.OwnerService(ctx, d.ID, q, &binding); err == nil {
					t.Fatal(name)
				}
			}
			for _, action := range []string{"inventory", "logs", "processes", "terminate", "power", "exec"} {
				q := ServiceRequest{Version: version, Action: action}
				if _, err := m.OwnerService(ctx, d.ID, q, &binding); err == nil {
					t.Fatal(action)
				}
			}
			for _, name := range []string{"con", "name.", "x:y", "COM1.jpg", ".ssh", "home~1", "Library", "AppData", "x\\y", "../test"} {
				q := file
				q.Name = name
				if _, err := m.OwnerFiles(ctx, d.ID, q, &binding); err == nil {
					t.Fatal(name)
				}
				q = transfer.Request{Action: "copy", Version: version, Name: file.Name, Dest: "safe/" + name + "/test.txt"}
				if _, err := m.OwnerFiles(ctx, d.ID, q, &binding); err == nil {
					t.Fatal(q.Dest)
				}
			}
			q := file
			q.RootID = "other"
			if _, err := m.OwnerFiles(ctx, d.ID, q, &binding); err == nil {
				t.Fatal("alternate root")
			}
			db.SetAuditFault(errors.New("unavailable"))
			deny(binding)
			db.SetAuditFault(nil)
			if _, _, err := m.SetDevicePolicy(d.ID, nil, []string{"demo"}); err != nil {
				t.Fatal(err)
			}
			deny(binding)
			if srv.Logins() != 0 {
				t.Fatal("invalid request contacted device")
			}
		})
	}
}

func TestDesktopFilesRecovery(t *testing.T) {
	for _, family := range []domain.OSFamily{domain.OSFamilyMacOS, domain.OSFamilyWindows} {
		t.Run(string(family), func(t *testing.T) {
			m, db, srv, d, binding, version := desktopFixture(t, family)
			srv.EnablePrivateSFTP()
			run := func(q transfer.Request, want string) transfer.Result {
				t.Helper()
				q.Version = version
				out, err := m.OwnerFiles(t.Context(), d.ID, q, &binding)
				if want == "denied" && err != nil {
					return out
				}
				if err != nil || out.Outcome != want {
					t.Fatalf("%s got %v %v, expected %s", q.Action, out.Outcome, err, want)
				}
				return out
			}
			write := func(q transfer.Request) {
				t.Helper()
				q.Confirm = run(q, "preview").Token
				if q.Confirm == "" {
					t.Fatal("missing preview token")
				}
				run(q, "ok")
				run(q, "denied")
			}
			const folder = "reports"
			const name = "example.txt"
			write(transfer.Request{Action: "mkdir", Name: folder})
			create := transfer.Request{Action: "upload", Name: name, Dir: folder, Data: []byte("original private")}
			tampered := create
			tampered.Confirm = run(create, "preview").Token
			tampered.Data = []byte("modified")
			run(tampered, "changed")
			write(create)
			read := transfer.Request{Action: "open", Dir: folder, Name: name}
			first := run(read, "ok")
			if string(first.Data) != "original private" {
				t.Fatal("wrong bytes")
			}
			edit := transfer.Request{Action: "edit", Name: name, Dir: folder, Base: first.Base, Data: []byte("revised private")}
			write(edit)
			run(edit, "changed")
			write(transfer.Request{Action: "copy", Name: name, Dir: folder, Dest: "copy.txt"})
			write(transfer.Request{Action: "rename", Name: "copy.txt", Dest: "renamed.txt"})
			write(transfer.Request{Action: "move", Name: "renamed.txt", Dest: folder + "/moved.txt"})
			if len(run(transfer.Request{Action: "archive", Name: folder}, "ok").Data) == 0 {
				t.Fatal("empty zip")
			}
			write(transfer.Request{Action: "delete", Name: name, Dir: folder})
			run(read, "blocked")
			versions := run(transfer.Request{Action: "versions", Dir: folder}, "ok").Versions
			if len(versions) != 2 {
				t.Fatal(versions)
			}
			for _, v := range versions {
				if v.Source != "delete" {
					continue
				}
				q := transfer.Request{Action: "snapshot", Dir: folder, Name: name, Backup: v.ID}
				if string(run(q, "ok").Data) != "revised private" {
					t.Fatal("wrong backup")
				}
				q.Action = "restore"
				write(q)
			}
			if string(run(read, "ok").Data) != "revised private" {
				t.Fatal("wrong restore")
			}
			events, err := db.AuditEvents(100)
			if err != nil || len(events) == 0 {
				t.Fatal(err)
			}
			for _, e := range events {
				if strings.Contains(e.Note, name) || strings.Contains(e.Note, "private") || strings.Contains(e.Note, versions[0].ID) {
					t.Fatal("file details leaked")
				}
			}
			del := transfer.Request{Action: "delete", Name: name, Dir: folder}
			del.Confirm = run(del, "preview").Token
			if _, err := m.EngageEmergencyStop(); err != nil {
				t.Fatal(err)
			}
			run(del, "denied")
		})
	}
}

func TestDesktopStateChangeExpiryAndStop(t *testing.T) {
	m, _, srv, d, binding, version := desktopFixture(t, domain.OSFamilyWindows)
	ctx := t.Context()
	q := ServiceRequest{Action: "stop", Name: "demo", Version: version}
	status := executor.DesktopServiceCommand(d.OSFamily, q.Name, "status")
	send := executor.DesktopServiceCommand(d.OSFamily, q.Name, q.Action)
	srv.SetOutput(status, "demo Running\r\n")
	srv.SetOutput(send, "")
	now := time.Now()
	m.now = func() time.Time { return now }
	preview := func() ServiceRequest {
		t.Helper()
		out, err := m.OwnerService(ctx, d.ID, q, &binding)
		if err != nil || out.Token == "" {
			t.Fatal(out, err)
		}
		next := q
		next.Confirm = out.Token
		return next
	}
	expired := preview()
	now = now.Add(time.Minute)
	if _, err := m.OwnerService(ctx, d.ID, expired, &binding); err == nil {
		t.Fatal("expired confirmation")
	}
	changed := preview()
	srv.SetOutput(status, "demo Stopped\r\n")
	if out, err := m.OwnerService(ctx, d.ID, changed, &binding); err != nil || out.Outcome != "changed" || srv.ExecCountFor(send) != 0 {
		t.Fatal(out, err)
	}
	srv.SetOutput(status, "demo Running\r\n")
	srv.SetDelay(send, 500*time.Millisecond)
	confirmed := preview()
	done := make(chan ServiceResponse, 1)
	go func() { out, _ := m.OwnerService(ctx, d.ID, confirmed, &binding); done <- out }()
	for limit := time.Now().Add(10 * time.Second); srv.ExecCountFor(send) == 0 && time.Now().Before(limit); {
		time.Sleep(time.Millisecond)
	}
	if _, err := m.EngageEmergencyStop(); err != nil {
		t.Fatal(err)
	}
	if out := <-done; out.Outcome != "unknown" || srv.ExecCountFor(send) != 1 {
		t.Fatal(out)
	}
}
