package control

import (
	"context"
	"errors"
	"github.com/lba0zi/hometower/internal/adbclient"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/testadb"
	"github.com/lba0zi/hometower/internal/transfer"
	"strings"
	"testing"
	"time"
)

func platformRequest(d domain.OnboardDevice, action string) PlatformRequest {
	return PlatformRequest{Action: action, OS: d.OSFamily, Protocol: deviceProtocol(d), Address: d.Address, Port: d.Port, Username: d.Username, Fingerprint: d.HostKeyFingerprint, UpdatedAt: d.UpdatedAt}
}
func TestPlatformDesktopReads(t *testing.T) {
	for _, os := range []domain.OSFamily{domain.OSFamilyLinux, domain.OSFamilyWindows, domain.OSFamilyMacOS} {
		t.Run(string(os), func(t *testing.T) {
			m, db, srv, d := inspectionFixture(t)
			d.OSFamily = os
			if err := db.SaveDevice(d); err != nil {
				t.Fatal(err)
			}
			d, _ = db.Device(d.ID)
			srv.EnableSFTP()
			stats := "4 2048 82\nlaunchctl\ndone\n"
			rows := "PID Status Label\n99 0 com.example.app\n- 0 com.example.other\n"
			if os == domain.OSFamilyWindows {
				stats = "4 2048 82\r\nGet-Service\r\ndone\r\n"
				rows = "Spooler Running\r\nOther Stopped\r\n"
			}
			if os == domain.OSFamilyLinux {
				stats = "systemctl\npython3\ndone\n"
			}
			srv.SetOutput(executor.PlatformCommand(os, "inspect", ""), stats)
			q := platformRequest(d, "inspect")
			r, e := m.PlatformRead(context.Background(), d.ID, q)
			if e != nil || r.Outcome != "ok" || len(r.Tools) < 2 || r.Tools[len(r.Tools)-1] != "SFTP" {
				t.Fatalf("%+v %v", r, e)
			}
			if os != domain.OSFamilyLinux {
				if r.Cores != 4 || r.Uptime != 82 || r.MemoryMiB != 2048 {
					t.Fatalf("%+v", r)
				}
				srv.SetOutput(executor.PlatformCommand(os, "services", ""), rows)
				q.Action = "services"
				r, e = m.PlatformRead(context.Background(), d.ID, q)
				if e != nil || len(r.Services) != 2 || r.Services[0].State != "active" || r.Services[1].State != "inactive" {
					t.Fatalf("%+v %v", r, e)
				}
				q.Action = "list"
				r, e = m.PlatformRead(context.Background(), d.ID, q)
				if e != nil || r.Outcome != "ok" || r.Files == nil {
					t.Fatalf("%+v %v", r, e)
				}
			}
			for _, action := range []string{"write", "upload", "delete", "start", "terminate", "power", "exec"} {
				q.Action = action
				if _, err := m.PlatformRead(context.Background(), d.ID, q); err == nil {
					t.Fatal(action)
				}
			}
			q.Action = "inspect"
			q.Fingerprint += "x"
			if _, err := m.PlatformRead(context.Background(), d.ID, q); err == nil {
				t.Fatal("stale pin")
			}
			q = platformRequest(d, "inspect")
			d.Paused = true
			if err := db.SaveDevice(d); err != nil {
				t.Fatal(err)
			}
			if _, err := m.PlatformRead(context.Background(), d.ID, q); err == nil {
				t.Fatal("paused")
			}
		})
	}
}

func TestPlatformUnsafeNames(t *testing.T) {
	for _, name := range []string{"..", "a/../file", ".ssh", "x:y", "a\\b", "COM1.txt", "nul .txt", "name.", "LPT²", "foo~1", "CONOUT$"} {
		q := PlatformRequest{OS: domain.OSFamilyWindows, Action: "download", Name: name}
		if q.valid() {
			t.Fatal(name)
		}
		q.Name = ""
		q.Action = "list"
		q.Dir = name
		if q.valid() {
			t.Fatal(name)
		}
	}
}
func TestPlatformAndroidTLSExport(t *testing.T) {
	m, db := newGate(t)
	d := putDevice(t, db, "android", domain.AdoptionManaged)
	srv, e := testadb.New(testadb.Options{TLS: true})
	if e != nil {
		t.Fatal(e)
	}
	defer srv.Close()
	d.Address, d.Port = srv.Host()
	d.HostKeyAlgorithm, d.HostKeyFingerprint = adbclient.TLSHostKeyAlgorithm, srv.ServerFingerprint()
	d.OSFamily, d.Protocol, d.KeyRef = domain.OSFamilyAndroid, domain.ProtocolADBTLS, keyring.DeviceRef(d.ID)
	identity, e := adbclient.GenerateIdentity(d.ID)
	if e != nil {
		t.Fatal(e)
	}
	if e = srv.TrustClientKey(identity.PublicKeyLine); e != nil {
		t.Fatal(e)
	}
	secret, e := adbclient.MarshalPrivate(identity)
	if e != nil {
		t.Fatal(e)
	}
	if e = m.keyring.Put(context.Background(), d.KeyRef, secret); e != nil {
		t.Fatal(e)
	}
	if e = db.SaveDevice(d); e != nil {
		t.Fatal(e)
	}
	d, _ = db.Device(d.ID)
	q := platformRequest(d, "list")
	srv.SetOutput(executor.PlatformCommand(q.OS, q.Action, ""), "HT1\nreport.txt\nhidden.key\n../../other.json\ndone\n")
	r, e := m.PlatformRead(context.Background(), d.ID, q)
	if e != nil || r.Files == nil || len(r.Files.Entries) != 1 || r.Files.Entries[0].Name != "report.txt" {
		t.Fatalf("%+v %v", r, e)
	}
	q.Action = "download"
	q.Name = "report.txt"
	srv.SetOutput(executor.PlatformCommand(q.OS, q.Action, q.Name), "HT1 4\r\nVGVzdA==\r\ndone\r\n")
	r, e = m.PlatformRead(context.Background(), d.ID, q)
	if e != nil || r.Files == nil || string(r.Files.Data) != "Test" {
		t.Fatalf("%+v %v", r, e)
	}
	q.Action = "inspect"
	q.Name = ""
	srv.SetOutput(executor.PlatformCommand(q.OS, q.Action, q.Name), "8 4096 321\ndf\ndone\n")
	r, e = m.PlatformRead(context.Background(), d.ID, q)
	if e != nil || r.Uptime != 321 {
		t.Fatalf("%+v %v", r, e)
	}
	d.Protocol = domain.ProtocolADBTCP
	if e = db.SaveDevice(d); e != nil {
		t.Fatal(e)
	}
	q = platformRequest(d, "list")
	if _, e = m.PlatformRead(context.Background(), d.ID, q); e == nil || srv.ExecCount() != 3 {
		t.Fatal("unpaired read")
	}
}

func TestPlatformSFTPDownloadAndAudit(t *testing.T) {
	m, db, srv, d := inspectionFixture(t)
	srv.EnableSFTP()
	v, e := m.Inspection(d.ID)
	if e != nil {
		t.Fatal(e)
	}
	sample := transfer.Request{Action: "upload", Name: "portable.txt", Version: v.Version, Data: []byte("private sample")}
	preview, e := m.Files(context.Background(), d.ID, sample)
	if e != nil || preview.Token == "" {
		t.Fatal(e)
	}
	sample.Confirm = preview.Token
	if r, e := m.Files(context.Background(), d.ID, sample); e != nil || r.Outcome != "ok" {
		t.Fatal(e, r.Outcome)
	}
	for _, os := range []domain.OSFamily{domain.OSFamilyMacOS, domain.OSFamilyWindows} {
		d.OSFamily = os
		if e = db.SaveDevice(d); e != nil {
			t.Fatal(e)
		}
		d, _ = db.Device(d.ID)
		q := platformRequest(d, "download")
		q.Name = sample.Name
		r, e := m.PlatformRead(context.Background(), d.ID, q)
		if e != nil || r.Files == nil || string(r.Files.Data) != string(sample.Data) {
			t.Fatal(e, r.Outcome)
		}
		records, e := db.AuditEvents(10)
		if e != nil {
			t.Fatal(e)
		}
		found := false
		for _, a := range records {
			if a.Action == "platform_download" {
				found = true
				if a.ResultCode != domain.ResultOK || a.ClientCode != "operator" || strings.Contains(a.Note, sample.Name) || strings.Contains(a.Note, string(sample.Data)) {
					t.Fatal("unsafe audit note")
				}
			}
		}
		if !found {
			t.Fatal("missing audit")
		}
	}
}

func TestPlatformReadStopAndAuditFault(t *testing.T) {
	m, db, srv, d := inspectionFixture(t)
	d, _ = db.Device(d.ID)
	q := platformRequest(d, "inspect")
	db.SetAuditFault(errors.New("injected"))
	if _, e := m.PlatformRead(context.Background(), d.ID, q); e == nil || srv.Logins() != 0 {
		t.Fatal("dispatched without audit")
	}
	db.SetAuditFault(nil)
	cmd := executor.PlatformCommand(q.OS, q.Action, "")
	srv.SetDelay(cmd, 500*time.Millisecond)
	srv.SetOutput(cmd, "systemctl\ndone\n")
	done := make(chan executor.PlatformReading, 1)
	go func() { r, _ := m.PlatformRead(context.Background(), d.ID, q); done <- r }()
	deadline := time.Now().Add(3 * time.Second)
	for srv.ExecCountFor(cmd) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if srv.ExecCountFor(cmd) == 0 {
		t.Fatal("no dispatch")
	}
	if _, e := m.PlatformRead(context.Background(), d.ID, q); e == nil {
		t.Fatal("parallel dispatch")
	}
	if _, e := m.EngageEmergencyStop(); e != nil {
		t.Fatal(e)
	}
	select {
	case r := <-done:
		if r.Outcome == "ok" || len(r.Tools) > 0 {
			t.Fatal("result after stop")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("read did not stop")
	}
	if _, e := m.PlatformRead(context.Background(), d.ID, q); e == nil || srv.ExecCountFor(cmd) != 1 {
		t.Fatal("read during stop")
	}
}
