package acceptance

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/sshclient"
	"golang.org/x/crypto/ssh"
)

const home = `{"title":"家庭主页"}`
const living = `{"title":"客厅主页"}`

func pilot(t *testing.T, c *localConsole, target *isolatedSSH, id string) (string, string) {
	dir := filepath.Join(t.TempDir(), "hometower-pilot")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "display.json")
	if err := os.WriteFile(file, []byte(home), 0600); err != nil {
		t.Fatal(err)
	}
	target.server.SetWriteHandler(func(ch ssh.Channel) int {
		input, err := io.ReadAll(io.LimitReader(ch, 40000))
		if err != nil || !bytes.HasPrefix(input, []byte("HOMETOWER_WRITE_V1\n"+file+"\n")) {
			return 1
		}
		cmd := exec.Command("/bin/sh", "-c", sshclient.FileWriteCommand)
		cmd.Stdin = bytes.NewReader(input)
		cmd.Stdout = ch
		cmd.Stderr = ch.Stderr()
		if cmd.Run() != nil {
			return 1
		}
		return 0
	})
	reg := c.mustPost("/api/local/devices/"+id+"/files", map[string]any{"path": file, "label": "Home", "allowChange": true}, 201)
	return file, stringOf(t, reg["file"].(map[string]any), "fileRef")
}

const changes = "/api/local/changes"

func testPilot(t *testing.T, c *localConsole, target *isolatedSSH, id, client string, a, b *standaloneDriver, call func(*standaloneDriver, string, map[string]any) map[string]any) {
	file, ref := pilot(t, c, target, id)
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := os.ReadFile(file)
		var obj map[string]string
		_ = json.Unmarshal(data, &obj)
		_, _ = io.WriteString(w, obj["title"])
	}))
	defer service.Close()
	verify := func(title string) {
		resp, err := http.Get(service.URL)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if string(body) != title {
			t.Fatal(string(body))
		}
	}
	args := map[string]any{"device_id": id, "file_ref": ref, "content": living}
	for _, driver := range []*standaloneDriver{a, b} {
		if r := call(driver, "config_update", args); r["resultCode"] != "denied_not_authorized" {
			t.Fatal(r)
		}
	}
	c.grant(client, id, "device_profile", "file_read", "config_update")
	for _, bad := range []map[string]any{
		{"device_id": id, "file_ref": ref, "content": "{"},
		{"device_id": id, "file_ref": file, "content": living},
		{"device_id": id, "file_ref": ref, "content": living, "command": "true"},
		{"device_id": id, "file_ref": ref, "content": living, "approval_request_id": "test"},
		{"device_id": id, "file_ref": ref, "content": strings.Repeat("x", 32769)},
		{"device_id": id, "file_ref": ref, "content": "\x00"},
	} {
		if r := call(a, "config_update", bad); r["ok"] == true {
			t.Fatal("invalid proposal accepted")
		}
	}
	propose := func() string {
		r := call(a, "config_update", args)
		if r["ok"] != true {
			t.Fatal(r)
		}
		return stringOf(t, r, "requestId")
	}
	decide := func(req, op, want string) map[string]any {
		t.Helper()
		r := c.mustPost(changes+"/"+req+"/"+op, map[string]any{}, 200)
		if r["status"] != want {
			t.Fatal(r)
		}
		return r
	}
	req := propose()
	if r := call(a, "config_update", args); r["ok"] == true {
		t.Fatal("duplicate")
	}
	if r := call(b, "change_status", map[string]any{"request_id": req}); r["ok"] == true {
		t.Fatal("cross-client leak")
	}
	views := c.mustGet(changes, 200)["changes"].([]any)
	v := views[0].(map[string]any)
	if v["before"] != home || v["after"] != living || v["expiresAt"] == nil {
		t.Fatal(v)
	}
	decide(req, "deny", "denied")
	verify("家庭主页")
	req = propose()
	if err := os.WriteFile(file, []byte(`{"title":"其他"}`), 0600); err != nil {
		t.Fatal(err)
	}
	decide(req, "approve", "conflict")
	verify("其他")
	if err := os.WriteFile(file, []byte(home), 0600); err != nil {
		t.Fatal(err)
	}
	req = propose()
	decide(req, "approve", "applied")
	verify("客厅主页")
	c.mustPost(changes+"/"+req+"/approve", map[string]any{}, 409)
	result := call(a, "change_status", map[string]any{"request_id": req})
	if result["data"].(map[string]any)["readBackVerified"] != true {
		t.Fatal(result)
	}
	undo := decide(req, "restore", "pending_approval")
	verify("客厅主页")
	decide(stringOf(t, undo, "requestId"), "approve", "applied")
	verify("家庭主页")
	read := c.mustGet("/api/local/devices/"+id+"/files/"+ref+"/read", 200)
	preview := c.mustPost(changes, map[string]any{"deviceId": id, "fileRef": ref, "content": living, "baseSha256": read["sha256"]}, 200)
	decide(stringOf(t, preview, "requestId"), "approve", "applied")
	verify("客厅主页")
	args["content"] = home
	req = propose()
	c.mustPost("/api/local/clients/"+client+"/pause", map[string]any{}, 200)
	c.mustPost("/api/local/clients/"+client+"/resume", map[string]any{}, 200)
	c.mustPost(changes+"/"+req+"/approve", map[string]any{}, 409)
	verify("客厅主页")
	audit, _ := json.Marshal(c.mustGet("/api/local/audit", 200))
	if !bytes.Contains(audit, []byte(req)) || bytes.Contains(audit, []byte(file)) || bytes.Contains(audit, []byte("主页")) {
		t.Fatal("audit trace or privacy failure")
	}
}

func TestM3Interruption(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux remote fixture")
	}
	for _, mode := range []string{"timeout", "stop", "disconnect", "audit", "backup", "final-audit", "target", "policy", "parallel", "reset", "expired", "tamper", "revoke", "permissions"} {
		t.Run(mode, func(t *testing.T) {
			target, _ := newIsolatedSSH(t)
			opts := m2Options{Timeout: 500 * time.Millisecond}
			if mode == "expired" {
				opts.ApprovalTTL = 100 * time.Millisecond
			}
			c := startM2Console(t, t.TempDir(), keyring.NewMemory(), opts)
			defer c.stop()
			id := managedDevice(t, c, target)
			file, ref := pilot(t, c, target, id)
			client, token := c.newClient("Test")
			c.grant(client, id, "config_update")
			req := stringOf(t, c.mustCall(token, "config_update", map[string]any{"device_id": id, "file_ref": ref, "content": living}), "requestId")
			route := changes + "/" + req + "/approve"
			switch mode {
			case "reset":
				if _, err := c.gate.EngageEmergencyStop(); err != nil {
					t.Fatal(err)
				}
				if _, err := c.gate.ResetEmergencyStop(); err != nil {
					t.Fatal(err)
				}
			case "final-audit":
				target.server.SetWriteHandler(func(ch ssh.Channel) int { c.ledger.SetAuditFault(errors.New("unavailable")); return 1 })
				if r := c.mustPost(route, map[string]any{}, 200); r["status"] != "status_unknown" {
					t.Fatal(r)
				}
				c.ledger.SetAuditFault(nil)
				row, err := c.ledger.ChangeRequest(req)
				if err != nil || row.Status != "status_unknown" {
					t.Fatal("uncertain result was lost")
				}
				c.mustPost(route, map[string]any{}, 409)
				return
			case "backup":
				if err := c.ledger.DeleteBlob(req + "-base"); err != nil {
					t.Fatal(err)
				}
			case "target":
				f, err := c.ledger.RegisteredFile(id, ref)
				if err != nil {
					t.Fatal(err)
				}
				f.Path = filepath.Join(filepath.Dir(file), "other.json")
				if err = c.ledger.SaveRegisteredFile(f); err != nil {
					t.Fatal(err)
				}
			case "policy":
				c.grant(client, id, "config_update", "device_profile")
			case "parallel":
				results := make(chan bool, 2)
				for i := 0; i < 2; i++ {
					go func() {
						change, err := c.gate.DecideChange(t.Context(), req, "approve")
						results <- err == nil && change.Status == "applied"
					}()
				}
				first, second := <-results, <-results
				if first == second || target.server.ExecCountFor(sshclient.FileWriteCommand) != 1 {
					t.Fatal("expected exactly one successful approval")
				}
				return
			case "audit":
				c.ledger.SetAuditFault(errors.New("denied"))
			case "expired":
				time.Sleep(120 * time.Millisecond)
			case "tamper":
				if err := c.ledger.SaveBlob(req+"-new", []byte(home)); err != nil {
					t.Fatal(err)
				}
			case "revoke":
				c.mustPost("/api/local/clients/"+client+"/revoke", map[string]any{}, 200)
			case "permissions":
				if err := os.Chmod(file, 0644); err != nil {
					t.Fatal(err)
				}
				if r := c.mustPost(route, map[string]any{}, 200); r["status"] != "failed" {
					t.Fatal(r)
				}
				return
			default:
				target.server.SetWriteHandler(func(ch ssh.Channel) int {
					if mode == "stop" {
						_, _ = c.gate.EngageEmergencyStop()
					}
					if mode == "timeout" {
						time.Sleep(time.Second)
					}
					_ = ch.Close()
					return 1
				})
				if r := c.mustPost(route, map[string]any{}, 200); r["status"] != "status_unknown" {
					t.Fatal(r)
				}
				c.mustPost(route, map[string]any{}, 409)
				if target.server.ExecCountFor(sshclient.FileWriteCommand) != 1 {
					t.Fatal("replayed")
				}
				return
			}
			c.mustPost(route, map[string]any{}, 409)
			if target.server.ExecCountFor(sshclient.FileWriteCommand) != 0 {
				t.Fatal("unauthorized write")
			}
		})
	}
}
