package acceptance

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/ownercheck"
	"github.com/lba0zi/hometower/internal/server"
)

func TestAgentFileProposalWorkflow(t *testing.T) {
	t.Run("standard", func(t *testing.T) { fileProposalWorkflow(t, false) })
	t.Run("owner codes", func(t *testing.T) { fileProposalWorkflow(t, true) })
}

func fileProposalWorkflow(t *testing.T, stepUp bool) {
	target, _ := newIsolatedSSH(t)
	target.server.EnableSFTP()
	dir, ring := t.TempDir(), keyring.NewMemory()
	c := startM2Console(t, dir, ring, m2Options{})
	defer func() { c.stop() }()
	id := managedDevice(t, c, target)
	cid, token := c.newClient("writer")
	other, observer := c.newClient("observer")
	c.grant(other, id, "device_profile")
	base := "/api/local/devices/" + id
	request := func(api, action string, args map[string]any, status int) map[string]any {
		t.Helper()
		args["action"] = action
		args["version"] = c.mustGet(base, 200)["inspection"].(map[string]any)["version"]
		return c.mustPost(base+"/"+api, args, status)
	}
	add := func(rw bool) any {
		return request("directories", "add", map[string]any{"path": "/config", "writable": rw}, 200)["directories"].([]any)[0].(map[string]any)["id"]
	}
	const filename = "review-fixture.txt"
	const content = "unlogged-data-marker\n"
	const api = "/api/local/file-proposals"
	const upload = "file_upload"
	const del = "file_delete"
	const restore = "file_restore"
	grant := func(root any, mode string, status int) {
		t.Helper()
		ops := []string{upload, del, restore}
		var rules []map[string]any
		for _, action := range ops {
			rules = append(rules, map[string]any{"action": action, "mode": mode, "rootId": root})
		}
		c.mustPost("/api/local/grants", map[string]any{"deviceId": id, "clientId": cid, "actions": ops, "access": map[string]any{"expectedVersion": "", "rules": rules}}, status)
	}
	readonly := add(false)
	grant(readonly, "ask", 400)
	request("directories", "remove", map[string]any{"id": readonly}, 200)
	root := add(true)
	grant(root, "permanent", 400)
	grant("", "ask", 400)
	grant(root, "ask", 200)
	var codes []string
	if stepUp {
		c.stop()
		owner := filepath.Join(t.TempDir(), "codes")
		var err error
		codes, err = ownercheck.Generate(owner)
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOMETOWER_OWNER_CODES", owner)
		c = startM2Console(t, dir, ring, m2Options{})
	}
	plain := map[string]any{"device_id": id, "name": filename}
	if c.callCode(observer, del, plain) == "ok" || c.callCode(token, "directory_list", map[string]any{"device_id": id}) == "ok" {
		t.Fatal("implicit grant")
	}
	for _, bad := range []string{"../outside", "/config/other", ".hidden", "key.pem", "hello\nworld", "name/child"} {
		if c.callCode(token, upload, map[string]any{"device_id": id, "name": bad, "content": "test"}) == "ok" {
			t.Fatal("bad path")
		}
	}
	if c.callCode(token, del, map[string]any{"device_id": id, "name": filename, "approval_request_id": "spoof"}) == "ok" {
		t.Fatal("approval injection")
	}
	submit := func(action string) string {
		t.Helper()
		args := map[string]any{"device_id": id, "name": filename}
		if action == upload {
			args["content"] = content
		}
		out := c.mustCall(token, action, args)
		if out["ok"] != true || strings.Contains(fmt.Sprint(out), filename) || strings.Contains(fmt.Sprint(out), content) {
			t.Fatal(out)
		}
		receipt := out["data"].(map[string]any)
		if receipt["status"] != "pending_approval" {
			t.Fatal(out)
		}
		rid := receipt["requestId"].(string)
		if c.callCode(observer, "change_status", map[string]any{"request_id": rid}) == "ok" {
			t.Fatal("status leak")
		}
		if !strings.Contains(fmt.Sprint(c.mustGet(api, 200)), rid) {
			t.Fatal("not queued")
		}
		return rid
	}
	decide := func(rid, action string, ticket any, expect int) map[string]any {
		t.Helper()
		return c.mustPost(api, map[string]any{"id": rid, "action": action, "token": ticket}, expect)
	}
	check := func(present bool) {
		t.Helper()
		data := request("sftp", "list", map[string]any{"rootId": root}, 200)
		if data["outcome"] != "ok" || strings.Contains(fmt.Sprint(data), filename) != present {
			t.Fatal(data)
		}
	}
	for idx, op := range []string{upload, del, restore} {
		rid := submit(op)
		check(op == del)
		if !stepUp {
			decide(rid, "confirm", "fake", 409)
		}
		view := decide(rid, "preview", "", 200)
		field := "after"
		if op == del {
			field = "before"
		}
		if view[field] != content || view["status"] != "preview" {
			t.Fatal(view)
		}
		if stepUp {
			run := func(code string, want int) {
				raw, _ := json.Marshal(map[string]any{"id": rid, "action": "confirm", "token": view["token"]})
				r, e := http.NewRequest("POST", c.base+api, bytes.NewReader(raw))
				if e != nil {
					t.Fatal(e)
				}
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set(server.CSRFHeader, c.token)
				r.Header.Set("X-HomeTower-Owner-Code", code)
				resp, e := c.client.Do(r)
				if e != nil {
					t.Fatal(e)
				}
				defer resp.Body.Close()
				if resp.StatusCode != want {
					t.Fatalf("%s got %d want %d", op, resp.StatusCode, want)
				}
			}
			run("", 428)
			run("invalid", 403)
			run(codes[idx], 200)
			run(codes[idx], 403)
			check(op != del)
			continue
		}
		// Two open owner tabs may submit the same token at once.
		results := make(chan int, 2)
		for range 2 {
			go func() {
				code := 0
				defer func() { results <- code }()
				status, out := c.do("POST", api, map[string]any{"id": rid, "action": "confirm", "token": view["token"]})
				if status == 200 && out["status"] != "completed" {
					return
				}
				code = status
			}()
		}
		first, second := <-results, <-results
		if !(first == 200 && second == 409 || first == 409 && second == 200) {
			t.Fatal("confirmation must be unique", first, second)
		}
		decide(rid, "confirm", view["token"], 409)
		check(op != del)
		if status := c.mustCall(token, "change_status", map[string]any{"request_id": rid}); !strings.Contains(fmt.Sprint(status), "completed") {
			t.Fatal(status)
		}
	}
	if stepUp {
		return
	}
	denied := submit(del)
	decide(denied, "deny", "", 200)
	decide(denied, "preview", "", 409)
	rid := submit(del)
	preview := decide(rid, "preview", "", 200)
	// An owner cannot submit a proposal token to the generic file endpoint.
	request("sftp", "delete", map[string]any{"name": filename, "rootId": root, "confirm": preview["token"]}, 409)
	c.mustPost("/api/local/grants/revoke", map[string]any{"deviceId": id, "clientId": cid}, 200)
	decide(rid, "confirm", preview["token"], 409)
	check(true)
	if c.callCode(token, "change_status", map[string]any{"request_id": rid}) == "ok" {
		t.Fatal("revoked status")
	}
	events := fmt.Sprint(c.mustGet("/api/local/audit", 200))
	if !strings.Contains(events, upload) || strings.Contains(events, filename) || strings.Contains(events, "unlogged-data-marker") || strings.Contains(events, "/config") {
		t.Fatal("audit missing or contains private data")
	}
}
