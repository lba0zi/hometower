package acceptance

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/agentclient"
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/mcp"
	"github.com/lba0zi/hometower/internal/ownercheck"
	"github.com/lba0zi/hometower/internal/server"
)

// Exercise the actual MCP JSON-RPC framing, projection, loopback adapter,
// HTTP grant gate and owner review with a synthetic, command-mapped SSH server.
func TestOperationProposalsMCPToOwnerHTTP(t *testing.T) {
	dir := t.TempDir()
	ring := keyring.NewMemory()
	c := startM2Console(t, dir, ring, m2Options{})
	defer func() { c.stop() }()
	host, _ := newIsolatedSSH(t)
	id := managedDevice(t, c, host)
	c.whitelist(id, []string{"/"}, []string{"a"})
	cid, token := c.newClient("operator helper")
	observer, other := c.newClient("independent helper")
	for _, client := range []string{cid, observer} {
		c.mustPost("/api/local/grants", map[string]any{"clientId": client, "deviceId": id,
			"actions": []string{"service_control", "process_terminate", "processes_list"},
			"access":  map[string]any{"rules": []map[string]any{{"action": "processes_list", "mode": "permanent"}}}}, 200)
	}
	c.stop()
	codesDir := filepath.Join(t.TempDir(), "owner")
	codes, e := ownercheck.Generate(codesDir)
	if e != nil {
		t.Fatal(e)
	}
	t.Setenv("HOMETOWER_OWNER_CODES", codesDir)
	c = startM2Console(t, dir, ring, m2Options{})
	client, e := agentclient.New(c.base, token)
	if e != nil {
		t.Fatal(e)
	}
	adapter := mcp.NewLocal(client)
	decoder := standaloneDriver{t: t}
	call := func(tool string, args map[string]any) map[string]any {
		t.Helper()
		var in, out bytes.Buffer
		if e := json.NewEncoder(&in).Encode(map[string]any{"jsonrpc": "2.0", "method": "tools/call", "id": 1, "params": map[string]any{"name": tool, "arguments": args}}); e != nil {
			t.Fatal(e)
		}
		if e := adapter.Serve(t.Context(), &in, &out); e != nil {
			t.Fatal(e)
		}
		var response map[string]any
		if e := json.NewDecoder(&out).Decode(&response); e != nil {
			t.Fatal(e)
		}
		return decoder.callResult(response)
	}
	deniedRead := call("system_health", map[string]any{"device_id": id})
	failure, _ := deniedRead["failure"].(map[string]any)
	hint, _ := failure["nextStep"].(string)
	if !strings.Contains(hint, "requestId as request_id") || !strings.HasSuffix(hint, "Do not resubmit a denied request automatically.") {
		t.Fatalf("incomplete guidance after MCP projection: %v", deniedRead)
	}
	const api = "/api/local/operations"
	decide := func(rid, action, confirm, code string, want int) map[string]any {
		t.Helper()
		args := map[string]any{"id": rid, "action": action, "confirm": confirm}
		if action == "deny" {
			args["reason"] = "risk"
		}
		raw, _ := json.Marshal(args)
		r, e := http.NewRequest(http.MethodPost, c.base+api, bytes.NewReader(raw))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set(server.CSRFHeader, c.token)
		r.Header.Set("X-HomeTower-Owner-Code", code)
		res, e := c.client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		var result map[string]any
		if e = json.NewDecoder(res.Body).Decode(&result); e != nil {
			t.Fatal(e)
		}
		if res.StatusCode != want {
			t.Fatalf("%s got %d, want %d (%v)", action, res.StatusCode, want, result)
		}
		return result
	}
	check := func(rid, status string) {
		t.Helper()
		args := map[string]any{"request_id": rid}
		r := call("approval_status", args)
		if r["ok"] != true || r["data"].(map[string]any)["status"] != status {
			t.Fatalf("expected %s, got %v", status, r)
		}
		if c.callCode(other, "approval_status", args) == "ok" {
			t.Fatal("another client read status")
		}
	}
	const boot = "00000000-0000-0000-0000-000000000001"
	const restart = "env LC_ALL=C systemctl --no-ask-password restart -- a.service"
	signal := fmt.Sprintf(executor.ProcessCheckFormat, 33, 1000, boot, "97", "worker", 1)
	host.server.SetOutput("env LC_ALL=C systemctl show --no-pager --property=Id,LoadState,ActiveState -- a.service", "Id=a.service\nLoadState=loaded\nActiveState=active\n")
	host.server.SetOutput(restart, "")
	host.server.SetOutput(executor.ProcessListCommand, boot+"\n1000\nyes\n2 0 S 123 1 root\n33 1000 S 3000 97 worker\n")
	host.server.SetOutput(fmt.Sprintf(executor.ProcessCheckFormat, 33, 1000, boot, "97", "worker", 0), "preview\n")
	host.server.SetOutput(signal, "verified\n")
	if call("service_control", map[string]any{"device_id": id, "service": "outside", "operation": "restart"})["ok"] == true {
		t.Fatal("unlisted service")
	}
	for i, action := range []string{"service_control", "process_terminate"} {
		sent := []string{restart, signal}[i]
		submit := func() string {
			t.Helper()
			args := map[string]any{"device_id": id, "service": "a", "operation": "restart"}
			if action == "process_terminate" {
				list := call("processes_list", map[string]any{"device_id": id})
				if list["ok"] != true {
					t.Fatal(list)
				}
				rows := list["data"].(map[string]any)["processes"].([]any)
				if len(rows) != 2 || rows[0].(map[string]any)["processHandle"] != nil {
					t.Fatal(rows)
				}
				h, _ := rows[1].(map[string]any)["processHandle"].(string)
				args = map[string]any{"device_id": id, "process_handle": h}
				if h == "" || c.callCode(other, action, args) == "ok" {
					t.Fatal("missing or transferable handle")
				}
			}
			before := host.server.ExecCount()
			res := call(action, args)
			if res["ok"] != true {
				t.Fatal(res)
			}
			rid := res["data"].(map[string]any)["requestId"].(string)
			if !strings.HasPrefix(rid, "ops-") || !strings.Contains(fmt.Sprint(c.mustGet(api, 200)), rid) {
				t.Fatal(res)
			}
			check(rid, "pending")
			if call(action, args)["ok"] == true || host.server.ExecCount() != before {
				t.Fatal("accepted duplicate or proposal dispatched before review")
			}
			return rid
		}
		denied := submit()
		decide(denied, "deny", "", "", 200)
		check(denied, "denied")
		decide(denied, "preview", "", "", 409)
		rid := submit()
		preview := decide(rid, "preview", "", "", 200)
		ticket, ok := preview["confirm"].(string)
		if !ok || ticket == "" || strings.Contains(fmt.Sprint(c.mustGet(api, 200)), ticket) {
			t.Fatal("missing or leaked review token")
		}
		check(rid, "preview")
		decide(rid, "confirm", ticket, "", 428)
		decide(rid, "confirm", ticket, "invalid", 403)
		decide(rid, "confirm", "mismatch", codes[4*i], 409)
		if host.server.ExecCountFor(sent) != 0 {
			t.Fatal("sent before confirmation")
		}
		decide(rid, "confirm", ticket, codes[4*i+1], 200)
		check(rid, "verified")
		decide(rid, "confirm", ticket, codes[4*i+1], 403)
		decide(rid, "confirm", ticket, codes[4*i+2], 409)
		if host.server.ExecCountFor(sent) != 1 {
			t.Fatal("confirmation did not execute exactly once")
		}
		audit := fmt.Sprint(c.mustGet("/api/local/audit", 200))
		if !strings.Contains(audit, rid) || !strings.Contains(audit, action) || strings.Contains(audit, ticket) {
			t.Fatal("audit missing or ticket exposed")
		}
	}
}
