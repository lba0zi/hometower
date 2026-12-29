package acceptance

import (
	"fmt"
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/keyring"
	"strings"
	"testing"
	"time"
)

func TestTaskLedger(t *testing.T) {
	dir := t.TempDir()
	ring := keyring.NewMemory()
	c := startM2Console(t, dir, ring, m2Options{})
	defer func() { c.stop() }()
	a, _ := newIsolatedSSH(t)
	b, _ := newIsolatedSSH(t)
	x, y := managedDevice(t, c, a), managedDevice(t, c, b)
	cmd := executor.SystemHealthCommand(false)
	a.server.SetOutput(cmd, healthReply)
	b.server.SetOutput(cmd, healthReply)
	const path = "/api/local/tasks"
	get := func() map[string]any { return c.mustGet(path, 200)["tasks"].([]any)[0].(map[string]any) }
	version := func(id string) any {
		return c.mustGet("/api/local/devices/"+id, 200)["inspection"].(map[string]any)["version"]
	}
	versions := map[string]any{x: version(x), y: "stale"}
	q := map[string]any{"action": "inspect", "versions": versions, "order": []string{x, y}, "parallel": 2}
	c.mustPost(path, q, 409)
	if a.server.ExecCountFor(cmd) > 0 {
		t.Fatal("partial dispatch")
	}
	versions[y] = version(y)
	id := c.mustPost(path, q, 200)["id"]
	for end := time.Now().Add(time.Second * 5); get()["state"] == "running"; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timeout")
		}
	}
	if r := get(); r["state"] != "success" || len(r["targets"].([]any)) != 2 {
		t.Fatal(r)
	}
	c.mustPost(path, map[string]any{"action": "cancel", "id": id}, 409)
	c.stop()
	c = startM2Console(t, dir, ring, m2Options{})
	if get()["id"] != id || a.server.ExecCountFor(cmd) != 1 || b.server.ExecCountFor(cmd) != 1 {
		t.Fatal("history lost or task replayed")
	}
}

func TestInsightsRequireSeparateGrants(t *testing.T) {
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	host, _ := newIsolatedSSH(t)
	id := managedDevice(t, c, host)
	c.whitelist(id, []string{"/"}, []string{"demo-agent"})
	cid, token := c.newClient("viewer")
	c.grant(cid, id, "device_profile", "system_health")
	start := host.server.ExecCount()
	actions := []string{"services_list", "resource_history", "network_status", "alerts_list"}
	for _, a := range actions {
		if c.callCode(token, a, map[string]any{"device_id": id}) != "denied_not_authorized" {
			t.Fatal(a)
		}
	}
	c.grant(cid, id, actions...)
	for _, a := range actions {
		args := map[string]any{"device_id": id}
		if got := c.callCode(token, a, args); got != "approval_pending" {
			t.Fatal(a, got)
		}
		rid := c.pendingRequest(cid, id, "")
		c.approve(rid)
		args["approval_request_id"] = rid
		r := c.mustCall(token, a, args)
		if r["ok"] != true || r["auditWritten"] != true {
			t.Fatal(r)
		}
		if c.callCode(token, a, args) == "ok" {
			t.Fatal("reused approval", a)
		}
	}
	if host.server.ExecCount() != start {
		t.Fatal("unexpected ssh")
	}
}

func TestScopedDiagnostics(t *testing.T) {
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	host, _ := newIsolatedSSH(t)
	id := managedDevice(t, c, host)
	cid, token := c.newClient("viewer")
	_, other := c.newClient("observer")
	c.grant(cid, id, "system_logs", "device_hardware", "processes_list")
	for _, row := range []struct{ name, cmd, output, want string }{
		{"system_logs", executor.JournalCommand, "failed unit\npassword=private-marker\n", "failed unit"},
		{"device_hardware", executor.HardwareCommand, "HT_INFO\nkernel Linux\narch testarch\naddr private-marker\nHT_END\n", "testarch"},
		{"processes_list", executor.ProcessListCommand, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n1000\nyes\n42 1000 S 1234 512 demo\n", "demo"},
	} {
		host.server.SetOutput(row.cmd, row.output)
		args := map[string]any{"device_id": id}
		if got := c.callCode(other, row.name, args); got == "ok" {
			t.Fatal("cross-client read")
		}
		if got := c.callCode(token, row.name, args); got != "approval_pending" {
			t.Fatal(row.name, got)
		}
		if host.server.ExecCountFor(row.cmd) != 0 {
			t.Fatal("early execution")
		}
		rid := c.pendingRequest(cid, id, "")
		c.approve(rid)
		args["approval_request_id"] = rid
		r := c.mustCall(token, row.name, args)
		body := fmt.Sprint(r["data"])
		if r["ok"] != true || r["auditWritten"] != true || !strings.Contains(body, row.want) || strings.Contains(body, "private-marker") || strings.Contains(body, "uid:") || strings.Contains(body, "ref:") {
			t.Fatal(r)
		}
		if c.callCode(token, row.name, args) == "ok" || host.server.ExecCountFor(row.cmd) != 1 {
			t.Fatal("replay")
		}
	}
}

func TestClientTaskLifecycle(t *testing.T) {
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	host, _ := newIsolatedSSH(t)
	id := managedDevice(t, c, host)
	cid, token := c.newClient("viewer")
	_, other := c.newClient("observer")
	c.grant(cid, id, "system_health")
	cmd := executor.SystemHealthCommand(false)
	host.server.SetOutput(cmd, healthReply)
	if c.callCode(token, "task_create", map[string]any{"device_id": id, "operation": "command_run"}) == "ok" {
		t.Fatal("accepted write")
	}
	submit := func() map[string]any {
		r := c.mustCall(token, "task_create", map[string]any{"device_id": id, "operation": "system_health"})
		if !r["ok"].(bool) {
			t.Fatal(r)
		}
		return map[string]any{"task_id": r["data"].(map[string]any)["taskId"]}
	}
	wait := func(q map[string]any, want string) {
		for end := time.Now().Add(time.Second * 5); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			data := c.mustCall(token, "task_status", q)["data"].(map[string]any)
			if data["status"] == "running" {
				continue
			}
			if data["status"] != want || (want == "success") != (data["data"] != nil) {
				t.Fatal(data)
			}
			return
		}
		t.Fatal("timeout")
	}
	q := submit()
	for _, name := range []string{"task_status", "task_cancel"} {
		if c.callCode(other, name, q) == "ok" {
			t.Fatal("cross-client")
		}
	}
	wait(q, "success")
	host.server.SetDelay(cmd, 2*time.Second)
	q2 := submit()
	c.mustCall(token, "task_cancel", q2)
	wait(q2, "canceled")
	c.grant(cid, id, "device_profile")
	if c.callCode(token, "task_status", q) == "ok" {
		t.Fatal("old receipt")
	}
}
