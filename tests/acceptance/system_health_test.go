package acceptance

import (
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/keyring"
	"net/http"
	"testing"
)

const healthReply = `time0 500
cpu0 100 0 20 0 0 0 0 0
time1 501
cpu1 130 0 20 70 0 0 0 0
cores 2
load 0.2 0.1 0.2
MemTotal: 8000
MemAvailable: 4000
done
root 250 50 200
`

func TestHealthGrantAndRootAreIndependent(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	id := managedDevice(t, c, target)
	a, token := c.newClient("health")
	b, other := c.newClient("profile")
	args := map[string]any{"device_id": id}
	c.grant(b, id, "device_profile", "disk_usage")
	c.grant(a, id, "system_health")
	before := target.server.ExecCount()
	if code := c.callCode(other, "system_health", args); code != "denied_not_authorized" {
		t.Fatal(code)
	}
	if code := c.callCode(token, "system_health", map[string]any{"device_id": id, "command": "status"}); code != "invalid_args" {
		t.Fatal(code)
	}
	if code := c.callCode(token, "disk_usage", args); code != "denied_not_authorized" {
		t.Fatal(code)
	}
	if code := c.callCode(token, "service_health", serviceArgs(id, "demo-agent")); code != "denied_not_authorized" {
		t.Fatal(code)
	}
	if target.server.ExecCount() != before {
		t.Fatal("denied operation reached SSH")
	}
	for _, root := range []bool{false, true} {
		target.server.SetOutput(executor.SystemHealthCommand(root), healthReply)
	}
	check := func(root bool) {
		t.Helper()
		cmd := executor.SystemHealthCommand(root)
		n := target.server.ExecCountFor(cmd)
		res := c.mustCall(token, "system_health", args)
		if res["ok"] != true || res["auditWritten"] != true || target.server.ExecCountFor(cmd) != n+1 {
			t.Fatalf("expected one audited probe: %v", res)
		}
		h := res["data"].(map[string]any)["health"].(map[string]any)
		if h["cpuBusyPercent"] != 30.0 || (h["root"] != nil) != root || h["sampledAtUnixMs"] == nil {
			t.Fatal(h)
		}
	}
	c.whitelist(id, []string{"/"}, nil)
	check(false)
	c.whitelist(id, []string{"/var"}, nil)
	c.grant(a, id, "system_health", "disk_usage")
	check(false)
	c.whitelist(id, []string{"/"}, nil)
	check(true)
	before = target.server.ExecCount()
	c.mustPost("/api/local/devices/"+id+"/pause", map[string]any{}, http.StatusOK)
	if code := c.callCode(token, "system_health", args); code != "denied_device_paused" {
		t.Fatal(code)
	}
	c.mustPost("/api/local/devices/"+id+"/resume", map[string]any{}, http.StatusOK)
	c.mustPost("/api/local/grants/revoke", map[string]any{"clientId": a, "deviceId": id}, http.StatusOK)
	if code := c.callCode(token, "system_health", args); code != "denied_grant_revoked" {
		t.Fatal(code)
	}
	if target.server.ExecCount() != before {
		t.Fatal("blocked operation reached SSH")
	}
}
