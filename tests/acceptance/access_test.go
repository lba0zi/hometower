package acceptance

import (
	"net/http"
	"testing"

	"github.com/lba0zi/hometower/internal/keyring"
)

func TestLocalReadAuthorization(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	dir := t.TempDir()
	ring := keyring.NewMemory()
	c := startM2Console(t, dir, ring, m2Options{})
	defer func() { c.stop() }()
	d := managedDevice(t, c, target)
	services := []string{"demo-agent", "backup.timer", "other.service"}
	c.whitelist(d, []string{"/"}, services)
	a, token := c.newClient("A")
	b, tokenB := c.newClient("B")
	c.grant(b, d, "service_health")
	const action = "service_health"
	args := serviceArgs(d, "demo-agent")
	rules := []map[string]any{
		{"action": action, "service": services[0], "mode": "permanent"},
		{"action": action, "service": services[1], "mode": "ask"},
		{"action": action, "service": services[2], "mode": "deny"},
		{"action": "disk_usage", "mode": "ask"},
	}
	grant := c.mustPost("/api/local/grants", map[string]any{
		"deviceId": d, "clientId": a, "actions": []string{action, "disk_usage"},
		"access": map[string]any{"expectedVersion": "", "rules": rules},
	}, http.StatusOK)["grant"].(map[string]any)
	if len(grant["accessRules"].([]any)) != 4 {
		t.Fatal("missing access rules")
	}
	for i := 0; i < 2; i++ {
		if i == 1 {
			c.stop()
			c = startM2Console(t, dir, ring, m2Options{})
		}
		res := c.mustCall(token, action, args)
		if res["decision"] != "auto_allowed" || res["auditWritten"] != true || res["ok"] != true || res["approval"] != nil {
			t.Fatalf("automatic service read: %v", res)
		}
	}
	if len(c.mustGet("/api/local/approvals", 200)["approvals"].([]any)) != 0 {
		t.Fatal("automatic query opened approvals")
	}
	if code := c.callCode(tokenB, action, args); code != "approval_pending" {
		t.Fatal("client isolation", code)
	}
	if code := c.callCode(token, action, serviceArgs(d, services[2])); code != "denied_not_authorized" {
		t.Fatal("disabled service", code)
	}
	pending := c.mustCall(token, action, serviceArgs(d, services[1]))
	id := stringOf(t, pending, "requestId")
	c.approve(id)
	wrong := serviceArgs(d, services[0])
	wrong["approval_request_id"] = id
	if code := c.callCode(token, action, wrong); code != "not_found" {
		t.Fatal("explicit id bypass", code)
	}
	if target.server.ServiceExecCount() != 2 {
		t.Fatal("unexpected execution")
	}
	check := c.mustCall(token, "connection_check", nil)
	ops := check["data"].(map[string]any)["devices"].([]any)[0].(map[string]any)["operations"].([]any)
	op := ops[0].(map[string]any)
	if op["approvalVaries"] != true || op["approvalRequired"] != true {
		t.Fatal("wrong mixed-mode preview", op)
	}
	disk := map[string]any{"device_id": d, "mount": "/"}
	p := c.mustCall(token, "disk_usage", disk)
	diskID := stringOf(t, p, "requestId")
	c.approve(diskID)
	disk["approval_request_id"] = diskID
	if code := c.callCode(token, "disk_usage", disk); code != "ok" {
		t.Fatal("disk approval", code)
	}
	if code := c.callCode(token, "disk_usage", disk); code != "denied_approval_replayed" {
		t.Fatal("disk replay", code)
	}
	post := func(path string) { c.mustPost("/api/local/"+path, map[string]any{}, http.StatusOK) }
	post("clients/" + a + "/pause")
	if status, _ := c.agentCall(token, action, args); status != http.StatusForbidden {
		t.Fatal("client pause ignored")
	}
	post("clients/" + a + "/resume")
	post("devices/" + d + "/pause")
	if code := c.callCode(token, action, args); code != "denied_device_paused" {
		t.Fatal("device pause ignored", code)
	}
	post("devices/" + d + "/resume")
	post("emergency-stop")
	if code := c.callCode(token, action, args); code == "ok" {
		t.Fatal("stop ignored")
	}
	post("emergency-stop/reset")
	c.whitelist(d, []string{"/"}, append(services, "new.service"))
	if code := c.callCode(token, action, serviceArgs(d, "new.service")); code != "approval_pending" {
		t.Fatal("new service inherited permission", code)
	}
	c.whitelist(d, []string{"/"}, services[1:])
	c.whitelist(d, []string{"/"}, services)
	if code := c.callCode(token, action, args); code != "approval_pending" {
		t.Fatal("removed permission revived", code)
	}
	c.mustPost("/api/local/grants/revoke", map[string]any{"deviceId": d, "clientId": a}, http.StatusOK)
	if code := c.callCode(token, action, args); code != "denied_grant_revoked" {
		t.Fatal("revocation", code)
	}
	if target.server.ServiceExecCount() != 2 || target.server.DiskUsageExecCount() != 1 {
		t.Fatal("denied call dispatched")
	}
}
