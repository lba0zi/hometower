package acceptance

import (
	"github.com/lba0zi/hometower/internal/keyring"
	"testing"
)

func TestTeamOwner(t *testing.T) {
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	a, _ := newIsolatedSSH(t)
	b, _ := newIsolatedSSH(t)
	one, two := managedDevice(t, c, a), managedDevice(t, c, b)
	client, token := c.newClient("reader")
	_, other := c.newClient("other")
	const path = "/api/local/team"
	version := func() any { return c.mustGet(path, 200)["version"] }
	args := map[string]any{"device_id": one, "operation": "disk_usage"}
	if c.callCode(token, "request_access", args) == "ok" {
		t.Fatal("invisible device")
	}
	q := map[string]any{"action": "batch", "mode": "hour", "client": client, "devices": []string{one, "invalid"}, "operations": []string{"device_profile"}, "version": version()}
	c.mustPost(path, q, 400)
	if c.callCode(token, "request_access", args) == "ok" {
		t.Fatal("partial grant")
	}
	q["devices"] = []string{one, two}
	q["operations"] = []string{"command_run"}
	c.mustPost(path, q, 400)
	q["operations"] = []string{"device_profile"}
	if c.mustPost(path, q, 200)["changed"] != float64(2) {
		t.Fatal("invalid count")
	}
	c.mustPost(path, q, 409)
	for _, id := range []string{one, two} {
		if c.callCode(token, "device_profile", map[string]any{"device_id": id}) != "ok" {
			t.Fatal("missing profile")
		}
	}
	request := func() any { return c.mustCall(token, "request_access", args)["data"].(map[string]any)["requestId"] }
	args["purpose"] = "untrusted arbitrary text"
	if c.callCode(token, "request_access", args) == "ok" {
		t.Fatal("unrestricted purpose")
	}
	args["purpose"] = "diagnosis"
	id := request()
	if c.mustGet(path, 200)["pending"].([]any)[0].(map[string]any)["purpose"] != "diagnosis" {
		t.Fatal("missing review context")
	}
	args["purpose"] = "inspection"
	if c.callCode(token, "request_access", args) == "ok" {
		t.Fatal("replaced context under review")
	}
	args["purpose"] = "diagnosis"
	if id != request() {
		t.Fatal("not deduplicated")
	}
	lookup := map[string]any{"request_id": id}
	if c.callCode(other, "access_status", lookup) == "ok" {
		t.Fatal("cross-client access")
	}
	decision := map[string]any{"action": "approve", "version": version(), "id": id}
	c.mustPost(path, decision, 200)
	c.mustPost(path, decision, 409)
	if c.mustCall(token, "access_status", lookup)["data"].(map[string]any)["status"] != "approved" {
		t.Fatal("not approved")
	}
	if c.callCode(token, "device_profile", map[string]any{"device_id": one}) != "ok" {
		t.Fatal("old rule lost")
	}
	args["operation"] = "command_run"
	id = request()
	c.mustPost(path, map[string]any{"action": "deny", "version": version(), "id": id}, 200)
	if c.mustCall(token, "access_status", map[string]any{"request_id": id})["data"].(map[string]any)["status"] != "denied" {
		t.Fatal("not denied")
	}
	id = request()
	c.mustPost("/api/local/clients/"+client+"/pause", struct{}{}, 200)
	c.mustPost("/api/local/clients/"+client+"/resume", struct{}{}, 200)
	c.mustPost(path, map[string]any{"action": "approve", "version": version(), "id": id}, 409)
	state := c.mustGet(path, 200)
	if len(state["pending"].([]any)) != 0 || len(state["stats"].([]any)) == 0 {
		t.Fatal("team summary")
	}
}
