package acceptance

import (
	"fmt"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/keyring"
	"strings"
	"testing"
)

func TestRegisteredCommand(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	id := managedDevice(t, c, target)
	_, other := c.newClient("Observer")
	cid, token := c.newClient("Runner")
	c.grant(cid, id, "device_profile")
	const cmd = "uname -m"
	const op = "command_run"
	target.server.SetOutput(cmd, "testarch password=hidden-value\n")
	base := "/api/local/devices/" + id
	args := map[string]any{"device_id": id, "command_id": "arch"}
	if c.callCode(token, op, args) != string(domain.ResultDeniedNotAuthorized) {
		t.Fatal("grant required")
	}
	c.grant(cid, id, op)
	v := c.mustGet(base, 200)["inspection"].(map[string]any)["version"]
	q := map[string]any{"action": "add", "id": "arch", "version": v}
	post := func(status int) map[string]any { return c.mustPost(base+"/commands", q, status) }
	for _, bad := range []string{"uname; id", "uname\nid", "uname | cat", "uname $(id)"} {
		q["text"] = bad
		post(400)
	}
	q["text"] = cmd
	add := func() {
		q["action"] = "add"
		q["revision"] = post(200)["commands"].([]any)[0].(map[string]any)["revision"]
	}
	add()
	for _, name := range []string{"device_capabilities", "command_list"} {
		a := map[string]any{"device_id": id}
		if c.callCode(other, name, a) == "ok" {
			t.Fatal("cross client visibility")
		}
		if got := fmt.Sprint(c.mustCall(token, name, a)); !strings.Contains(got, "arch") || strings.Contains(got, cmd) {
			t.Fatal(got)
		}
	}
	if check := fmt.Sprint(c.mustCall(token, "connection_check", nil)); !strings.Contains(check, "arch") || strings.Contains(check, cmd) {
		t.Fatal(check)
	}
	args["text"] = "id"
	if c.callCode(token, op, args) != string(domain.ResultInvalidArgs) {
		t.Fatal("extra args")
	}
	delete(args, "text")
	request := func() string {
		delete(args, "approval_request_id")
		if got := c.callCode(token, op, args); got != string(domain.ResultApprovalPending) {
			t.Fatal(got)
		}
		rid := c.pendingRequest(cid, id, "arch")
		if !strings.Contains(fmt.Sprint(c.mustGet("/api/local/approvals", 200)), cmd) {
			t.Fatal("no preview")
		}
		a := map[string]any{"request_id": rid}
		if c.callCode(other, "approval_status", a) == "ok" {
			t.Fatal("cross client approval")
		}
		check := func(want string) {
			if got := c.mustCall(token, "approval_status", a)["data"].(map[string]any)["status"]; got != want {
				t.Fatal(got)
			}
		}
		check("pending")
		c.approve(rid)
		check("approved")
		return rid
	}
	rid := request()
	if c.callCode(token, op, args) == string(domain.ResultOK) || target.server.ExecCountFor(cmd) != 0 {
		t.Fatal("implicit approval")
	}
	args["approval_request_id"] = rid
	res := c.mustCall(token, op, args)
	if res["ok"] != true || !strings.Contains(fmt.Sprint(res), "testarch") || strings.Contains(fmt.Sprint(res), "hidden-value") {
		t.Fatal(res)
	}
	if c.callCode(token, op, args) != string(domain.ResultDeniedApprovalReplay) {
		t.Fatal("replay")
	}
	rid = request()
	q["action"] = "remove"
	post(200)
	add()
	args["approval_request_id"] = rid
	if c.callCode(token, op, args) == string(domain.ResultOK) || target.server.ExecCountFor(cmd) != 1 {
		t.Fatal("stale approval")
	}
	q["action"] = "preview"
	q["token"] = post(200)["token"]
	q["action"] = "run"
	if post(200)["ok"] != true {
		t.Fatal("owner run")
	}
	post(409)
	if target.server.ExecCountFor(cmd) != 2 {
		t.Fatal("unexpected run count")
	}
}

func TestOwnerPowerAndBatch(t *testing.T) {
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	a, _ := newIsolatedSSH(t)
	b, _ := newIsolatedSSH(t)
	ids := []string{managedDevice(t, c, a), managedDevice(t, c, b)}
	path := func(i int) string { return "/api/local/devices/" + ids[i] }
	requests := []map[string]any{}
	for i, target := range []*isolatedSSH{a, b} {
		target.server.SetOutput("uptime", "ready")
		v := c.mustGet(path(i), 200)["inspection"].(map[string]any)["version"]
		q := map[string]any{"action": "add", "id": "status", "version": v, "text": "uptime"}
		q["revision"] = c.mustPost(path(i)+"/commands", q, 200)["commands"].([]any)[0].(map[string]any)["revision"]
		q["action"] = "preview"
		q["token"] = c.mustPost(path(i)+"/commands", q, 200)["token"]
		q["action"] = "run"
		requests = append(requests, q)
	}
	for i, q := range requests {
		if c.mustPost(path(i)+"/commands", q, 200)["ok"] != true {
			t.Fatal("batch dispatch")
		}
		c.mustPost(path(i)+"/commands", q, 409)
	}
	for _, op := range []string{"reboot", "poweroff"} {
		cmd := "/sbin/" + op
		a.server.SetOutput(cmd, "")
		q := map[string]any{"version": requests[0]["version"], "action": "power-preview", "id": "invalid"}
		post := func(status int) map[string]any { return c.mustPost(path(0)+"/commands", q, status) }
		post(400)
		q["id"] = op
		preview := post(200)
		q["token"] = preview["token"]
		q["action"] = "power-run"
		post(400)
		q["confirm"] = op + " " + preview["code"].(string)
		q["text"] = "uptime"
		post(400)
		delete(q, "text")
		if a.server.ExecCountFor(cmd) != 0 || post(200)["ok"] != true {
			t.Fatal("power confirmation")
		}
		post(409)
		if a.server.ExecCountFor(cmd) != 1 || b.server.ExecCountFor(cmd) != 0 {
			t.Fatal("wrong target")
		}
	}
}
