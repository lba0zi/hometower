package acceptance

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/keyring"
)

// The mapped service state follows the actual temporary configuration file.
// Exercise reads, proposal, owner decision, verification and recovery.
func TestFullIncident(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux pilot fixture")
	}
	if _, e := exec.LookPath("python3"); e != nil {
		t.Skip("fixture needs Python 3")
	}
	target, _ := newIsolatedSSH(t)
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	id := managedDevice(t, c, target)
	c.whitelist(id, []string{"/"}, []string{"demo-agent"})
	file, ref := pilot(t, c, target, id)
	cid, token := c.newClient("test-operations")
	c.grant(cid, id, "system_health", "service_health", "config_update", "system_logs", "device_profile")
	target.server.SetOutput(executor.SystemHealthCommand(false), healthReply)
	args := map[string]any{"device_id": id}
	check := func(action string, in map[string]any) map[string]any {
		t.Helper()
		x := c.mustCall(token, action, in)
		if x["resultCode"] == "approval_pending" {
			c.approve(stringOf(t, x, "requestId"))
			x = c.mustCall(token, action, in)
		}
		if x["ok"] != true {
			t.Fatal(x)
		}
		return x
	}
	check("system_health", args)
	service := func(want string) {
		t.Helper()
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		state := "failed"
		if string(data) == living {
			state = "active"
		}
		if state != want {
			t.Fatal(state, want)
		}
		target.server.SetOutput(executor.ServiceCommandPrefix+"demo-agent", "Id=demo-agent.service\nActiveState="+state+"\nUnitFileState=enabled\n")
		a := serviceArgs(id, "demo-agent")
		a["fresh"] = true
		x := check("service_health", a)
		if !strings.Contains(fmt.Sprint(x["data"]), want) {
			t.Fatal(x)
		}
		t.Log("verified service state", state)
	}
	service("failed")
	target.server.SetOutput(executor.JournalCommand, "fixture unit failed\npassword=private-marker\n")
	logs := fmt.Sprint(check("system_logs", args)["data"])
	if strings.Contains(logs, "private-marker") || !strings.Contains(logs, "fixture unit failed") {
		t.Fatal("logs")
	}
	r := check("config_update", map[string]any{"device_id": id, "file_ref": ref, "content": living})
	rid := stringOf(t, r, "requestId")
	view := c.mustGet(changes, 200)["changes"].([]any)[0].(map[string]any)
	if view["before"] != home || view["after"] != living {
		t.Fatal("diff")
	}
	service("failed")
	approve := func(rid string) {
		if c.mustPost(changes+"/"+rid+"/approve", map[string]any{}, 200)["status"] != "applied" {
			t.Fatal("apply")
		}
	}
	approve(rid)
	if check("change_status", map[string]any{"request_id": rid})["data"].(map[string]any)["readBackVerified"] != true {
		t.Fatal("readback")
	}
	service("active")
	undo := c.mustPost(changes+"/"+rid+"/restore", map[string]any{}, 200)
	approve(stringOf(t, undo, "requestId"))
	if b, e := os.ReadFile(file); e != nil || string(b) != home {
		t.Fatal("restore")
	}
	t.Log("PASS original restored")
}
