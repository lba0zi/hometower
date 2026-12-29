package acceptance

import (
	"sync"
	"testing"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/keyring"
)

// A use is reserved when admitted, including cache hits and remote failures.
// Restart the HTTP controller twice to check that neither restart resets it.
func TestLimitedReadsAcrossRestart(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	ring, dir := keyring.NewMemory(), t.TempDir()
	start := func() *localConsole {
		t.Helper()
		c := startM2Console(t, dir, ring, m2Options{})
		c.stop = sync.OnceFunc(c.stop)
		t.Cleanup(c.stop)
		return c
	}
	c := start()
	id := managedDevice(t, c, target)
	cid, token := c.newClient("limited reads")
	const action = "system_health"
	c.mustPost("/api/local/grants", map[string]any{
		"deviceId": id, "clientId": cid, "actions": []string{action},
		"access": map[string]any{"expectedVersion": "", "rules": []map[string]any{{"action": action, "mode": "limited", "newUses": 5}}},
	}, 200)
	cmd := executor.SystemHealthCommand(false)
	check := func(uses, runs int) {
		t.Helper()
		g, e := c.ledger.Grant(cid, id)
		rule, ok := g.Rule(action, "")
		if e != nil || !ok || rule.Mode != domain.AccessLimited || rule.Remaining != uses || target.server.ExecCountFor(cmd) != runs {
			t.Fatalf("want %d remaining and %d SSH runs, got %+v and %d: %v", uses, runs, rule, target.server.ExecCountFor(cmd), e)
		}
	}
	args := map[string]any{"device_id": id}
	sample := func(cached bool) {
		t.Helper()
		r := c.mustCall(token, action, args)
		if r["ok"] != true || r["auditWritten"] != true || (r["cached"] == true) != cached {
			t.Fatal(r)
		}
	}
	target.server.SetOutput(cmd, healthReply)
	if code := c.callCode(token, action, map[string]any{"device_id": id, "command": "status"}); code != "invalid_args" {
		t.Fatal(code)
	}
	check(5, 0)
	sample(false)
	check(4, 1)
	sample(true)
	check(3, 1)
	target.server.SetOutput(cmd, "malformed sample")
	r := c.mustCall(token, action, map[string]any{"device_id": id, "fresh": true})
	if r["ok"] == true || r["auditWritten"] != true || r["cached"] == true {
		t.Fatal(r)
	}
	check(2, 2)

	c.stop()
	c = start()
	check(2, 2)
	target.server.SetOutput(cmd, healthReply)
	sample(false)
	check(1, 3)
	sample(true)
	check(0, 3)
	deny := func() {
		t.Helper()
		if code := c.callCode(token, action, args); code != "denied_not_authorized" {
			t.Fatal(code)
		}
		check(0, 3)
	}
	deny()
	c.stop()
	c = start()
	deny()
}
