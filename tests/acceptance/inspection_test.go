package acceptance

import (
	"context"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/keyring"
)

// Use real loopback SSH, not a stubbed command runner.
func TestSSHInspectionCoalescingAndIsolation(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	ring := keyring.NewMemory()
	c := startM2Console(t, t.TempDir(), ring, m2Options{})
	defer c.stop()
	d := managedDevice(t, c, target)
	c.whitelist(d, []string{"/", "/var"}, []string{"demo-agent", "other"})
	a, ta := c.newClient("Auto")
	b, tb := c.newClient("Second")
	c.grant(a, d, "system_health", "disk_usage")
	c.grant(b, d, "system_health", "disk_usage", "service_health")
	ca, _ := c.gate.Client(a)
	cb, _ := c.gate.Client(b)
	cmd := executor.SystemHealthCommand(true)
	target.server.SetOutput(cmd, healthReply)
	target.server.SetDelay(cmd, 60*time.Millisecond)
	args := map[string]any{"device_id": d}
	logins := target.server.Logins()
	results := make(chan domain.CallResult, 8)
	for i := range 8 {
		go func() {
			client := ca
			if i%2 != 0 {
				client = cb
			}
			results <- c.gate.Call(context.Background(), client, domain.ActionSystemHealth, args)
		}()
	}
	hits := 0
	for range 8 {
		r := <-results
		if !r.OK || !r.AuditWritten || r.SampledAtUnixMS <= 0 {
			t.Fatal(r)
		}
		if r.Cached {
			hits++
		}
		h := r.Data["health"].(domain.SystemHealth)
		if h.Root == nil || h.Root.TotalKiB != 250 {
			t.Fatal("missing root")
		}
		h.Root.TotalKiB = 0 // caller mutation must not affect other clients
	}
	if hits != 7 || target.server.ExecCountFor(cmd) != 1 {
		t.Fatalf("hits %d exec %d", hits, target.server.ExecCountFor(cmd))
	}
	if c.mustCall(ta, "disk_usage", args)["ok"] != true || c.mustCall(tb, "disk_usage", args)["cached"] != true {
		t.Fatal("disk result was not reused")
	}
	mount := map[string]any{"device_id": d, "mount": "/"}
	if r := c.mustCall(tb, "disk_usage", mount); r["cached"] == true || r["ok"] != true {
		t.Fatal(r)
	}
	if target.server.Logins() != logins+1 {
		t.Fatalf("wanted one login, got %d", target.server.Logins()-logins)
	}
	t.Logf("8 concurrent health reads + 3 disk reads, %d cached, %d SSH commands, %d login", hits+1, target.server.ExecCountFor(cmd)+target.server.DiskUsageExecCount(), target.server.Logins()-logins)
	if c.callCode(ta, "disk_usage", map[string]any{"device_id": d, "fresh": "yes"}) != "invalid_args" {
		t.Fatal("untyped option")
	}
	live := map[string]any{"device_id": d, "fresh": true}
	if r := c.mustCall(ta, "system_health", live); r["ok"] != true || r["cached"] == true || target.server.ExecCountFor(cmd) != 2 {
		t.Fatal(r)
	}
	ring.SetLocked(true)
	if code := c.callCode(ta, "disk_usage", args); code != "denied_keyring" {
		t.Fatal("cache bypassed keyring", code)
	}
	ring.SetLocked(false)
	target.server.SetOutput(cmd, "malformed")
	if c.mustCall(ta, "system_health", live)["ok"] == true || c.mustCall(tb, "system_health", args)["ok"] == true {
		t.Fatal("failed live sample fell back to cached success")
	}
	target.server.SetOutput(cmd, healthReply)
	target.server.Close()
	if err := target.server.Restart(); err != nil {
		t.Fatal(err)
	}
	if r := c.mustCall(ta, "system_health", live); r["ok"] != true {
		t.Fatal("closed idle transport did not reconnect", r)
	}
	c.mustPost("/api/local/emergency-stop", map[string]any{}, 200)
	c.mustPost("/api/local/emergency-stop/reset", map[string]any{}, 200)
	if r := c.mustCall(ta, "system_health", args); r["ok"] != true || r["cached"] == true {
		t.Fatal("cache survived emergency stop", r)
	}
	c.mustPost("/api/local/grants/revoke", map[string]any{"clientId": a, "deviceId": d}, 200)
	if c.callCode(ta, "system_health", args) != "denied_grant_revoked" {
		t.Fatal("cache after revocation")
	}
}

func TestManualInspectionAndOwnerPolicy(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	ring := keyring.NewMemory()
	dir := t.TempDir()
	c := startM2Console(t, dir, ring, m2Options{})
	defer func() { c.stop() }()
	d := managedDevice(t, c, target)
	c.whitelist(d, []string{"/"}, []string{"demo-agent", "backup.timer"})
	a, token := c.newClient("Agent")
	c.grant(a, d, "service_health")
	url := "/api/local/devices/" + d
	state := func() map[string]any { return c.mustGet(url, 200)["inspection"].(map[string]any) }
	card := func() map[string]any {
		return c.mustGet("/api/local/devices", 200)["inspections"].(map[string]any)[d].(map[string]any)
	}
	start := target.server.ExecCount()
	initial := card()
	if initial["mode"] != "manual" || initial["system"] != nil || initial["disk"] != nil || initial["services"] != nil {
		t.Fatal("default card invented a reading")
	}
	view := state()
	if initial["version"] == nil || initial["version"] != view["version"] || view["nextAt"] != nil ||
		view["settings"].(map[string]any)["mode"] != "manual" || target.server.ExecCount() != start {
		t.Fatal("default policy opened SSH", view)
	}
	policy := map[string]any{"mode": "custom", "services": []string{"unknown"}, "disk": true, "systemSeconds": 60, "diskSeconds": 300, "serviceSeconds": 60}
	save := map[string]any{"version": view["version"], "settings": policy}
	c.mustPost(url+"/inspection", save, 400)
	policy["services"] = []string{"demo-agent", "backup.timer"}
	policy["systemSeconds"] = 1
	c.mustPost(url+"/inspection", save, 400)
	policy["systemSeconds"] = 60
	c.mustPost(url+"/inspection", save, 200)
	c.mustPost(url+"/inspection", save, 409)
	view = state()
	if view["nextAt"] == nil || target.server.ExecCount() != start {
		t.Fatal("must wait until due")
	}
	cmd := executor.SystemHealthCommand(false)
	target.server.SetOutput(cmd, healthReply)
	logins := target.server.Logins()
	refresh := func(version any, want int) map[string]any {
		return c.mustPost(url+"/inspection/refresh", map[string]any{"version": version}, want)
	}
	refresh(initial["version"], 409)
	if target.server.ExecCount() != start || target.server.Logins() != logins {
		t.Fatal("stale card contacted the device")
	}
	view = refresh(card()["version"], 200)
	for _, span := range []string{"1h", "24h", "7d", "30d"} {
		series := c.mustGet(url+"/resources?range="+span, 200)["series"].(map[string]any)
		if series["cpu"] == nil || series["memory"] == nil || series["disk:/"] == nil {
			t.Fatalf("missing resources: %v", series)
		}
	}
	if view["lastError"] != nil || len(view["observations"].([]any)) != 4 || target.server.ExecCount() != start+4 || target.server.Logins() != logins+1 {
		t.Fatalf("expected 4 commands, one SSH login: %+v", view)
	}
	t.Log("owner: system + disk + two service reads = 4 commands over 1 pinned SSH transport")
	for range 2 {
		entry := card()
		h := entry["system"].(map[string]any)
		if entry["mode"] != "custom" || h["cpuBusyPercent"] != float64(30) || h["memoryUsedPercent"] != float64(50) ||
			h["sampledAtUnixMs"] == nil || h["interfaces"] != nil || entry["disk"].(map[string]any)["mount"] != "/" ||
			len(entry["services"].([]any)) != 2 || entry["serviceCount"] != float64(2) || entry["version"] != view["version"] {
			t.Fatal("wrong home readout", entry)
		}
	}
	if target.server.ExecCount() != start+4 || target.server.Logins() != logins+1 {
		t.Fatal("inventory refresh opened SSH or ran commands")
	}
	view = refresh(view["version"], 200)
	if target.server.ExecCount() != start+8 {
		t.Fatal("manual refresh served from cache")
	}
	// An owner's recent reading cannot replace the agent's single-use approval.
	args := serviceArgs(d, "demo-agent")
	p := c.mustCall(token, "service_health", args)
	if p["resultCode"] != "approval_pending" {
		t.Fatal("approval bypassed", p)
	}
	id := stringOf(t, p, "requestId")
	c.approve(id)
	args["approval_request_id"] = id
	if r := c.mustCall(token, "service_health", args); r["decision"] != "approved" || r["cached"] == true || target.server.ServiceExecCount() != 5 {
		t.Fatal(r)
	}
	if c.callCode(token, "service_health", args) != "denied_approval_replayed" {
		t.Fatal("replay")
	}
	c.stop()
	c = startM2Console(t, dir, ring, m2Options{})
	view = state()
	if view["nextAt"] == nil || len(view["observations"].([]any)) != 0 {
		t.Fatal("restart changed schedule or persisted samples")
	}
	if v := card(); v["mode"] != "custom" || v["nextAt"] == nil || v["system"] != nil || v["disk"] != nil || v["services"] != nil {
		t.Fatal("inventory kept volatile readings or lost saved scope")
	}
	c.mustPost(url+"/pause", map[string]any{}, 200)
	view = state()
	if view["stopped"] != true || view["nextAt"] != nil {
		t.Fatal("paused device due")
	}
	if v := card(); v["stopped"] != true || v["mode"] != "custom" || v["nextAt"] != nil || v["version"] != nil {
		t.Fatal("paused home readout")
	}
	refresh(view["version"], 409)
	c.mustPost(url+"/resume", map[string]any{}, 200)
	c.whitelist(d, []string{"/"}, []string{"demo-agent"})
	c.whitelist(d, []string{"/"}, []string{"demo-agent", "backup.timer"})
	if state()["nextAt"] != nil {
		t.Fatal("re-added service inherited an inspection")
	}
}
