package acceptance

import (
	"bytes"
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/ownercheck"
	"github.com/lba0zi/hometower/internal/server"
)

func TestLocalPlanOwnerVerification(t *testing.T) {
	dir := t.TempDir()
	ring := keyring.NewMemory()
	c := startM2Console(t, dir, ring, m2Options{})
	host, _ := newIsolatedSSH(t)
	id := managedDevice(t, c, host)
	c.stop()
	codesDir := filepath.Join(t.TempDir(), "codes")
	codes, e := ownercheck.Generate(codesDir)
	if e != nil {
		t.Fatal(e)
	}
	t.Setenv("HOMETOWER_OWNER_CODES", codesDir)
	c = startM2Console(t, dir, ring, m2Options{})
	defer c.stop()
	const path = "/api/local/tasks"
	version := c.mustGet("/api/local/devices/"+id, 200)["inspection"].(map[string]any)["version"]
	job := map[string]any{"action": "schedule", "versions": map[string]any{id: version}, "order": []string{id}, "operation": "system_health", "minutes": 60, "parallel": 1}
	post := func(q map[string]any, code string, want int) {
		t.Helper()
		b, _ := json.Marshal(q)
		req, e := http.NewRequest(http.MethodPost, c.base+path, bytes.NewReader(b))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(server.CSRFHeader, c.token)
		req.Header.Set("X-HomeTower-Owner-Code", code)
		resp, e := c.client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("action %v, got %d, want %d", q["action"], resp.StatusCode, want)
		}
	}
	plan := func(action string) map[string]any {
		p := c.mustGet(path, 200)["plans"].([]any)[0].(map[string]any)
		return map[string]any{"id": p["id"], "revision": p["revision"], "action": action}
	}
	before := host.server.ExecCount()
	post(job, "", 428)
	post(job, codes[0], 200)
	post(job, codes[0], 403)
	post(plan("pause"), "", 200)
	post(plan("resume"), "", 428)
	post(plan("resume"), codes[1], 200)
	c.mustPost("/api/local/emergency-stop", map[string]any{}, 200)
	if c.mustGet(path, 200)["plans"].([]any)[0].(map[string]any)["paused"] != true {
		t.Fatal("stop did not suspend schedule")
	}
	post(plan("download"), "", 428)
	post(plan("remove"), "", 200)
	if host.server.ExecCount() != before {
		t.Fatal("schedule management opened SSH")
	}
}
