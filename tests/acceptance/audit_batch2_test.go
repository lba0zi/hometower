package acceptance

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/keyring"
)

func batch2Markers() []string {
	backslash := string([]byte{92})
	return []string{
		strings.Join([]string{"192", "0", "2", "55"}, "."),
		"fd12::7",
		strings.Join([]string{"aa", "bb", "cc", "dd", "ee", "ff"}, "-"),
		"C:" + backslash + "Users" + backslash + "alice" + backslash + "secret",
		strings.Join([]string{"", "home", "alice"}, "/"),
		"//alice@nas/share",
		"SHA256:" + "abcdef0123456789",
	}
}

func TestBatch2EmptyGrantActionsAreRejectedWith400(t *testing.T) {
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	clientID, _ := c.newClient("grant client")
	added := c.mustPost("/api/local/devices", map[string]any{
		"alias": "grant device", "address": "192.0.2.60", "username": "hometower",
	}, http.StatusCreated)
	deviceID := stringOf(t, deviceOf(t, added), "id")

	status, payload := c.do(http.MethodPost, "/api/local/grants", map[string]any{
		"clientId": clientID, "deviceId": deviceID, "actions": []any{},
	})
	if status != http.StatusBadRequest {
		t.Fatalf("an empty action grant must return 400, got %d (%v)", status, payload)
	}
	if payload["code"] != "invalid_input" {
		t.Fatalf("an empty action grant must return invalid_input: %v", payload)
	}
	grants := c.mustGet("/api/local/grants", http.StatusOK)["grants"].([]any)
	if len(grants) != 0 {
		t.Fatalf("a rejected grant must not be persisted: %v", grants)
	}
}

func TestBatch2DiskUsageAndServiceHealthProjectSensitiveOutput(t *testing.T) {
	markers := batch2Markers()
	homeMarker := markers[4]
	shareMarker := markers[5]
	target, _ := newIsolatedSSH(t)
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	deviceID := managedDevice(t, c, target)
	c.whitelist(deviceID, []string{"/", homeMarker}, []string{"demo-agent"})
	clientID, token := c.newClient("privacy fixtures")
	c.grant(clientID, deviceID, "disk_usage", "service_health")

	df := "Filesystem 1B-blocks Used Available Capacity Mounted on\n" +
		shareMarker + " 100 10 90 10% " + homeMarker + "\n" +
		"/dev/disk/by-id/ata-EXAMPLE 100 10 90 10% /\n"
	target.server.SetOutput(executor.DiskUsageCommand, df)

	disk := c.mustCall(token, "disk_usage", map[string]any{"device_id": deviceID})
	diskJSON, _ := json.Marshal(disk)
	for _, marker := range markers {
		if strings.Contains(string(diskJSON), marker) {
			t.Fatalf("disk_usage leaked %q: %s", marker, diskJSON)
		}
	}
	volumes := disk["data"].(map[string]any)["volumes"].([]any)
	if len(volumes) != 2 {
		t.Fatalf("expected two whitelisted volumes, got %v", volumes)
	}
	sawOpaque := false
	for _, item := range volumes {
		volume := item.(map[string]any)
		switch volume["filesystem"] {
		case "local-disk", "network-share", "virtual-fs", "block-device":
		default:
			t.Fatalf("filesystem must be a closed safe class: %v", volume)
		}
		if mount, _ := volume["mount"].(string); strings.HasPrefix(mount, "custom-mount-") {
			sawOpaque = true
		}
	}
	if !sawOpaque {
		t.Fatalf("a personal mount path must be projected to an opaque handle: %v", volumes)
	}

	serviceOut := "Id=demo-agent.service\nActiveState=active\nUnitFileState=enabled\n" +
		"Description=Unit " + strings.Join(markers, " ") + "\n"
	target.server.SetOutput(executor.ServiceCommandPrefix+"demo-agent", serviceOut)
	pending := c.mustCall(token, "service_health", serviceArgs(deviceID, "demo-agent"))
	if pending["resultCode"] != "approval_pending" {
		t.Fatalf("service_health must wait for approval: %v", pending)
	}
	c.approve(stringOf(t, pending, "requestId"))
	done := c.mustCall(token, "service_health", serviceArgs(deviceID, "demo-agent"))
	if done["resultCode"] != "ok" {
		t.Fatalf("service_health failed: %v", done)
	}
	doneJSON, _ := json.Marshal(done)
	for _, marker := range markers {
		if strings.Contains(string(doneJSON), marker) {
			t.Fatalf("service_health leaked %q: %s", marker, doneJSON)
		}
	}
	service := done["data"].(map[string]any)["service"].(map[string]any)
	if _, exists := service["detail"]; exists {
		t.Fatalf("free-form service description must be omitted: %v", service)
	}
	if service["state"] != "active" || service["healthy"] != true {
		t.Fatalf("unexpected service projection: %v", service)
	}
}

func TestBatch2FreshApprovalsSequentialReplayAndConcurrentConsumption(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	deviceID := managedDevice(t, c, target)
	c.whitelist(deviceID, []string{"/"}, []string{"demo-agent"})
	clientID, token := c.newClient("fresh approval agent")
	c.grant(clientID, deviceID, "service_health")
	args := serviceArgs(deviceID, "demo-agent")

	first := c.mustCall(token, "service_health", args)
	if first["resultCode"] != "approval_pending" {
		t.Fatalf("first inspection must wait for approval: %v", first)
	}
	firstID := stringOf(t, first, "requestId")
	c.approve(firstID)
	doneFirst := c.mustCall(token, "service_health", args)
	if doneFirst["resultCode"] != "ok" {
		t.Fatalf("first approved inspection must succeed: %v", doneFirst)
	}
	if target.server.ServiceExecCount() != 1 {
		t.Fatalf("expected one command run, got %d", target.server.ServiceExecCount())
	}

	// A second independent inspection creates a brand new approval request.
	second := c.mustCall(token, "service_health", args)
	if second["resultCode"] != "approval_pending" {
		t.Fatalf("second inspection must open a fresh approval: %v", second)
	}
	secondID := stringOf(t, second, "requestId")
	if secondID == firstID {
		t.Fatal("the second inspection must have a distinct approval request id")
	}
	c.approve(secondID)
	doneSecond := c.mustCall(token, "service_health", args)
	if doneSecond["resultCode"] != "ok" {
		t.Fatalf("second approved inspection must succeed: %v", doneSecond)
	}
	if target.server.ServiceExecCount() != 2 {
		t.Fatalf("expected two command runs, got %d", target.server.ServiceExecCount())
	}

	// Replaying the first consumed request id stays strictly rejected.
	replayArgs := serviceArgs(deviceID, "demo-agent")
	replayArgs["approval_request_id"] = firstID
	if code := c.callCode(token, "service_health", replayArgs); code != "denied_approval_replayed" {
		t.Fatalf("a consumed request id must stay rejected, got %s", code)
	}
	if target.server.ServiceExecCount() != 2 {
		t.Fatalf("a replay must never run again, got %d", target.server.ServiceExecCount())
	}

	// Two goroutines consuming the same approved request id: exactly one wins.
	third := c.mustCall(token, "service_health", args)
	if third["resultCode"] != "approval_pending" {
		t.Fatalf("third inspection must wait for approval: %v", third)
	}
	thirdID := stringOf(t, third, "requestId")
	c.approve(thirdID)
	concurrentArgs := serviceArgs(deviceID, "demo-agent")
	concurrentArgs["approval_request_id"] = thirdID
	codes := make(chan string, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, payload := c.agentCall(token, "service_health", concurrentArgs)
			if status != http.StatusOK {
				codes <- "http"
				return
			}
			code, _ := payload["resultCode"].(string)
			codes <- code
		}()
	}
	wg.Wait()
	close(codes)
	okCount, replayCount := 0, 0
	for code := range codes {
		switch code {
		case "ok":
			okCount++
		case "denied_approval_replayed":
			replayCount++
		}
	}
	if okCount != 1 || replayCount != 1 {
		t.Fatalf("exactly one concurrent consumer must win and one be rejected, got ok=%d replay=%d (execs=%d)",
			okCount, replayCount, target.server.ServiceExecCount())
	}
	if target.server.ServiceExecCount() != 3 {
		t.Fatalf("the third approved inspection must run exactly once, got %d", target.server.ServiceExecCount())
	}
}
