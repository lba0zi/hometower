package acceptance

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/control"
	"github.com/lba0zi/hometower/internal/discovery"
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/onboarding"
	"github.com/lba0zi/hometower/internal/server"
	"github.com/lba0zi/hometower/internal/store"
	"github.com/lba0zi/hometower/internal/webui"
)

type fixtureDocument struct {
	SchemaVersion string `json:"schemaVersion"`
	Clients       []struct {
		Role                   string   `json:"role"`
		DisplayName            string   `json:"displayName"`
		AllowDiscoveryRead     bool     `json:"allowDiscoveryRead"`
		AllowOnboardingRequest bool     `json:"allowOnboardingRequest"`
		Actions                []string `json:"actions"`
	} `json:"clients"`
	Leads []struct {
		Role   string         `json:"role"`
		Lead   discovery.Lead `json:"lead"`
		Expect struct {
			Kind string `json:"kind"`
			OS   string `json:"os"`
		} `json:"expect"`
	} `json:"leads"`
}

func loadFixture(t *testing.T) fixtureDocument {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "v0.2.0-fixtures.json"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var doc fixtureDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	return doc
}

func startM1ControlConsole(t *testing.T, dir string, credentials *keyring.Memory, provider discovery.Provider) *localConsole {
	t.Helper()
	ledger, err := store.OpenInDir(dir)
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}
	manager, err := onboarding.New(onboarding.Config{
		Store:     ledger,
		Keyring:   credentials,
		Discovery: discovery.NewService(provider),
	})
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	gate, err := control.New(control.Config{
		Store:    ledger,
		Keyring:  credentials,
		Executor: executor.New(executor.Options{}),
	})
	if err != nil {
		t.Fatalf("gate: %v", err)
	}
	assets, err := webui.Assets()
	if err != nil {
		t.Fatalf("assets: %v", err)
	}
	srv, err := server.New(server.Config{
		Addr:       "127.0.0.1:0",
		Mode:       server.ModeLocal,
		Onboarding: manager,
		Control:    gate,
		Keyring:    credentials.Status(),
		Web:        assets,
		WebBuilt:   webui.Built(),
	})
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, listener) }()
	c := &localConsole{
		t:       t,
		base:    "http://" + listener.Addr().String(),
		token:   srv.Token(),
		client:  &http.Client{Timeout: 60 * time.Second},
		dir:     dir,
		keyring: credentials,
		ledger:  ledger,
		gate:    gate,
	}
	c.stop = func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("serve: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the local console did not shut down")
		}
		if err := ledger.Close(); err != nil {
			t.Fatalf("close ledger: %v", err)
		}
	}
	return c
}

// TestM0FixtureIsSyntheticAndReplayable verifies the M0 fixture covers the
// required synthetic device classes and the two client roles without any real
// address, credential or private key marker.
func TestM0FixtureIsSyntheticAndReplayable(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "v0.2.0-fixtures.json"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	if strings.Contains(string(raw), "PRIVATE KEY") {
		t.Fatal("fixture must not contain private key material")
	}
	doc := loadFixture(t)
	if doc.SchemaVersion != "v0.2.0-m0" {
		t.Fatalf("unexpected fixture schema: %q", doc.SchemaVersion)
	}
	if len(doc.Clients) != 2 {
		t.Fatalf("expected two client fixtures, got %d", len(doc.Clients))
	}
	if len(doc.Leads) != 7 {
		t.Fatalf("expected seven synthetic lead classes, got %d", len(doc.Leads))
	}
	roles := map[string]bool{}
	sameName := 0
	for _, item := range doc.Leads {
		roles[item.Role] = true
		if !strings.HasPrefix(item.Lead.Address, "192.0.2.") {
			t.Fatalf("fixture address %q is not a documentation address", item.Lead.Address)
		}
		if len(discovery.LeadEvidence(item.Lead)) == 0 {
			t.Fatalf("lead %s has no recognition evidence", item.Role)
		}
		if item.Lead.DeviceName == "Shared PC" {
			sameName++
		}
		if (item.Role == "router" || item.Role == "printer") && item.Lead.OSHint == "windows" {
			t.Fatalf("%s must not be classified as Windows", item.Role)
		}
	}
	if sameName != 2 {
		t.Fatalf("fixture must contain two same-name devices, got %d", sameName)
	}
	for _, role := range []string{"windows-pc", "linux-nas", "router", "printer", "same-name-one", "same-name-two", "unknown"} {
		if !roles[role] {
			t.Fatalf("fixture is missing role %q", role)
		}
	}

	// Replay the fixture through the real local manager and verify the two
	// same-name leads stay distinct.
	leads := make([]discovery.Lead, 0, len(doc.Leads))
	for _, item := range doc.Leads {
		leads = append(leads, item.Lead)
	}
	c := startLocalConsole(t, t.TempDir(), keyring.NewMemory(), discovery.NewStatic(leads...))
	defer c.stop()
	for _, enabled := range []bool{false, true} {
		if enabled {
			c.mustPost("/api/local/discovery", map[string]any{"enabled": true}, http.StatusOK)
		}
		status := c.mustGet("/api/local/discovery", http.StatusOK)
		if status["enabled"] != enabled || status["scanning"] != false || status["failed"] != false {
			t.Fatalf("unexpected discovery activity when enabled=%v: %v", enabled, status)
		}
	}
	scanned := c.mustPost("/api/local/leads/scan", map[string]any{}, http.StatusOK)["leads"].([]any)
	if len(scanned) != len(doc.Leads) {
		t.Fatalf("expected %d replayable leads, got %d", len(doc.Leads), len(scanned))
	}
}

// TestM1DiscoveryKeepsDistinctDevicesAndCorrections verifies that neither a
// shared name nor a shared IP merges leads, that operator corrections survive
// a refresh, and that manual additions keep their own naming and group.
func TestM1DiscoveryKeepsDistinctDevicesAndCorrections(t *testing.T) {
	provider := discovery.NewStatic(
		discovery.Lead{DeviceName: "Shared Name", Hostname: "shared-a.example", Address: "192.0.2.20", Port: 22, ServiceType: "_ssh._tcp.local.", Source: "mdns", Services: []string{"SSH"}, Sources: []string{"mdns"}, OSHint: "linux", ProtocolHint: "ssh"},
		discovery.Lead{DeviceName: "Shared Name", Hostname: "shared-b.example", Address: "192.0.2.21", Port: 22, ServiceType: "_ssh._tcp.local.", Source: "mdns", Services: []string{"SSH"}, Sources: []string{"mdns"}, OSHint: "linux", ProtocolHint: "ssh"},
		discovery.Lead{DeviceName: "Other Device", Hostname: "other.example", Address: "192.0.2.20", Port: 22, ServiceType: "_ssh._tcp.local.", Source: "mdns", Services: []string{"SSH"}, Sources: []string{"mdns"}, OSHint: "linux", ProtocolHint: "ssh"},
	)
	c := startLocalConsole(t, t.TempDir(), keyring.NewMemory(), provider)
	defer c.stop()
	c.mustPost("/api/local/discovery", map[string]any{"enabled": true}, http.StatusOK)
	first := c.mustPost("/api/local/leads/scan", map[string]any{}, http.StatusOK)["leads"].([]any)
	if len(first) != 3 {
		t.Fatalf("same name or same IP must not auto-merge: got %d leads (%v)", len(first), first)
	}

	target := first[0].(map[string]any)
	id := stringOf(t, target, "id")
	corrected := c.doBody(http.MethodPatch, "/api/local/leads/"+id, map[string]any{
		"alias": "Living Room Printer", "group": "Living Room", "kind": "network", "osFamily": "linux",
	}, http.StatusOK)["lead"].(map[string]any)
	if stringOf(t, corrected, "alias") != "Living Room Printer" || stringOf(t, corrected, "group") != "Living Room" ||
		stringOf(t, corrected, "kindOverride") != "network" || stringOf(t, corrected, "osOverride") != "linux" {
		t.Fatalf("correction was not recorded: %v", corrected)
	}
	if evidence, ok := corrected["evidence"].([]any); !ok || len(evidence) == 0 {
		t.Fatalf("lead must carry recognition evidence: %v", corrected)
	}
	if stringOf(t, corrected, "lastDiscoveredAt") == "" {
		t.Fatalf("lead must carry the last discovered time: %v", corrected)
	}

	refreshed := c.mustPost("/api/local/leads/scan", map[string]any{}, http.StatusOK)["leads"].([]any)
	if len(refreshed) != 3 {
		t.Fatalf("refresh changed the number of leads: %d", len(refreshed))
	}
	var found map[string]any
	for _, entry := range refreshed {
		lead := entry.(map[string]any)
		if stringOf(t, lead, "id") == id {
			found = lead
		}
	}
	if found == nil || stringOf(t, found, "alias") != "Living Room Printer" ||
		stringOf(t, found, "group") != "Living Room" || stringOf(t, found, "kindOverride") != "network" {
		t.Fatalf("refresh overwrote the operator correction: %v", found)
	}

	// Adopting uses the corrected alias and group but still starts unverified.
	adopted := c.mustPost("/api/local/leads/"+id+"/adopt", map[string]any{"username": "hometower"}, http.StatusCreated)
	device := deviceOf(t, adopted)
	if stringOf(t, device, "alias") != "Living Room Printer" || stringOf(t, device, "group") != "Living Room" ||
		stringOf(t, device, "adoption") != "pending_verify" {
		t.Fatalf("adopted device must keep the correction and stay pending_verify: %v", device)
	}
	deviceID := stringOf(t, device, "id")

	// Manual add with an optional group and a duplicate name stays distinct.
	manual := c.mustPost("/api/local/devices", map[string]any{
		"alias": "Shared Name", "group": "Office", "address": "192.0.2.30", "port": 22, "username": "hometower",
	}, http.StatusCreated)
	manualDevice := deviceOf(t, manual)
	if stringOf(t, manualDevice, "group") != "Office" || stringOf(t, manualDevice, "alias") != "Shared Name" {
		t.Fatalf("manual device metadata missing: %v", manualDevice)
	}
	manualID := stringOf(t, manualDevice, "id")

	// Metadata edits persist and a refresh never renames the device.
	renamed := c.doBody(http.MethodPatch, "/api/local/devices/"+deviceID, map[string]any{
		"alias": "Kitchen Display", "group": "Kitchen",
	}, http.StatusOK)["device"].(map[string]any)
	if stringOf(t, renamed, "alias") != "Kitchen Display" || stringOf(t, renamed, "group") != "Kitchen" {
		t.Fatalf("device metadata edit did not persist: %v", renamed)
	}
	c.mustPost("/api/local/leads/scan", map[string]any{}, http.StatusOK)
	devices := c.mustGet("/api/local/devices", http.StatusOK)["devices"].([]any)
	if len(devices) != 2 {
		t.Fatalf("manual add and adopted lead must both remain, got %d devices", len(devices))
	}
	for _, entry := range devices {
		item := entry.(map[string]any)
		switch stringOf(t, item, "id") {
		case deviceID:
			if stringOf(t, item, "alias") != "Kitchen Display" || stringOf(t, item, "group") != "Kitchen" {
				t.Fatalf("refresh overwrote device naming: %v", item)
			}
		case manualID:
			if stringOf(t, item, "alias") != "Shared Name" || stringOf(t, item, "group") != "Office" {
				t.Fatalf("refresh overwrote manual device naming: %v", item)
			}
		}
	}
}

// doBody sends a request with a JSON body and CSRF header even for PATCH or
// DELETE, where the test helper's body-less form would omit the headers.
func (c *localConsole) doBody(method, path string, body any, want int) map[string]any {
	c.t.Helper()
	status, payload := c.do(method, path, body)
	if status != want {
		c.t.Fatalf("%s %s: expected %d, got %d (%v)", method, path, want, status, payload)
	}
	return payload
}

// TestM1OnboardingFailuresAndResumeState covers an unreachable port, a
// rejected device key, a missing credential and the resumable wizard state.
func TestM1OnboardingFailuresAndResumeState(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	closedPort := closed.Addr().(*net.TCPAddr).Port
	_ = closed.Close()

	credentials := keyring.NewMemory()
	c := startLocalConsole(t, t.TempDir(), credentials, discovery.NewStatic())
	defer c.stop()

	added := c.mustPost("/api/local/devices", map[string]any{
		"alias": "offline-box", "address": "127.0.0.1", "port": closedPort, "username": "hometower",
	}, http.StatusCreated)
	offlineID := stringOf(t, deviceOf(t, added), "id")
	status, payload := c.do(http.MethodPost, "/api/local/devices/"+offlineID+"/probe", map[string]any{})
	if status != http.StatusConflict {
		t.Fatalf("an unreachable port must fail with 409, got %d (%v)", status, payload)
	}
	failure, ok := payload["failure"].(map[string]any)
	if !ok || stringOf(t, failure, "code") != "ssh_unreachable" || stringOf(t, failure, "nextStep") == "" {
		t.Fatalf("unreachable failure must carry a code and next step: %v", payload)
	}
	wizard := c.mustGet("/api/local/devices/"+offlineID+"/wizard", http.StatusOK)["wizard"].(map[string]any)
	steps, ok := wizard["steps"].([]any)
	if !ok || len(steps) != 5 {
		t.Fatalf("wizard must expose five explicit steps: %v", wizard)
	}
	if wizard["resumeAvailable"] != true {
		t.Fatalf("an interrupted pending device must be resumable: %v", wizard)
	}
	if stringOf(t, wizard, "currentStep") != "ssh_reachable" {
		t.Fatalf("wizard must resume at the reachability step: %v", wizard)
	}

	target, _ := newIsolatedSSH(t)
	c2 := startLocalConsole(t, t.TempDir(), keyring.NewMemory(), discovery.NewStatic())
	defer c2.stop()
	id, line := onboard(t, c2, target)
	status, payload = c2.do(http.MethodPost, "/api/local/devices/"+id+"/verify", map[string]any{})
	if status != http.StatusConflict {
		t.Fatalf("a rejected device key must fail with 409, got %d (%v)", status, payload)
	}
	failure, ok = payload["failure"].(map[string]any)
	if !ok || stringOf(t, failure, "code") != "ssh_key_rejected" || stringOf(t, failure, "nextStep") == "" {
		t.Fatalf("key rejection must carry a code and next step: %v", payload)
	}
	afterFailure := firstDevice(t, c2.mustGet("/api/local/devices", http.StatusOK))
	if afterFailure["adoption"] == "managed" {
		t.Fatalf("a device whose connection is unverified must not be shown as connected: %v", afterFailure)
	}

	target.install(t, line)
	c2.mustPost("/api/local/devices/"+id+"/verify", map[string]any{}, http.StatusOK)

	detail := c2.mustGet("/api/local/devices/"+id, http.StatusOK)
	if stringOf(t, detail, "credentialStatus") != "stored" || stringOf(t, detail, "authorizationState") != "none" {
		t.Fatalf("device detail must show credential and authorization state: %v", detail)
	}
	if events, ok := detail["events"].([]any); !ok || len(events) == 0 {
		t.Fatalf("device detail must include operation history: %v", detail)
	}
	retest := c2.mustPost("/api/local/devices/"+id+"/retest", map[string]any{}, http.StatusOK)["result"].(map[string]any)
	if retest["online"] != true {
		t.Fatalf("retest must verify the managed device: %v", retest)
	}

	// Delete the credential from the keyring while the ledger still believes
	// it is stored: the detail and the next operation must say it is missing.
	stored := firstDevice(t, c2.mustGet("/api/local/devices", http.StatusOK))
	keyRef := stringOf(t, stored, "keyRef")
	if err := c2.keyring.Delete(context.Background(), keyRef); err != nil {
		t.Fatalf("delete credential from memory keyring: %v", err)
	}
	missing := c2.mustGet("/api/local/devices/"+id, http.StatusOK)
	if stringOf(t, missing, "credentialStatus") != "missing" {
		t.Fatalf("missing key must be reported clearly: %v", missing)
	}
	status, payload = c2.do(http.MethodPost, "/api/local/devices/"+id+"/reconnect", map[string]any{})
	if status != http.StatusConflict {
		t.Fatalf("a missing credential must refuse reconnect with 409, got %d (%v)", status, payload)
	}
	failure, ok = payload["failure"].(map[string]any)
	if !ok || stringOf(t, failure, "code") != "credential_missing" || stringOf(t, failure, "nextStep") == "" {
		t.Fatalf("missing credential failure must be actionable: %v", payload)
	}
}

// TestM1PauseBlocksAgentAndRemoveRequiresRevocation verifies pause/resume,
// active-device removal refusal, single-entry removal and agent isolation.
func TestM1PauseBlocksAgentAndRemoveRequiresRevocation(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	credentials := keyring.NewMemory()
	c := startM1ControlConsole(t, t.TempDir(), credentials, discovery.NewStatic())
	defer c.stop()

	id := managedDevice(t, c, target)
	clientID, token := c.newClient("Synthetic Agent")
	c.grant(clientID, id, "devices_list", "device_profile")
	if code := c.callCode(token, "device_profile", map[string]any{"device_id": id}); code != "ok" {
		t.Fatalf("authorized device_profile must succeed before pause, got %q", code)
	}

	paused := c.mustPost("/api/local/devices/"+id+"/pause", map[string]any{"reason": "maintenance"}, http.StatusOK)["device"].(map[string]any)
	if paused["paused"] != true {
		t.Fatalf("pause must persist: %v", paused)
	}
	if code := c.callCode(token, "device_profile", map[string]any{"device_id": id}); code != "denied_device_paused" {
		t.Fatalf("paused device must refuse agent calls, got %q", code)
	}
	if status, _ := c.do(http.MethodPost, "/api/local/devices/"+id+"/reconnect", map[string]any{}); status != http.StatusConflict {
		t.Fatalf("paused device must refuse reconnect, got %d", status)
	}
	detail := c.mustGet("/api/local/devices/"+id, http.StatusOK)
	if detail["device"].(map[string]any)["paused"] != true || detail["credentialStatus"] != "stored" {
		t.Fatalf("pause must keep the binding and credential: %v", detail)
	}

	resumed := c.mustPost("/api/local/devices/"+id+"/resume", map[string]any{}, http.StatusOK)["device"].(map[string]any)
	if resumed["paused"] != false {
		t.Fatalf("resume must clear the pause: %v", resumed)
	}
	if code := c.callCode(token, "device_profile", map[string]any{"device_id": id}); code != "ok" {
		t.Fatalf("resumed device must allow agent calls again, got %q", code)
	}

	if status, _ := c.do(http.MethodDelete, "/api/local/devices/"+id, map[string]any{}); status != http.StatusConflict {
		t.Fatalf("an active device must not be removable, got %d", status)
	}
	revoked := c.mustPost("/api/local/devices/"+id+"/revoke", map[string]any{}, http.StatusOK)["result"].(map[string]any)
	if revoked["cleaned"] != true {
		t.Fatalf("online revoke must clean the remote key: %v", revoked)
	}
	c.doBody(http.MethodDelete, "/api/local/devices/"+id, map[string]any{}, http.StatusOK)
	if devices := c.mustGet("/api/local/devices", http.StatusOK)["devices"].([]any); len(devices) != 0 {
		t.Fatalf("removed device entry must disappear: %v", devices)
	}
}

func TestLocalNetworkSelectionDoesNotEnableDiscovery(t *testing.T) {
	lan := &discovery.LAN{LocalNetworks: func() ([]*net.IPNet, []net.IP) {
		return []*net.IPNet{{IP: net.IPv4(10, 2, 3, 8), Mask: net.CIDRMask(24, 32)}}, nil
	}}
	c := startLocalConsole(t, t.TempDir(), keyring.NewMemory(), lan)
	defer c.stop()
	const route = "/api/local/discovery/network"
	selected := lan.Scope().Networks[0].ID
	c.mustPost(route, map[string]any{"network": selected}, http.StatusOK)
	s := c.mustGet("/api/local/leads", http.StatusOK)["scope"].(map[string]any)
	if s["selected"] != selected || lan.Enabled() {
		t.Fatal("selection not applied safely")
	}
	c.mustPost(route, map[string]any{"network": "0.0.0.0/0"}, http.StatusBadRequest)
	c.mustPost("/api/local/discovery", map[string]any{"enabled": true}, http.StatusOK)
	c.mustPost(route, map[string]any{"network": ""}, http.StatusConflict)
}
