package acceptance

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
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
	"github.com/lba0zi/hometower/internal/testssh"
	"github.com/lba0zi/hometower/internal/webui"
)

// --------------------------------------------------------------------------
// M2 harness
// --------------------------------------------------------------------------

type m2Options struct {
	Timeout     time.Duration
	MaxOutput   int
	ApprovalTTL time.Duration
}

// startM2Console starts a local console with the M2 inspection gate wired in.
func startM2Console(t *testing.T, dir string, credentials *keyring.Memory, opts m2Options) *localConsole {
	t.Helper()
	ledger, err := store.OpenInDir(dir)
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}
	manager, err := onboarding.New(onboarding.Config{
		Store:     ledger,
		Keyring:   credentials,
		Discovery: discovery.NewService(discovery.NewStatic()),
	})
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	gate, err := control.New(control.Config{
		Store:       ledger,
		Keyring:     credentials,
		Executor:    executor.New(executor.Options{Timeout: opts.Timeout, MaxOutput: opts.MaxOutput}),
		ApprovalTTL: opts.ApprovalTTL,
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

// agentCall performs one call on the agent channel with a client credential.
func (c *localConsole) agentCall(token, name string, args map[string]any) (int, map[string]any) {
	c.t.Helper()
	if args == nil {
		args = map[string]any{}
	}
	encoded, err := json.Marshal(map[string]any{"name": name, "arguments": args})
	if err != nil {
		c.t.Fatalf("marshal: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, c.base+"/api/agent/call", bytes.NewReader(encoded))
	if err != nil {
		c.t.Fatalf("request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set(server.ClientTokenHeader, token)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		c.t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(resp.Body)
	if err != nil {
		c.t.Fatalf("read: %v", err)
	}
	out := map[string]any{}
	if len(bytes.TrimSpace(payload)) > 0 {
		if err := json.Unmarshal(payload, &out); err != nil {
			c.t.Fatalf("decode %q: %v", payload, err)
		}
	}
	return resp.StatusCode, out
}

// mustCall performs an agent call that must answer 200 and returns the result.
func (c *localConsole) mustCall(token, name string, args map[string]any) map[string]any {
	c.t.Helper()
	status, payload := c.agentCall(token, name, args)
	if status != http.StatusOK {
		c.t.Fatalf("agent call %s: expected 200, got %d (%v)", name, status, payload)
	}
	return payload
}

// callCode performs an agent call and returns the result code.
func (c *localConsole) callCode(token, name string, args map[string]any) string {
	c.t.Helper()
	payload := c.mustCall(token, name, args)
	return stringOf(c.t, payload, "resultCode")
}

// newClient creates a client credential and returns its id and token.
func (c *localConsole) newClient(displayName string) (string, string) {
	c.t.Helper()
	payload := c.mustPost("/api/local/clients", map[string]any{"displayName": displayName}, http.StatusCreated)
	client := payload["client"].(map[string]any)
	return stringOf(c.t, client, "id"), stringOf(c.t, payload, "token")
}

// grant configures the action list of one client on one device.
func (c *localConsole) grant(clientID, deviceID string, actions ...string) {
	c.t.Helper()
	c.mustPost("/api/local/grants", map[string]any{
		"clientId": clientID, "deviceId": deviceID, "actions": actions,
	}, http.StatusOK)
}

// whitelist configures the preset mount and service whitelist of a device.
func (c *localConsole) whitelist(deviceID string, mounts, services []string) {
	c.t.Helper()
	c.mustPost("/api/local/device-policies", map[string]any{
		"deviceId": deviceID, "allowedMounts": mounts, "allowedServices": services,
	}, http.StatusOK)
}

// managedDevice walks one isolated SSH target up to the managed state.
func managedDevice(t *testing.T, c *localConsole, target *isolatedSSH) string {
	t.Helper()
	id, line := onboard(t, c, target)
	target.install(t, line)
	c.mustPost("/api/local/devices/"+id+"/verify", map[string]any{}, http.StatusOK)
	return id
}

// approve approves one request through the console.
func (c *localConsole) approve(requestID string) {
	c.t.Helper()
	c.mustPost("/api/local/approvals/"+requestID+"/approve", map[string]any{}, http.StatusOK)
}

// pendingRequest returns the request id of a pending approval of a client.
func (c *localConsole) pendingRequest(clientID, deviceID, service string) string {
	c.t.Helper()
	approvals := c.mustGet("/api/local/approvals", http.StatusOK)["approvals"].([]any)
	for index := len(approvals) - 1; index >= 0; index-- {
		entry := approvals[index].(map[string]any)
		if entry["client"] != clientID || entry["deviceId"] != deviceID {
			continue
		}
		if entry["decision"] != "pending" {
			continue
		}
		if !strings.Contains(stringOf(c.t, entry, "normalizedArgs"), service) {
			continue
		}
		return stringOf(c.t, entry, "requestId")
	}
	c.t.Fatalf("no pending approval for %s on %s", clientID, deviceID)
	return ""
}

// inspectionExecs counts only the fixed read-only inspection commands, so the
// takeover probes of the onboarding flow are never counted as an inspection.
func inspectionExecs(server *testssh.Server) int {
	return server.DiskUsageExecCount() + server.ServiceExecCount()
}

func serviceArgs(deviceID, service string) map[string]any {
	return map[string]any{"device_id": deviceID, "service": service}
}

// --------------------------------------------------------------------------
// 1: two clients, two grants, complete isolation
// --------------------------------------------------------------------------

func TestM2ClientsAreIsolatedAndGrantsAreEnforced(t *testing.T) {
	first, _ := newIsolatedSSH(t)
	second, _ := newIsolatedSSH(t)
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()

	firstID := managedDevice(t, c, first)
	secondID := managedDevice(t, c, second)
	c.whitelist(firstID, []string{"/", "/var"}, []string{"demo-agent"})
	c.whitelist(secondID, []string{"/"}, []string{"demo-agent"})

	clientA, tokenA := c.newClient("workshop agent")
	clientB, tokenB := c.newClient("backup agent")
	c.grant(clientA, firstID, "device_profile", "disk_usage", "service_health")
	c.grant(clientA, secondID, "device_profile")
	c.grant(clientB, firstID, "device_profile")

	// Client A sees both devices, client B only the first one.
	visibleA := c.mustCall(tokenA, "devices_list", nil)["data"].(map[string]any)["devices"].([]any)
	if len(visibleA) != 2 {
		t.Fatalf("client A must see its two granted devices, got %v", visibleA)
	}
	visibleB := c.mustCall(tokenB, "devices_list", nil)["data"].(map[string]any)["devices"].([]any)
	if len(visibleB) != 1 {
		t.Fatalf("client B must only see the device it is granted for, got %v", visibleB)
	}
	entry := visibleB[0].(map[string]any)
	if entry["deviceId"] != firstID {
		t.Fatalf("client B must not see the second device: %v", visibleB)
	}
	// The list never carries an address, an account, a key or a fingerprint.
	encoded, err := json.Marshal(visibleA)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, forbidden := range []string{"address", "username", "hostKey", "keyRef", first.host, second.host} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("devices_list leaked %q: %s", forbidden, encoded)
		}
	}

	// A device without a grant is invisible and unusable.
	if code := c.callCode(tokenB, "device_profile", map[string]any{"device_id": secondID}); code != "denied_not_authorized" {
		t.Fatalf("an ungranted device must be refused, got %s", code)
	}
	// An action outside the grant is refused.
	if code := c.callCode(tokenB, "disk_usage", map[string]any{"device_id": firstID}); code != "denied_not_authorized" {
		t.Fatalf("an action outside the grant must be refused, got %s", code)
	}
	if inspectionExecs(first.server) != 0 || inspectionExecs(second.server) != 0 {
		t.Fatalf("a refused call must never reach the managed device, got %d and %d",
			inspectionExecs(first.server), inspectionExecs(second.server))
	}

	// A revoked grant is refused with its own code.
	c.mustPost("/api/local/grants/revoke", map[string]any{"clientId": clientB, "deviceId": firstID}, http.StatusOK)
	if code := c.callCode(tokenB, "device_profile", map[string]any{"device_id": firstID}); code != "denied_grant_revoked" {
		t.Fatalf("a revoked grant must be refused, got %s", code)
	}

	// A revoked client credential cannot call anything at all.
	c.mustPost("/api/local/clients/"+clientA+"/revoke", map[string]any{}, http.StatusOK)
	status, _ := c.agentCall(tokenA, "devices_list", nil)
	if status != http.StatusForbidden {
		t.Fatalf("a revoked credential must be refused with 403, got %d", status)
	}
	// An unknown credential is refused too.
	status, _ = c.agentCall("not-a-real-token", "devices_list", nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("an unknown credential must be refused with 401, got %d", status)
	}
}

// --------------------------------------------------------------------------
// 2: the management surface is closed to client credentials
// --------------------------------------------------------------------------

func TestM2ClientCredentialCannotCallManagementEndpoints(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	deviceID := managedDevice(t, c, target)
	clientID, token := c.newClient("agent")
	c.grant(clientID, deviceID, "device_profile")

	paths := []string{
		"/api/local/changes", "/api/local/changes/chg-test/approve", "/api/local/changes/chg-test/restore",
		"/api/local/approvals",
		"/api/local/audit",
		"/api/local/activity",
		"/api/local/devices",
		"/api/local/grants",
		"/api/local/clients",
		"/api/local/emergency-stop",
		"/api/local/emergency-stop/reset",
		"/api/local/grants/revoke",
	}
	for _, path := range paths {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			req, err := http.NewRequest(method, c.base+path, strings.NewReader("{}"))
			if err != nil {
				t.Fatalf("request: %v", err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(server.ClientTokenHeader, token)
			req.Header.Set(server.CSRFHeader, c.token)
			resp, err := c.client.Do(req)
			if err != nil {
				t.Fatalf("do: %v", err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("%s %s with a client credential must be refused with 403, got %d", method, path, resp.StatusCode)
			}
		}
	}

	// The agent channel refuses a request without any credential.
	status, _ := c.agentCall("", "devices_list", nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("the agent channel must require a credential, got %d", status)
	}
}

// --------------------------------------------------------------------------
// 3: disk usage whitelist and the service health approval loop
// --------------------------------------------------------------------------

func TestM2DiskUsageAndServiceHealthApprovalLoop(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	deviceID := managedDevice(t, c, target)
	c.whitelist(deviceID, []string{"/", "/var"}, []string{"demo-agent"})
	clientID, token := c.newClient("agent")
	c.grant(clientID, deviceID, "device_profile", "disk_usage", "service_health")

	// disk_usage only returns the whitelisted volumes.
	result := c.mustCall(token, "disk_usage", map[string]any{"device_id": deviceID})
	volumes := result["data"].(map[string]any)["volumes"].([]any)
	if len(volumes) != 2 {
		t.Fatalf("only the whitelisted volumes may be returned, got %v", volumes)
	}
	for _, item := range volumes {
		mount := item.(map[string]any)["mount"].(string)
		if mount != "/" && mount != "/var" {
			t.Fatalf("a volume outside the whitelist was returned: %s", mount)
		}
	}
	if target.server.DiskUsageExecCount() != 1 {
		t.Fatalf("disk_usage must run exactly once, got %d", target.server.DiskUsageExecCount())
	}

	// A mount outside the whitelist is refused before anything runs.
	before := target.server.DiskUsageExecCount()
	if code := c.callCode(token, "disk_usage", map[string]any{"device_id": deviceID, "mount": "/run"}); code != "denied_mount_not_allowed" {
		t.Fatalf("a mount outside the whitelist must be refused, got %s", code)
	}
	if target.server.DiskUsageExecCount() != before {
		t.Fatal("a refused mount must never reach the managed device")
	}

	// service_health needs a one-time approval.
	pending := c.mustCall(token, "service_health", serviceArgs(deviceID, "demo-agent"))
	if pending["resultCode"] != "approval_pending" {
		t.Fatalf("the first service_health call must wait for an approval, got %v", pending)
	}
	if target.server.ServiceExecCount() != 0 {
		t.Fatal("nothing may run on the managed device before the approval")
	}
	requestID := stringOf(t, pending, "requestId")

	// A second call before the decision is still pending and still runs nothing.
	if code := c.callCode(token, "service_health", serviceArgs(deviceID, "demo-agent")); code != "approval_pending" {
		t.Fatalf("an undecided request must stay pending, got %s", code)
	}
	if target.server.ServiceExecCount() != 0 {
		t.Fatal("nothing may run while the request is pending")
	}

	c.approve(requestID)
	done := c.mustCall(token, "service_health", serviceArgs(deviceID, "demo-agent"))
	if done["resultCode"] != "ok" || done["ok"] != true {
		t.Fatalf("the approved call must succeed, got %v", done)
	}
	service := done["data"].(map[string]any)["service"].(map[string]any)
	if service["name"] != "demo-agent" || service["state"] != "active" || service["enabled"] != true {
		t.Fatalf("the service summary is wrong: %v", service)
	}
	if target.server.ServiceExecCount() != 1 {
		t.Fatalf("the approved call must run exactly once, got %d", target.server.ServiceExecCount())
	}

	// The audit trail correlates the call with the request id.
	events := c.mustGet("/api/local/audit", http.StatusOK)["events"].([]any)
	found := false
	for _, item := range events {
		entry := item.(map[string]any)
		if entry["requestId"] == requestID && entry["resultCode"] == "ok" {
			found = true
		}
	}
	if !found {
		t.Fatalf("the audit trail must correlate the executed call with %s", requestID)
	}

	// A replay of the consumed approval is refused and runs nothing.
	replayArgs := serviceArgs(deviceID, "demo-agent")
	replayArgs["approval_request_id"] = requestID
	if code := c.callCode(token, "service_health", replayArgs); code != "denied_approval_replayed" {
		t.Fatalf("a replay must be refused, got %s", code)
	}
	if target.server.ServiceExecCount() != 1 {
		t.Fatalf("a replay must never run again, got %d", target.server.ServiceExecCount())
	}
}
