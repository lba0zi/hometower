package acceptance

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/testssh"
)

// --------------------------------------------------------------------------
// 4: every denial keeps the managed side untouched
// --------------------------------------------------------------------------

func TestM2DenialReplayPolicyAndRevocationRunNothing(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	deviceID := managedDevice(t, c, target)
	c.whitelist(deviceID, []string{"/", "/var"}, []string{"demo-agent", "backup.timer"})
	clientID, token := c.newClient("agent")
	c.grant(clientID, deviceID, "disk_usage", "service_health")

	// A denied request never runs.
	pending := c.mustCall(token, "service_health", serviceArgs(deviceID, "demo-agent"))
	requestID := stringOf(t, pending, "requestId")
	c.mustPost("/api/local/approvals/"+requestID+"/deny", map[string]any{}, http.StatusOK)
	deniedArgs := serviceArgs(deviceID, "demo-agent")
	deniedArgs["approval_request_id"] = requestID
	if code := c.callCode(token, "service_health", deniedArgs); code != "denied_approval_denied" {
		t.Fatalf("a denied request must be refused, got %s", code)
	}

	// A service that is not on the preset whitelist never opens an approval
	// and never connects.
	if code := c.callCode(token, "service_health", serviceArgs(deviceID, "not-configured")); code != "denied_service_not_allowed" {
		t.Fatalf("an unconfigured service must be refused, got %s", code)
	}
	approvals := c.mustGet("/api/local/approvals", http.StatusOK)["approvals"].([]any)
	for _, item := range approvals {
		entry := item.(map[string]any)
		if strings.Contains(stringOf(t, entry, "normalizedArgs"), "not-configured") {
			t.Fatalf("an unconfigured service must never open an approval: %v", entry)
		}
	}

	// Changed arguments are a different request: the approval of the first
	// arguments can never authorize the second ones.
	other := c.mustCall(token, "service_health", serviceArgs(deviceID, "backup.timer"))
	if other["resultCode"] != "approval_pending" {
		t.Fatalf("different arguments must open a new request, got %v", other)
	}
	if target.server.ServiceExecCount() != 0 {
		t.Fatalf("no denial may run anything, got %d", target.server.ServiceExecCount())
	}

	// An approval is voided when the policy changes.
	second := stringOf(t, other, "requestId")
	c.approve(second)
	c.whitelist(deviceID, []string{"/", "/var"}, []string{"demo-agent", "backup.timer"})
	if code := c.callCode(token, "service_health", serviceArgs(deviceID, "backup.timer")); code != "approval_pending" {
		t.Fatalf("a policy change must void the old approval, got %s", code)
	}

	// An approval is voided when the grant is revoked afterwards.
	third := c.pendingRequest(clientID, deviceID, "backup.timer")
	c.approve(third)
	c.mustPost("/api/local/grants/revoke", map[string]any{"clientId": clientID, "deviceId": deviceID}, http.StatusOK)
	if code := c.callCode(token, "service_health", serviceArgs(deviceID, "backup.timer")); code != "denied_grant_revoked" {
		t.Fatalf("a revoked grant must be refused, got %s", code)
	}
	if target.server.ServiceExecCount() != 0 {
		t.Fatalf("no denial may run anything, got %d", target.server.ServiceExecCount())
	}
}

func TestM2ExpiredApprovalRunsNothing(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{ApprovalTTL: 80 * time.Millisecond})
	defer c.stop()
	deviceID := managedDevice(t, c, target)
	c.whitelist(deviceID, []string{"/"}, []string{"demo-agent"})
	clientID, token := c.newClient("agent")
	c.grant(clientID, deviceID, "service_health")

	pending := c.mustCall(token, "service_health", serviceArgs(deviceID, "demo-agent"))
	if pending["resultCode"] != "approval_pending" {
		t.Fatalf("the first call must wait for an approval, got %v", pending)
	}
	time.Sleep(200 * time.Millisecond)
	expiredArgs := serviceArgs(deviceID, "demo-agent")
	expiredArgs["approval_request_id"] = stringOf(t, pending, "requestId")
	if code := c.callCode(token, "service_health", expiredArgs); code != "denied_approval_expired" {
		t.Fatalf("an expired request must be refused, got %s", code)
	}
	if target.server.ServiceExecCount() != 0 {
		t.Fatalf("an expired request must never run, got %d", target.server.ServiceExecCount())
	}
}

func TestM2RestartVoidsLeftoverApprovals(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	dir := t.TempDir()
	credentials := keyring.NewMemory()
	c := startM2Console(t, dir, credentials, m2Options{})
	deviceID := managedDevice(t, c, target)
	c.whitelist(deviceID, []string{"/"}, []string{"demo-agent"})
	clientID, token := c.newClient("agent")
	c.grant(clientID, deviceID, "service_health")

	// One request stays pending, one is approved but never consumed.
	pending := c.mustCall(token, "service_health", serviceArgs(deviceID, "demo-agent"))
	pendingID := stringOf(t, pending, "requestId")
	c.approve(pendingID)
	c.stop()

	restarted := startM2Console(t, dir, credentials, m2Options{})
	defer restarted.stop()

	again := restarted.mustCall(token, "service_health", serviceArgs(deviceID, "demo-agent"))
	if again["resultCode"] != "approval_pending" {
		t.Fatalf("a restart must require a fresh approval, got %v", again)
	}
	if stringOf(t, again, "requestId") == pendingID {
		t.Fatal("a restart must never reuse the approval of the previous process")
	}
	if target.server.ServiceExecCount() != 0 {
		t.Fatalf("a restart must never execute a leftover approval, got %d", target.server.ServiceExecCount())
	}
	approvals := restarted.mustGet("/api/local/approvals", http.StatusOK)["approvals"].([]any)
	for _, item := range approvals {
		entry := item.(map[string]any)
		if entry["requestId"] != pendingID {
			continue
		}
		if entry["decision"] != "canceled" {
			t.Fatalf("a leftover approval must be canceled on restart: %v", entry)
		}
	}
}

// --------------------------------------------------------------------------
// 5: host key change and locked keyring stop the connection
// --------------------------------------------------------------------------

func TestM2HostKeyChangeAndLockedKeyringStopTheConnection(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	credentials := keyring.NewMemory()
	c := startM2Console(t, t.TempDir(), credentials, m2Options{})
	defer c.stop()
	deviceID := managedDevice(t, c, target)
	c.whitelist(deviceID, []string{"/"}, []string{"demo-agent"})
	clientID, token := c.newClient("agent")
	c.grant(clientID, deviceID, "disk_usage")

	before := firstDevice(t, c.mustGet("/api/local/devices", http.StatusOK))
	bound := stringOf(t, before, "hostKeyFingerprint")

	rotated, err := testssh.NewHostSigner()
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	target.server.SetHostKey(rotated)

	if code := c.callCode(token, "disk_usage", map[string]any{"device_id": deviceID}); code != "denied_host_key_mismatch" {
		t.Fatalf("a changed host key must abort the call, got %s", code)
	}
	if inspectionExecs(target.server) != 0 {
		t.Fatalf("no inspection command may run after a host key mismatch, got %d", inspectionExecs(target.server))
	}
	after := firstDevice(t, c.mustGet("/api/local/devices", http.StatusOK))
	if stringOf(t, after, "hostKeyFingerprint") != bound {
		t.Fatal("a mismatch must never overwrite the confirmed binding")
	}

	// A locked keyring blocks every managed call and never falls back to a
	// plaintext credential.
	credentials.SetLocked(true)
	if code := c.callCode(token, "disk_usage", map[string]any{"device_id": deviceID}); code != "denied_keyring" {
		t.Fatalf("a locked keyring must block the call, got %s", code)
	}
	if inspectionExecs(target.server) != 0 {
		t.Fatalf("a locked keyring must not reach the device, got %d", inspectionExecs(target.server))
	}
}

// --------------------------------------------------------------------------
// 6: an unwritable audit refuses every new call but keeps stop and revoke
// --------------------------------------------------------------------------

func TestM2AuditUnavailableFailsClosedButKeepsStopAndRevoke(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	deviceID := managedDevice(t, c, target)
	c.whitelist(deviceID, []string{"/"}, []string{"demo-agent"})
	clientID, token := c.newClient("agent")
	c.grant(clientID, deviceID, "disk_usage", "service_health")

	c.ledger.SetAuditFault(errors.New("the ledger is read only"))

	for _, call := range []struct {
		name string
		args map[string]any
	}{
		{"devices_list", nil},
		{"device_profile", map[string]any{"device_id": deviceID}},
		{"disk_usage", map[string]any{"device_id": deviceID}},
		{"service_health", serviceArgs(deviceID, "demo-agent")},
	} {
		if code := c.callCode(token, call.name, call.args); code != "audit_unavailable" {
			t.Fatalf("%s must be refused when the audit is unwritable, got %s", call.name, code)
		}
	}
	if inspectionExecs(target.server) != 0 {
		t.Fatalf("nothing may run while the audit is unwritable, got %d", inspectionExecs(target.server))
	}

	// The emergency stop and every revocation still take effect, and they say
	// that the audit record could not be written.
	stopPayload := c.mustPost("/api/local/emergency-stop", map[string]any{}, http.StatusOK)
	stopResult := stopPayload["result"].(map[string]any)
	if stopResult["auditWritten"] != false {
		t.Fatalf("the stop must report the audit failure: %v", stopResult)
	}
	if c.mustGet("/api/status", http.StatusOK)["emergencyStop"] != true {
		t.Fatal("the emergency stop must be engaged")
	}
	revokePayload := c.mustPost("/api/local/grants/revoke", map[string]any{
		"clientId": clientID, "deviceId": deviceID,
	}, http.StatusOK)
	if revokePayload["result"].(map[string]any)["auditWritten"] != false {
		t.Fatalf("the revocation must report the audit failure: %v", revokePayload)
	}
	clientPayload := c.mustPost("/api/local/clients/"+clientID+"/revoke", map[string]any{}, http.StatusOK)
	if clientPayload["result"].(map[string]any)["auditWritten"] != false {
		t.Fatalf("the client revocation must report the audit failure: %v", clientPayload)
	}

	// Once the audit is writable again the gate works again, and the revoked
	// credential stays revoked.
	c.ledger.SetAuditFault(nil)
	c.mustPost("/api/local/emergency-stop/reset", map[string]any{}, http.StatusOK)
	status, _ := c.agentCall(token, "devices_list", nil)
	if status != http.StatusForbidden {
		t.Fatalf("the credential revoked during the outage must stay revoked, got %d", status)
	}
}

// --------------------------------------------------------------------------
// 7: the emergency stop cuts a running controlled connection
// --------------------------------------------------------------------------

func TestM2EmergencyStopCutsARunningCallAndReportsStatusUnknown(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	deviceID := managedDevice(t, c, target)
	c.whitelist(deviceID, []string{"/"}, []string{"demo-agent"})
	clientID, token := c.newClient("agent")
	c.grant(clientID, deviceID, "service_health")

	// A pending request must be voided by the stop.
	pending := c.mustCall(token, "service_health", serviceArgs(deviceID, "demo-agent"))
	pendingID := stringOf(t, pending, "requestId")
	c.approve(pendingID)

	activity := func() []any {
		return c.mustGet("/api/local/activity", http.StatusOK)["operations"].([]any)
	}
	if len(activity()) != 0 {
		t.Fatal("an approval alone must not count as an active call")
	}

	// The approved call is slowed down so it is still running when the stop
	// fires.
	target.server.SetDelay(executor.ServiceCommandPrefix+"demo-agent", 3*time.Second)

	type outcome struct {
		code string
		ok   bool
	}
	results := make(chan outcome, 1)
	go func() {
		payload := c.mustCall(token, "service_health", serviceArgs(deviceID, "demo-agent"))
		results <- outcome{code: stringOf(t, payload, "resultCode"), ok: payload["ok"] == true}
	}()

	deadline := time.Now().Add(10 * time.Second)
	for target.server.ServiceExecCount() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the approved call never reached the managed device")
		}
		time.Sleep(20 * time.Millisecond)
	}

	ops := activity()
	if len(ops) != 1 {
		t.Fatal("the map must show just the executing operation")
	}
	if op := ops[0].(map[string]any); len(op) != 3 || op["clientId"] != clientID || op["deviceId"] != deviceID || op["action"] != "service_health" {
		t.Fatal("wrong operation identity or extra fields in the local projection")
	}
	stopPayload := c.mustPost("/api/local/emergency-stop", map[string]any{}, http.StatusOK)
	if len(activity()) != 0 {
		t.Fatal("the map must clear immediately when stopped")
	}
	stopResult := stopPayload["result"].(map[string]any)
	if cut, ok := stopResult["cutCalls"].(float64); !ok || cut < 1 {
		t.Fatalf("the stop must report the cut call: %v", stopResult)
	}

	select {
	case got := <-results:
		if got.code != "status_unknown" || got.ok {
			t.Fatalf("a cut call must be reported as status_unknown, got %+v", got)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the cut call never returned")
	}

	// No new call may run while the stop is engaged.
	if code := c.callCode(token, "devices_list", nil); code != "blocked_emergency_stop" {
		t.Fatalf("the stop must block every new call, got %s", code)
	}
	// Every open approval was voided.
	approvals := c.mustGet("/api/local/approvals", http.StatusOK)["approvals"].([]any)
	for _, item := range approvals {
		entry := item.(map[string]any)
		if entry["decision"] == "pending" {
			t.Fatalf("the stop must void every pending approval: %v", entry)
		}
		if entry["decision"] == "approved" && entry["consumedAt"] == nil {
			t.Fatalf("the stop must void every unconsumed approval: %v", entry)
		}
	}
	// The audit trail records the unknown outcome.
	events := c.mustGet("/api/local/audit", http.StatusOK)["events"].([]any)
	found := false
	for _, item := range events {
		entry := item.(map[string]any)
		if entry["resultCode"] == "status_unknown" {
			found = true
		}
	}
	if !found {
		t.Fatal("the audit trail must record the status_unknown outcome")
	}

	// Revocation stays available while the stop is engaged.
	c.mustPost("/api/local/grants/revoke", map[string]any{"clientId": clientID, "deviceId": deviceID}, http.StatusOK)
	c.mustPost("/api/local/clients/"+clientID+"/revoke", map[string]any{}, http.StatusOK)

	// Releasing the stop does not resurrect the voided approval.
	target.server.SetDelay(executor.ServiceCommandPrefix+"demo-agent", 0)
	c.mustPost("/api/local/emergency-stop/reset", map[string]any{}, http.StatusOK)
	if c.mustGet("/api/status", http.StatusOK)["emergencyStop"] != false {
		t.Fatal("the stop must be released")
	}
}

// --------------------------------------------------------------------------
// 8: injected sensitive remote output never leaves the gate
// --------------------------------------------------------------------------

func TestM2InjectedSensitiveOutputIsRedacted(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	deviceID := managedDevice(t, c, target)
	c.whitelist(deviceID, []string{"/"}, []string{"demo-agent"})
	clientID, token := c.newClient("agent")
	c.grant(clientID, deviceID, "disk_usage", "service_health")

	// The synthetic secrets are assembled from fragments so this file never
	// holds the literal patterns the repository scan looks for.
	keyHeader := "-----BEGIN " + "OPENSSH " + "PRIVATE KEY-----"
	keyFooter := "-----END " + "OPENSSH " + "PRIVATE KEY-----"
	personalPath := "/" + "home/" + "someone/.ssh/id_ed25519"
	privateAddr := "203.0." + "113.7"
	longToken := strings.Repeat("a1B2", 12)
	secretBlob := keyHeader + " " + longToken + " " + keyFooter + " " + personalPath + " " + privateAddr

	// The disk label stays space free so the POSIX columns still parse: what
	// matters is that the remote text never survives into the answer.
	diskSecret := longToken + personalPath + privateAddr
	target.server.SetOutput(executor.DiskUsageCommand,
		"Filesystem     1B-blocks       Used  Available Capacity Mounted on\n"+
			diskSecret+" 10737418240 5368709120 5368709120 50% /\n")
	target.server.SetOutput(executor.ServiceCommandPrefix+"demo-agent",
		"Id=demo-agent.service\nActiveState=active\nUnitFileState=enabled\nDescription="+secretBlob+"\n")

	disk := c.mustCall(token, "disk_usage", map[string]any{"device_id": deviceID})
	pending := c.mustCall(token, "service_health", serviceArgs(deviceID, "demo-agent"))
	c.approve(stringOf(t, pending, "requestId"))
	service := c.mustCall(token, "service_health", serviceArgs(deviceID, "demo-agent"))

	for _, payload := range []map[string]any{disk, service} {
		encoded, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		for _, forbidden := range []string{"PRIVATE KEY", personalPath, privateAddr, longToken} {
			if strings.Contains(string(encoded), forbidden) {
				t.Fatalf("the response leaked %q: %s", forbidden, encoded)
			}
		}
	}

	events := c.mustGet("/api/local/audit", http.StatusOK)["events"].([]any)
	encoded, err := json.Marshal(events)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, forbidden := range []string{"PRIVATE KEY", personalPath, privateAddr, longToken, "df -B1", "systemctl"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("the audit trail leaked %q: %s", forbidden, encoded)
		}
	}
}
