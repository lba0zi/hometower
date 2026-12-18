package acceptance

import (
	"database/sql"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/discovery"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/testssh"
	"golang.org/x/crypto/ssh"
)

// rawLedger opens a second connection to the ledger file so a test can inject
// a real SQLite trigger failure on the audit table.
func rawLedger(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open raw ledger: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestBatch1InstallFailsClosedOnMixedDiagnosticAndPreservesAccount(t *testing.T) {
	const password = "OneTime-Pass-42"
	target := newPasswordSSH(t, password, false)
	c := startLocalConsole(t, t.TempDir(), keyring.NewMemory(), discovery.NewStatic())
	defer c.stop()
	id, _ := onboard(t, c, target)
	before := target.remoteKeys(t)

	target.server.SetFailReadKeys(true)
	target.server.SetReadKeysStderr("profile: /etc/foo: No such file or directory\ncat: authorized_keys: Permission denied\n")
	status, payload := c.do(http.MethodPost, "/api/local/devices/"+id+"/install-key", map[string]any{"password": password})
	if status == http.StatusOK {
		t.Fatalf("a mixed diagnostic read failure must refuse the install: %v", payload)
	}
	if after := target.remoteKeys(t); after != before {
		t.Fatalf("the existing account file must stay untouched: %q", after)
	}
	if strings.Contains(target.remoteKeys(t), "hometower-device-"+id) {
		t.Fatal("no key may be installed after a failed read")
	}
}

func TestBatch1InstallRefusesUnrestrictedExistingCopy(t *testing.T) {
	const password = "OneTime-Pass-42"
	target := newPasswordSSH(t, password, false)
	c := startLocalConsole(t, t.TempDir(), keyring.NewMemory(), discovery.NewStatic())
	defer c.stop()
	id, line := onboard(t, c, target)

	public, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatalf("parse device line: %v", err)
	}
	bare := string(ssh.MarshalAuthorizedKey(public)) + " unrestricted-copy\n"
	before := target.remoteKeys(t) + bare
	if err := os.WriteFile(target.keysPath, []byte(before), 0o600); err != nil {
		t.Fatalf("seed unrestricted copy: %v", err)
	}

	status, payload := c.do(http.MethodPost, "/api/local/devices/"+id+"/install-key", map[string]any{"password": password})
	if status == http.StatusOK {
		t.Fatalf("an unrestricted copy of HomeTower's key must refuse the install: %v", payload)
	}
	message, _ := payload["error"].(string)
	if !strings.Contains(strings.ToLower(message), "unrestricted") || !strings.Contains(strings.ToLower(message), "remove") {
		t.Fatalf("the refusal must tell the operator to remove the unrestricted entry: %q", message)
	}
	if after := target.remoteKeys(t); after != before {
		t.Fatalf("the account file must stay untouched: %q", after)
	}
}

func TestBatch1InstallRefusesOversizedAuthorizedKeys(t *testing.T) {
	const password = "OneTime-Pass-42"
	target := newPasswordSSH(t, password, false)
	c := startLocalConsole(t, t.TempDir(), keyring.NewMemory(), discovery.NewStatic())
	defer c.stop()
	id, _ := onboard(t, c, target)
	before := target.remoteKeys(t)
	target.server.SetReadKeysOversized(true)

	status, payload := c.do(http.MethodPost, "/api/local/devices/"+id+"/install-key", map[string]any{"password": password})
	if status == http.StatusOK {
		t.Fatalf("a truncated authorized_keys read must refuse the install: %v", payload)
	}
	if after := target.remoteKeys(t); after != before {
		t.Fatalf("the account file must stay untouched after an oversized read: %q", after)
	}
}

func TestBatch1InstallFailsClosedOnReadBackMismatch(t *testing.T) {
	const password = "OneTime-Pass-42"
	target := newPasswordSSH(t, password, false)
	c := startLocalConsole(t, t.TempDir(), keyring.NewMemory(), discovery.NewStatic())
	defer c.stop()
	id, _ := onboard(t, c, target)
	target.server.SetStaleReadAfterWrite(true)

	status, payload := c.do(http.MethodPost, "/api/local/devices/"+id+"/install-key", map[string]any{"password": password})
	if status == http.StatusOK {
		t.Fatalf("a stale read back must fail closed: %v", payload)
	}
	device := firstDevice(t, c.mustGet("/api/local/devices", http.StatusOK))
	if device["adoption"] == "managed" {
		t.Fatalf("an install whose read back did not match must never become managed: %v", device)
	}
}

func TestBatch1EmergencyStopCancelsInFlightInstallBeforeWrite(t *testing.T) {
	const password = "OneTime-Pass-42"
	target := newPasswordSSH(t, password, false)
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{Timeout: 5 * time.Second})
	defer c.stop()
	id, _ := onboard(t, c, target)
	before := target.remoteKeys(t)
	target.server.SetDelay(testssh.CommandReadKeys, time.Second)

	done := make(chan int, 1)
	go func() {
		status, _ := c.do(http.MethodPost, "/api/local/devices/"+id+"/install-key", map[string]any{"password": password})
		done <- status
	}()
	deadline := time.Now().Add(5 * time.Second)
	for target.server.ExecCountFor(testssh.CommandReadKeys) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the install never reached the read command")
		}
		time.Sleep(10 * time.Millisecond)
	}
	c.mustPost("/api/local/emergency-stop", map[string]any{}, http.StatusOK)
	select {
	case status := <-done:
		if status == http.StatusOK {
			t.Fatal("the install must be aborted by the emergency stop")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the in-flight install did not abort after the emergency stop")
	}
	if after := target.remoteKeys(t); after != before {
		t.Fatalf("the aborted install must not write the key: %q", after)
	}
	target.server.SetDelay(testssh.CommandReadKeys, 0)
	c.mustPost("/api/local/emergency-stop/reset", map[string]any{}, http.StatusOK)
}

func TestBatch1RevokeCancelsAndWaitsForInFlightInstall(t *testing.T) {
	const password = "OneTime-Pass-42"
	target := newPasswordSSH(t, password, false)
	c := startLocalConsole(t, t.TempDir(), keyring.NewMemory(), discovery.NewStatic())
	defer c.stop()
	id, _ := onboard(t, c, target)
	// The delayed write keeps the install in flight after its write command
	// was dispatched. The revoke must wait for that write to settle and then
	// remove the key it installed.
	target.server.SetDelay(testssh.CommandWriteKeys, 300*time.Millisecond)

	installDone := make(chan int, 1)
	go func() {
		status, _ := c.do(http.MethodPost, "/api/local/devices/"+id+"/install-key", map[string]any{"password": password})
		installDone <- status
	}()
	deadline := time.Now().Add(5 * time.Second)
	for target.server.ExecCountFor(testssh.CommandWriteKeys) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the install never reached the write command")
		}
		time.Sleep(10 * time.Millisecond)
	}

	result := c.mustPost("/api/local/devices/"+id+"/revoke", map[string]any{}, http.StatusOK)["result"].(map[string]any)
	if result["cleaned"] != true || result["remoteCleanupPending"] == true {
		t.Fatalf("the revoke must complete after the in-flight write settled: %v", result)
	}
	select {
	case status := <-installDone:
		if status == http.StatusOK {
			t.Fatal("the install must not succeed after the device was revoked")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the cancelled install did not return")
	}
	remote := target.remoteKeys(t)
	if strings.Contains(remote, "hometower-device-"+id) {
		t.Fatalf("the device key must not remain in the remote account: %q", remote)
	}
}

func TestBatch1ProposalApprovalRechecksScopeAndCancellation(t *testing.T) {
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	if err := c.ledger.SaveLead(domain.DiscoveryLead{
		ID: "lead-bbbbbbbbbbbb", DeviceName: "HomeNAS", Address: "192.0.2.70", Port: 22,
		Source: "mdns", Vendor: "Synology", OSHint: domain.OSFamilyLinux,
		ProtocolHint: domain.ProtocolSSH, Services: []string{"SSH"}, State: domain.LeadPending,
		DiscoveredAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seed lead: %v", err)
	}
	clientID, token := c.newClient("scope agent")
	// Enable both capabilities through the API so the client can request.
	c.mustPost("/api/local/clients/"+clientID+"/capabilities", map[string]any{
		"allowDiscoveryRead": true, "allowOnboardingRequest": true,
	}, http.StatusOK)

	listed := c.mustCall(token, "discovered_devices", nil)
	listedDevices := listed["data"].(map[string]any)["devices"].([]any)
	if len(listedDevices) != 1 {
		t.Fatalf("expected one lead, got %v", listedDevices)
	}
	leadRef := stringOf(t, listedDevices[0].(map[string]any), "lead_ref")
	requested := c.mustCall(token, "request_onboarding", map[string]any{
		"lead_ref": leadRef, "suggested_username": "hometower",
	})
	if requested["resultCode"] != "ok" {
		t.Fatalf("request_onboarding failed: %v", requested)
	}
	proposalID := stringOf(t, requested["data"].(map[string]any), "proposal_id")

	// Disabling the capability cancels the pending proposal; a late approval
	// must not overwrite the cancellation or create a device.
	c.mustPost("/api/local/clients/"+clientID+"/capabilities", map[string]any{
		"allowOnboardingRequest": false,
	}, http.StatusOK)
	status, payload := c.do(http.MethodPost, "/api/local/proposals/"+proposalID+"/approve", map[string]any{})
	if status == http.StatusOK {
		t.Fatalf("approving after the capability was disabled must fail: %v", payload)
	}
	devices := c.mustGet("/api/local/devices", http.StatusOK)["devices"].([]any)
	if len(devices) != 0 {
		t.Fatalf("a refused proposal approval must not add a device: %v", devices)
	}
	proposal, err := c.ledger.Proposal(proposalID)
	if err != nil {
		t.Fatalf("read proposal: %v", err)
	}
	if proposal.Status != domain.ProposalCanceled {
		t.Fatalf("the proposal must stay canceled, got %s", proposal.Status)
	}
}

func TestBatch1DurableAuditStartRecordFailureBlocksExecution(t *testing.T) {
	target, _ := newIsolatedSSH(t)
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	deviceID := managedDevice(t, c, target)
	c.whitelist(deviceID, []string{"/"}, []string{"demo-agent"})
	clientID, token := c.newClient("audit start agent")
	c.grant(clientID, deviceID, "disk_usage")

	db := rawLedger(t, c.ledger.Path())
	if _, err := db.Exec(`CREATE TRIGGER fail_disk_audit BEFORE INSERT ON audit_events
		WHEN NEW.action = 'disk_usage' BEGIN SELECT RAISE(ABORT, 'forced audit failure'); END`); err != nil {
		t.Fatalf("install audit trigger: %v", err)
	}
	result := c.mustCall(token, "disk_usage", map[string]any{"device_id": deviceID})
	if result["resultCode"] != "audit_unavailable" {
		t.Fatalf("a failed durable start record must refuse the call: %v", result)
	}
	if target.server.DiskUsageExecCount() != 0 {
		t.Fatalf("the remote tool must not run when the start record failed, got %d", target.server.DiskUsageExecCount())
	}
	if _, err := db.Exec("DROP TRIGGER fail_disk_audit"); err != nil {
		t.Fatalf("drop audit trigger: %v", err)
	}
	ok := c.mustCall(token, "disk_usage", map[string]any{"device_id": deviceID})
	if ok["resultCode"] != "ok" {
		t.Fatalf("the same call must work after the audit table recovers: %v", ok)
	}
}

func TestBatch1FailedProposalOrApprovalAuditReturnsErrorNotPending(t *testing.T) {
	// Proposal creation.
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	if err := c.ledger.SaveLead(domain.DiscoveryLead{
		ID: "lead-cccccccccccc", DeviceName: "HomeNAS", Address: "192.0.2.71", Port: 22,
		Source: "mdns", Vendor: "Synology", OSHint: domain.OSFamilyLinux,
		ProtocolHint: domain.ProtocolSSH, Services: []string{"SSH"}, State: domain.LeadPending,
		DiscoveredAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seed lead: %v", err)
	}
	clientID, token := c.newClient("proposal audit agent")
	c.mustPost("/api/local/clients/"+clientID+"/capabilities", map[string]any{
		"allowDiscoveryRead": true, "allowOnboardingRequest": true,
	}, http.StatusOK)

	db := rawLedger(t, c.ledger.Path())
	if _, err := db.Exec(`CREATE TRIGGER fail_proposal_audit BEFORE INSERT ON audit_events
		WHEN NEW.action = 'onboarding_proposal_request' BEGIN SELECT RAISE(ABORT, 'forced audit failure'); END`); err != nil {
		t.Fatalf("install proposal trigger: %v", err)
	}
	result := c.mustCall(token, "request_onboarding", map[string]any{
		"lead_ref": "lead-cccccccccccc", "suggested_username": "hometower",
	})
	if result["resultCode"] == "ok" || result["resultCode"] == "approval_pending" {
		t.Fatalf("an unsaved proposal must never be returned as pending: %v", result)
	}
	proposals, err := c.ledger.Proposals()
	if err != nil {
		t.Fatalf("list proposals: %v", err)
	}
	if len(proposals) != 0 {
		t.Fatalf("a proposal whose audit insert failed must be rolled back, got %v", proposals)
	}
	if _, err := db.Exec("DROP TRIGGER fail_proposal_audit"); err != nil {
		t.Fatalf("drop proposal trigger: %v", err)
	}

	// Approval creation.
	target, _ := newIsolatedSSH(t)
	deviceID := managedDevice(t, c, target)
	c.whitelist(deviceID, []string{"/"}, []string{"demo-agent"})
	c.grant(clientID, deviceID, "service_health")
	if _, err := db.Exec(`CREATE TRIGGER fail_approval_audit BEFORE INSERT ON audit_events
		WHEN NEW.action = 'approval_request' BEGIN SELECT RAISE(ABORT, 'forced audit failure'); END`); err != nil {
		t.Fatalf("install approval trigger: %v", err)
	}
	approvalResult := c.mustCall(token, "service_health", serviceArgs(deviceID, "demo-agent"))
	if approvalResult["resultCode"] == "ok" || approvalResult["resultCode"] == "approval_pending" {
		t.Fatalf("an unsaved approval must never be returned as pending: %v", approvalResult)
	}
	approvals, err := c.ledger.Approvals()
	if err != nil {
		t.Fatalf("list approvals: %v", err)
	}
	if len(approvals) != 0 {
		t.Fatalf("an approval whose audit insert failed must be rolled back, got %v", approvals)
	}
	if _, err := db.Exec("DROP TRIGGER fail_approval_audit"); err != nil {
		t.Fatalf("drop approval trigger: %v", err)
	}
}

func TestBatch1EmergencyStopCleanupFailureBlocksReset(t *testing.T) {
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	now := time.Now().UTC()
	if err := c.ledger.SaveApproval(domain.Approval{
		RequestID: "req-batch1-cleanup", Client: domain.ClientID("cli-batch1"),
		DeviceID: "dev-batch1", Action: domain.ActionServiceHealth, NormalizedArgs: "{}",
		PolicyVersion: "m2-local-1", CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		SingleUse: true, Decision: domain.DecisionPending,
	}); err != nil {
		t.Fatalf("seed pending approval: %v", err)
	}
	db := rawLedger(t, c.ledger.Path())
	if _, err := db.Exec(`CREATE TRIGGER fail_cancel BEFORE UPDATE ON approvals
		BEGIN SELECT RAISE(ABORT, 'forced cancellation failure'); END`); err != nil {
		t.Fatalf("install cancellation trigger: %v", err)
	}
	status, _ := c.do(http.MethodPost, "/api/local/emergency-stop", map[string]any{})
	if status == http.StatusOK {
		t.Fatal("a failed emergency-stop cleanup must be reported")
	}
	if c.mustGet("/api/status", http.StatusOK)["emergencyStop"] != true {
		t.Fatal("the emergency stop must stay engaged when cleanup fails")
	}
	status, _ = c.do(http.MethodPost, "/api/local/emergency-stop/reset", map[string]any{})
	if status == http.StatusOK {
		t.Fatal("reset must be refused while the emergency-stop cleanup is still failing")
	}
	if c.mustGet("/api/status", http.StatusOK)["emergencyStop"] != true {
		t.Fatal("the emergency stop must stay engaged until cleanup succeeds")
	}
	if _, err := db.Exec("DROP TRIGGER fail_cancel"); err != nil {
		t.Fatalf("drop cancellation trigger: %v", err)
	}
	c.mustPost("/api/local/emergency-stop/reset", map[string]any{}, http.StatusOK)
	if c.mustGet("/api/status", http.StatusOK)["emergencyStop"] != false {
		t.Fatal("reset must succeed once the cleanup completes")
	}
}

func TestBatch1BackupFilesAreUniqueBesideTheLedger(t *testing.T) {
	dir := t.TempDir()
	c := startM2Console(t, dir, keyring.NewMemory(), m2Options{})
	defer c.stop()
	first, err := c.ledger.Backup()
	if err != nil || first == "" {
		t.Fatalf("first backup: %q %v", first, err)
	}
	second, err := c.ledger.Backup()
	if err != nil || second == "" {
		t.Fatalf("second backup: %q %v", second, err)
	}
	if first == second {
		t.Fatalf("two rapid backups must use distinct names, got %q twice", first)
	}
	for _, path := range []string{first, second} {
		if filepath.Dir(path) != filepath.Dir(c.ledger.Path()) {
			t.Fatalf("backup %q must live beside the ledger", path)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat backup %q: %v", path, err)
		}
		if info.Size() == 0 {
			t.Fatalf("backup %q is empty", path)
		}
	}
}
