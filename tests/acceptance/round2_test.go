package acceptance

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/control"
	"github.com/lba0zi/hometower/internal/discovery"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/store"
	"github.com/lba0zi/hometower/internal/testssh"
)

func TestRound2ExclusiveInstallLeaseBlocksDuplicateAndBindingChanges(t *testing.T) {
	const password = "OneTime-Pass-42"
	target := newPasswordSSH(t, password, false)
	c := startLocalConsole(t, t.TempDir(), keyring.NewMemory(), discovery.NewStatic())
	defer c.stop()
	id, _ := onboard(t, c, target)

	target.server.SetDelay(testssh.CommandReadKeys, 600*time.Millisecond)
	defer target.server.SetDelay(testssh.CommandReadKeys, 0)
	done := make(chan int, 1)
	go func() {
		status, _ := c.do(http.MethodPost, "/api/local/devices/"+id+"/install-key", map[string]any{"password": password})
		done <- status
	}()
	deadline := time.Now().Add(5 * time.Second)
	for target.server.ExecCountFor(testssh.CommandReadKeys) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the first install never reached the remote read")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// A concurrent duplicate install must be refused immediately by the
	// exclusive per-device lease.
	status, payload := c.do(http.MethodPost, "/api/local/devices/"+id+"/install-key", map[string]any{"password": password})
	if status == http.StatusOK {
		t.Fatalf("a concurrent duplicate install must be refused: %v", payload)
	}
	if message, _ := payload["error"].(string); !strings.Contains(message, "another install") {
		t.Fatalf("the duplicate refusal must name the in-flight mutation, got %v", payload)
	}

	// Binding changes share the same exclusive lease and must be refused
	// while the install is in flight.
	status, payload = c.do(http.MethodPost, "/api/local/devices/"+id+"/address", map[string]any{"address": "192.0.2.99", "port": 22})
	if status == http.StatusOK {
		t.Fatalf("UpdateAddress must be refused while an install is in flight: %v", payload)
	}
	status, payload = c.do(http.MethodPost, "/api/local/devices/"+id+"/unsupported", map[string]any{"reason": "changed mind"})
	if status == http.StatusOK {
		t.Fatalf("MarkUnsupported must be refused while an install is in flight: %v", payload)
	}

	select {
	case status := <-done:
		if status != http.StatusOK {
			t.Fatalf("the first install should complete successfully, got %d", status)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the first install did not complete")
	}
	device := firstDevice(t, c.mustGet("/api/local/devices", http.StatusOK))
	if device["adoption"] != "managed" {
		t.Fatalf("the completed install should leave the device managed: %v", device)
	}
}

func TestRound2EmergencyStopAbortsVerifyAfterFreshWriteAndInstalledKey(t *testing.T) {
	const password = "OneTime-Pass-42"
	for _, preinstalled := range []bool{false, true} {
		name := "fresh-write"
		if preinstalled {
			name = "already-installed-key"
		}
		t.Run(name, func(t *testing.T) {
			target := newPasswordSSH(t, password, false)
			c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
			defer c.stop()
			id, line := onboard(t, c, target)
			if preinstalled {
				target.install(t, line)
			}
			target.server.SetDelay(testssh.CommandProbe, 1500*time.Millisecond)
			defer target.server.SetDelay(testssh.CommandProbe, 0)

			done := make(chan int, 1)
			go func() {
				status, _ := c.do(http.MethodPost, "/api/local/devices/"+id+"/install-key", map[string]any{"password": password})
				done <- status
			}()
			deadline := time.Now().Add(5 * time.Second)
			for target.server.ExecCountFor(testssh.CommandProbe) == 0 {
				if time.Now().After(deadline) {
					t.Fatal("verification never reached the read-only probe")
				}
				time.Sleep(10 * time.Millisecond)
			}
			c.mustPost("/api/local/emergency-stop", map[string]any{}, http.StatusOK)
			select {
			case status := <-done:
				if status == http.StatusOK {
					t.Fatal("the install must not succeed after the emergency stop aborts verification")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the aborted install did not return")
			}
			device := firstDevice(t, c.mustGet("/api/local/devices", http.StatusOK))
			if device["adoption"] == "managed" {
				t.Fatalf("an aborted verification must never mark the device managed: %v", device)
			}
			target.server.SetDelay(testssh.CommandProbe, 0)
			c.mustPost("/api/local/emergency-stop/reset", map[string]any{}, http.StatusOK)
		})
	}
}

func TestRound2StartupCancelsPendingProposalAfterFailedCleanup(t *testing.T) {
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	if err := c.ledger.SaveLead(domain.DiscoveryLead{
		ID: "lead-round2-proposal", DeviceName: "HomeNAS", Address: "192.0.2.70", Port: 22,
		Source: "mdns", Vendor: "Synology", OSHint: domain.OSFamilyLinux,
		ProtocolHint: domain.ProtocolSSH, Services: []string{"SSH"}, State: domain.LeadPending,
		DiscoveredAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seed lead: %v", err)
	}
	clientID, token := c.newClient("round2 restart agent")
	c.mustPost("/api/local/clients/"+clientID+"/capabilities", map[string]any{
		"allowDiscoveryRead": true, "allowOnboardingRequest": true,
	}, http.StatusOK)
	listed := c.mustCall(token, "discovered_devices", nil)
	entries := listed["data"].(map[string]any)["devices"].([]any)
	leadRef := stringOf(t, entries[0].(map[string]any), "lead_ref")
	requested := c.mustCall(token, "request_onboarding", map[string]any{
		"lead_ref": leadRef, "suggested_username": "hometower",
	})
	proposalID := stringOf(t, requested["data"].(map[string]any), "proposal_id")

	db := rawLedger(t, c.ledger.Path())
	if _, err := db.Exec(`CREATE TRIGGER fail_stop_proposal_cancel BEFORE UPDATE ON onboarding_proposals
		BEGIN SELECT RAISE(ABORT, 'forced proposal cancel failure'); END`); err != nil {
		t.Fatalf("install trigger: %v", err)
	}
	status, _ := c.do(http.MethodPost, "/api/local/emergency-stop", map[string]any{})
	if status == http.StatusOK {
		t.Fatal("the emergency stop cleanup should fail while the trigger is installed")
	}
	proposal, err := c.ledger.Proposal(proposalID)
	if err != nil || proposal.Status != domain.ProposalPending {
		t.Fatalf("the failed transaction must leave the proposal pending: %+v %v", proposal, err)
	}
	if _, err := db.Exec("DROP TRIGGER fail_stop_proposal_cancel"); err != nil {
		t.Fatalf("drop trigger: %v", err)
	}

	restarted, err := control.New(control.Config{Store: c.ledger, Keyring: c.keyring})
	if err != nil {
		t.Fatalf("restarting the gate after recovery: %v", err)
	}
	if restarted.EmergencyStopActive() {
		t.Fatal("a restarted gate starts released")
	}
	proposal, err = c.ledger.Proposal(proposalID)
	if err != nil || proposal.Status != domain.ProposalCanceled {
		t.Fatalf("startup recovery must cancel the leftover proposal: %+v %v", proposal, err)
	}
	status, payload := c.do(http.MethodPost, "/api/local/proposals/"+proposalID+"/approve", map[string]any{})
	if status == http.StatusOK {
		t.Fatalf("a canceled leftover proposal must never be approved: %v", payload)
	}
	devices := c.mustGet("/api/local/devices", http.StatusOK)["devices"].([]any)
	if len(devices) != 0 {
		t.Fatalf("a refused approval must not add a device: %v", devices)
	}
}

func TestRound2StartupRefusesWhenLeftoverCancelFails(t *testing.T) {
	ledger, err := store.OpenInDir(t.TempDir())
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}
	t.Cleanup(func() { _ = ledger.Close() })
	now := time.Now().UTC()
	if err := ledger.SaveProposal(domain.OnboardingProposal{
		ID: "prop-startup-refuse", ClientID: "cli-startup", LeadID: "lead-startup",
		Status: domain.ProposalPending, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
	}); err != nil {
		t.Fatalf("seed proposal: %v", err)
	}
	db := rawLedger(t, ledger.Path())
	if _, err := db.Exec(`CREATE TRIGGER fail_startup_cancel BEFORE UPDATE ON onboarding_proposals
		BEGIN SELECT RAISE(ABORT, 'forced startup cancel failure'); END`); err != nil {
		t.Fatalf("install trigger: %v", err)
	}
	if _, err := control.New(control.Config{Store: ledger, Keyring: keyring.NewMemory()}); err == nil {
		t.Fatal("control startup must refuse when it cannot cancel leftover state")
	}
}

func TestRound2StartAuditFailureBlocksInstallerWrite(t *testing.T) {
	const password = "OneTime-Pass-42"
	target := newPasswordSSH(t, password, false)
	c := startLocalConsole(t, t.TempDir(), keyring.NewMemory(), discovery.NewStatic())
	defer c.stop()
	id, _ := onboard(t, c, target)
	before := target.remoteKeys(t)

	db := rawLedger(t, c.ledger.Path())
	if _, err := db.Exec(`CREATE TRIGGER fail_install_start BEFORE INSERT ON audit_events
		WHEN NEW.action = 'device_key_install_start' BEGIN SELECT RAISE(ABORT, 'forced start audit failure'); END`); err != nil {
		t.Fatalf("install trigger: %v", err)
	}
	status, payload := c.do(http.MethodPost, "/api/local/devices/"+id+"/install-key", map[string]any{"password": password})
	if status == http.StatusOK {
		t.Fatalf("an unwritable durable start audit record must refuse the install: %v", payload)
	}
	if after := target.remoteKeys(t); after != before {
		t.Fatalf("the remote account file must not be written when the start audit fails: %q", after)
	}
	if target.server.ExecCountFor(testssh.CommandWriteKeys) != 0 {
		t.Fatalf("the remote CAS write must never be dispatched after a failed start audit, got %d", target.server.ExecCountFor(testssh.CommandWriteKeys))
	}
}

func TestRound2RejectCannotOverwriteACanceledProposal(t *testing.T) {
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	if err := c.ledger.SaveLead(domain.DiscoveryLead{
		ID: "lead-round2-reject", DeviceName: "HomeNAS", Address: "192.0.2.70", Port: 22,
		Source: "mdns", Vendor: "Synology", OSHint: domain.OSFamilyLinux,
		ProtocolHint: domain.ProtocolSSH, Services: []string{"SSH"}, State: domain.LeadPending,
		DiscoveredAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seed lead: %v", err)
	}
	clientID, token := c.newClient("round2 reject agent")
	c.mustPost("/api/local/clients/"+clientID+"/capabilities", map[string]any{
		"allowDiscoveryRead": true, "allowOnboardingRequest": true,
	}, http.StatusOK)
	listed := c.mustCall(token, "discovered_devices", nil)
	entries := listed["data"].(map[string]any)["devices"].([]any)
	leadRef := stringOf(t, entries[0].(map[string]any), "lead_ref")
	requested := c.mustCall(token, "request_onboarding", map[string]any{
		"lead_ref": leadRef, "suggested_username": "hometower",
	})
	proposalID := stringOf(t, requested["data"].(map[string]any), "proposal_id")

	// The emergency stop cancels the pending proposal.
	c.mustPost("/api/local/emergency-stop", map[string]any{}, http.StatusOK)
	c.mustPost("/api/local/emergency-stop/reset", map[string]any{}, http.StatusOK)
	status, _ := c.do(http.MethodPost, "/api/local/proposals/"+proposalID+"/reject", map[string]any{})
	if status == http.StatusOK {
		t.Fatal("a canceled proposal must not be rejected")
	}
	proposal, err := c.ledger.Proposal(proposalID)
	if err != nil || proposal.Status != domain.ProposalCanceled {
		t.Fatalf("the canceled proposal must stay canceled: %+v %v", proposal, err)
	}
	events, err := c.ledger.AuditEvents(500)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	for _, event := range events {
		if event.Action == "onboarding_proposal_reject" {
			t.Fatalf("a canceled proposal must not record an audited rejection: %+v", event)
		}
	}
}

func TestRound2RejectAuditFailureRollsBackTheRejection(t *testing.T) {
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	if err := c.ledger.SaveProposal(domain.OnboardingProposal{
		ID: "prop-round2-audit", ClientID: "cli-round2", LeadID: "lead-round2",
		DeviceName: "HomeNAS", SuggestedUsername: "hometower",
		Status: domain.ProposalPending, CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(15 * time.Minute),
	}); err != nil {
		t.Fatalf("seed proposal: %v", err)
	}
	db := rawLedger(t, c.ledger.Path())
	if _, err := db.Exec(`CREATE TRIGGER fail_reject_audit BEFORE INSERT ON audit_events
		WHEN NEW.action = 'onboarding_proposal_reject' BEGIN SELECT RAISE(ABORT, 'forced reject audit failure'); END`); err != nil {
		t.Fatalf("install trigger: %v", err)
	}
	status, _ := c.do(http.MethodPost, "/api/local/proposals/prop-round2-audit/reject", map[string]any{})
	if status == http.StatusOK {
		t.Fatal("a rejection whose audit write fails must be refused")
	}
	proposal, err := c.ledger.Proposal("prop-round2-audit")
	if err != nil || proposal.Status != domain.ProposalPending {
		t.Fatalf("a failed rejection audit must roll the status back to pending: %+v %v", proposal, err)
	}
	if _, err := db.Exec("DROP TRIGGER fail_reject_audit"); err != nil {
		t.Fatalf("drop trigger: %v", err)
	}
}

func TestRound2DeviceRevokeCancelFailureIsNotClaimed(t *testing.T) {
	c := startM2Console(t, t.TempDir(), keyring.NewMemory(), m2Options{})
	defer c.stop()
	added := c.mustPost("/api/local/devices", map[string]any{
		"alias": "nas", "address": "192.0.2.60", "port": 22, "username": "hometower",
	}, http.StatusCreated)
	deviceID := stringOf(t, deviceOf(t, added), "id")
	now := time.Now().UTC()
	if err := c.ledger.SaveApproval(domain.Approval{
		RequestID: "req-round2-revoke", Client: domain.ClientA,
		DeviceID: deviceID, Action: domain.ActionServiceHealth, NormalizedArgs: "{}",
		PolicyVersion: "m2-local-1", CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		SingleUse: true, Decision: domain.DecisionPending,
	}); err != nil {
		t.Fatalf("seed approval: %v", err)
	}
	db := rawLedger(t, c.ledger.Path())
	if _, err := db.Exec(`CREATE TRIGGER fail_revoke_approval_cancel BEFORE UPDATE ON approvals
		BEGIN SELECT RAISE(ABORT, 'forced approval cancel failure'); END`); err != nil {
		t.Fatalf("install trigger: %v", err)
	}
	status, payload := c.do(http.MethodPost, "/api/local/devices/"+deviceID+"/revoke", map[string]any{})
	if status == http.StatusOK {
		t.Fatalf("a revoke whose approval cancellation fails must be refused: %v", payload)
	}
	device, err := c.ledger.Device(deviceID)
	if err != nil {
		t.Fatalf("read device: %v", err)
	}
	if device.Adoption == domain.AdoptionRevoked {
		t.Fatalf("the device must not be saved revoked when the atomic approval cancellation failed: %+v", device)
	}
	approval, err := c.ledger.ApprovalByID("req-round2-revoke")
	if err != nil || approval.Canceled() {
		t.Fatalf("the approval must not be canceled when the transaction rolled back: %+v %v", approval, err)
	}
}
