package demo

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
)

func newTestEngine(t *testing.T) *Engine {
	t.Helper()
	engine, err := NewEngine()
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return engine
}

func TestEmbeddedFixtureMatchesCanonical(t *testing.T) {
	canonical, err := os.ReadFile(filepath.Join("..", "..", "testdata", "demo-devices.json"))
	if err != nil {
		t.Fatalf("read canonical fixture: %v", err)
	}
	if string(canonical) != string(EmbeddedFixture()) {
		t.Fatal("internal/demo/testdata/demo-devices.json must stay byte identical to testdata/demo-devices.json")
	}
}

func TestEngineLoadsThreeSyntheticDevices(t *testing.T) {
	engine := newTestEngine(t)
	devices := engine.Devices()
	if len(devices) != 3 {
		t.Fatalf("expected 3 demo devices, got %d", len(devices))
	}
	for _, device := range devices {
		if !IsDocumentationAddr(device.Address) {
			t.Fatalf("device %s uses a non documentation address %q", device.ID, device.Address)
		}
		if !strings.HasSuffix(device.Hostname, ".example") {
			t.Fatalf("device %s hostname %q must use .example", device.ID, device.Hostname)
		}
		if !device.Adoption.Valid() || !device.Reachability.Valid() {
			t.Fatalf("device %s has an invalid state", device.ID)
		}
	}
}

func TestFixtureRejectsRealAddresses(t *testing.T) {
	// A routable address that is neither private nor a documentation range.
	notDocumentation := strings.Join([]string{"198", "18", "0", "1"}, ".")
	raw := strings.Replace(string(EmbeddedFixture()), "192.0.2.10", notDocumentation, 1)
	if _, err := NewEngineFromJSON([]byte(raw)); err == nil {
		t.Fatal("a non documentation address must be rejected")
	}
}

func TestFixtureRejectsRealHostnames(t *testing.T) {
	raw := strings.Replace(string(EmbeddedFixture()), "demo-node-1.example", "node-1.internal", 1)
	if _, err := NewEngineFromJSON([]byte(raw)); err == nil {
		t.Fatal("a hostname outside .example must be rejected")
	}
}

func TestFixtureRejectsUnknownFields(t *testing.T) {
	raw := strings.Replace(string(EmbeddedFixture()), `"schemaVersion"`, `"unexpected": true, "schemaVersion"`, 1)
	if _, err := NewEngineFromJSON([]byte(raw)); err == nil {
		t.Fatal("unknown fixture fields must be rejected")
	}
}

func TestDevicesListIsIsolatedPerClient(t *testing.T) {
	engine := newTestEngine(t)

	a := engine.Call(domain.ClientA, domain.ActionDevicesList, nil)
	if !a.OK || a.ResultCode != domain.ResultOK {
		t.Fatalf("devices_list for client-a failed: %+v", a)
	}
	b := engine.Call(domain.ClientB, domain.ActionDevicesList, nil)
	if !b.OK {
		t.Fatalf("devices_list for client-b failed: %+v", b)
	}

	listA := a.Data["devices"].([]map[string]any)
	listB := b.Data["devices"].([]map[string]any)
	if len(listA) != 2 || len(listB) != 1 {
		t.Fatalf("expected 2 devices for client-a and 1 for client-b, got %d and %d", len(listA), len(listB))
	}
	for _, entry := range listA {
		if entry["deviceId"] == "dev-demo-2" {
			t.Fatal("client-a must not see the device granted only to client-b")
		}
	}
	if listB[0]["deviceId"] != "dev-demo-2" {
		t.Fatalf("client-b must only see dev-demo-2, got %v", listB[0]["deviceId"])
	}
}

func TestDevicesListNeverExposesAddresses(t *testing.T) {
	engine := newTestEngine(t)
	res := engine.Call(domain.ClientA, domain.ActionDevicesList, nil)
	for _, entry := range res.Data["devices"].([]map[string]any) {
		if _, ok := entry["address"]; ok {
			t.Fatal("devices_list must not expose a network address")
		}
	}
}

func TestUnauthorizedDeviceIsDenied(t *testing.T) {
	engine := newTestEngine(t)
	res := engine.Call(domain.ClientA, domain.ActionDiskUsage, map[string]any{"device_id": "dev-demo-2"})
	if res.OK || res.ResultCode != domain.ResultDeniedNotAuthorized {
		t.Fatalf("expected denied_not_authorized, got %+v", res)
	}
	if res.Data != nil {
		t.Fatal("a denied call must not return data")
	}
}

func TestUnknownDeviceIsNotDistinguishable(t *testing.T) {
	engine := newTestEngine(t)
	res := engine.Call(domain.ClientA, domain.ActionDiskUsage, map[string]any{"device_id": "dev-does-not-exist"})
	if res.ResultCode != domain.ResultDeniedNotAuthorized {
		t.Fatalf("an unknown device must look like an unauthorized one, got %+v", res)
	}
}

func TestGrantScopesActions(t *testing.T) {
	engine := newTestEngine(t)
	// client-a holds no service_health grant on the offline device.
	res := engine.Call(domain.ClientA, domain.ActionServiceHealth, map[string]any{
		"device_id": "dev-demo-3",
		"service":   "demo-agent",
	})
	if res.ResultCode != domain.ResultDeniedNotAuthorized {
		t.Fatalf("expected denied_not_authorized, got %+v", res)
	}
}

func TestDiskUsageAllowedByGrant(t *testing.T) {
	engine := newTestEngine(t)
	res := engine.Call(domain.ClientA, domain.ActionDiskUsage, map[string]any{"device_id": "dev-demo-1"})
	if !res.OK || res.ResultCode != domain.ResultOK {
		t.Fatalf("disk_usage must be allowed: %+v", res)
	}
	volumes, ok := res.Data["volumes"].([]domain.Volume)
	if !ok || len(volumes) != 2 {
		t.Fatalf("unexpected volumes: %#v", res.Data["volumes"])
	}
}

func TestDiskUsageMountFilterAndMiss(t *testing.T) {
	engine := newTestEngine(t)
	ok := engine.Call(domain.ClientA, domain.ActionDiskUsage, map[string]any{"device_id": "dev-demo-1", "mount": "/var"})
	if !ok.OK || len(ok.Data["volumes"].([]domain.Volume)) != 1 {
		t.Fatalf("mount filter failed: %+v", ok)
	}
	miss := engine.Call(domain.ClientA, domain.ActionDiskUsage, map[string]any{"device_id": "dev-demo-1", "mount": "/nope"})
	if miss.OK || miss.ResultCode != domain.ResultNotFound {
		t.Fatalf("expected not_found, got %+v", miss)
	}
}

func TestDeviceProfileExcludesSensitiveFields(t *testing.T) {
	engine := newTestEngine(t)
	res := engine.Call(domain.ClientB, domain.ActionDeviceProfile, map[string]any{"device_id": "dev-demo-2"})
	if !res.OK {
		t.Fatalf("device_profile failed: %+v", res)
	}
	device := res.Data["device"].(map[string]any)
	for _, forbidden := range []string{"address", "hostKey", "users", "volumes", "services"} {
		if _, ok := device[forbidden]; ok {
			t.Fatalf("device_profile must not expose %q", forbidden)
		}
	}
}

func TestOfflineDeviceIsDenied(t *testing.T) {
	engine := newTestEngine(t)
	res := engine.Call(domain.ClientA, domain.ActionDiskUsage, map[string]any{"device_id": "dev-demo-3"})
	if res.OK || res.ResultCode != domain.ResultDeniedDeviceOffline {
		t.Fatalf("expected denied_device_offline, got %+v", res)
	}
}

func TestServiceHealthNeedsOneTimeApproval(t *testing.T) {
	engine := newTestEngine(t)
	args := map[string]any{"device_id": "dev-demo-1", "service": "demo-agent"}

	first := engine.Call(domain.ClientA, domain.ActionServiceHealth, args)
	if first.OK || first.ResultCode != domain.ResultApprovalPending {
		t.Fatalf("expected approval_pending, got %+v", first)
	}
	if first.Approval == nil || first.Approval.RequestID == "" {
		t.Fatal("a pending call must return the approval request")
	}
	if !first.Approval.SingleUse || first.Approval.PolicyVersion != PolicyVersion {
		t.Fatalf("approval must be single use and bound to the policy: %+v", first.Approval)
	}

	again := engine.Call(domain.ClientA, domain.ActionServiceHealth, args)
	if again.RequestID != first.RequestID {
		t.Fatalf("a repeated pending call must reuse the request, got %q and %q", first.RequestID, again.RequestID)
	}

	if _, err := engine.Approve(first.RequestID); err != nil {
		t.Fatalf("approve: %v", err)
	}

	allowed := engine.Call(domain.ClientA, domain.ActionServiceHealth, args)
	if !allowed.OK || allowed.ResultCode != domain.ResultOK {
		t.Fatalf("approved call must run: %+v", allowed)
	}
	if allowed.Decision != domain.AuditDecisionApproved {
		t.Fatalf("expected an approved audit decision, got %q", allowed.Decision)
	}
	if _, ok := allowed.Data["service"]; !ok {
		t.Fatalf("service_health must return the service summary: %#v", allowed.Data)
	}

	replay := engine.Call(domain.ClientA, domain.ActionServiceHealth, args)
	if replay.OK || replay.ResultCode != domain.ResultDeniedApprovalReplay {
		t.Fatalf("a consumed approval must not be replayable, got %+v", replay)
	}
}

func TestDeniedApprovalBlocks(t *testing.T) {
	engine := newTestEngine(t)
	args := map[string]any{"device_id": "dev-demo-1", "service": "demo-agent"}

	pending := engine.Call(domain.ClientA, domain.ActionServiceHealth, args)
	if _, err := engine.Deny(pending.RequestID); err != nil {
		t.Fatalf("deny: %v", err)
	}
	res := engine.Call(domain.ClientA, domain.ActionServiceHealth, args)
	if res.OK || res.ResultCode != domain.ResultDeniedApprovalDenied {
		t.Fatalf("expected denied_approval_denied, got %+v", res)
	}
}

func TestApprovalIsBoundToArguments(t *testing.T) {
	engine := newTestEngine(t)
	first := engine.Call(domain.ClientA, domain.ActionServiceHealth, map[string]any{
		"device_id": "dev-demo-1", "service": "demo-agent",
	})
	if _, err := engine.Approve(first.RequestID); err != nil {
		t.Fatalf("approve: %v", err)
	}
	other := engine.Call(domain.ClientA, domain.ActionServiceHealth, map[string]any{
		"device_id": "dev-demo-1", "service": "demo-indexer",
	})
	if other.OK || other.ResultCode != domain.ResultApprovalPending {
		t.Fatalf("an approval must not cover different arguments, got %+v", other)
	}
	if other.RequestID == first.RequestID {
		t.Fatal("different arguments must produce a different request")
	}
}

func TestApprovalExpires(t *testing.T) {
	engine := newTestEngine(t)
	base := time.Unix(1700000000, 0).UTC()
	clock := base
	engine.SetClock(func() time.Time { return clock })

	args := map[string]any{"device_id": "dev-demo-1", "service": "demo-agent"}
	pending := engine.Call(domain.ClientA, domain.ActionServiceHealth, args)
	if pending.ResultCode != domain.ResultApprovalPending {
		t.Fatalf("expected pending, got %+v", pending)
	}
	clock = base.Add(DefaultApprovalTTL + time.Minute)
	res := engine.Call(domain.ClientA, domain.ActionServiceHealth, args)
	if res.OK || res.ResultCode != domain.ResultDeniedApprovalExpired {
		t.Fatalf("expected denied_approval_expired, got %+v", res)
	}
}

func TestRevokeBlocksPendingAndFutureCalls(t *testing.T) {
	engine := newTestEngine(t)
	args := map[string]any{"device_id": "dev-demo-1", "service": "demo-agent"}
	pending := engine.Call(domain.ClientA, domain.ActionServiceHealth, args)
	if _, err := engine.Approve(pending.RequestID); err != nil {
		t.Fatalf("approve: %v", err)
	}

	grant, err := engine.RevokeGrant(domain.ClientA, "dev-demo-1")
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if !grant.Revoked {
		t.Fatal("grant must be revoked")
	}
	if grant.RemoteCleanupPending {
		t.Fatal("an online device must not report remote cleanup pending")
	}

	res := engine.Call(domain.ClientA, domain.ActionServiceHealth, args)
	if res.OK || res.ResultCode != domain.ResultDeniedGrantRevoked {
		t.Fatalf("a revoked grant must block even an approved request, got %+v", res)
	}
	visible := engine.VisibleDevices(domain.ClientA)
	for _, entry := range visible {
		if entry["deviceId"] == "dev-demo-1" {
			t.Fatal("a revoked device must disappear from devices_list")
		}
	}
}

func TestOfflineRevokeReportsRemoteCleanupPending(t *testing.T) {
	engine := newTestEngine(t)
	grant, err := engine.RevokeGrant(domain.ClientA, "dev-demo-3")
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if !grant.RemoteCleanupPending {
		t.Fatal("revoking an unreachable device must report remote cleanup pending")
	}
	for _, device := range engine.Devices() {
		if device.ID == "dev-demo-3" && !device.RemoteCleanupPending {
			t.Fatal("the device must carry the remote cleanup pending flag")
		}
	}
}

func TestRevokeUnknownGrant(t *testing.T) {
	engine := newTestEngine(t)
	if _, err := engine.RevokeGrant(domain.ClientB, "dev-demo-1"); err != ErrGrantNotFound {
		t.Fatalf("expected ErrGrantNotFound, got %v", err)
	}
}

func TestEmergencyStopBlocksNewCalls(t *testing.T) {
	engine := newTestEngine(t)
	if err := engine.EngageEmergencyStop(); err != nil {
		t.Fatalf("engage: %v", err)
	}
	if !engine.EmergencyStopActive() {
		t.Fatal("emergency stop must be active")
	}
	res := engine.Call(domain.ClientA, domain.ActionDiskUsage, map[string]any{"device_id": "dev-demo-1"})
	if res.OK || res.ResultCode != domain.ResultBlockedEmergencyStop {
		t.Fatalf("expected blocked_emergency_stop, got %+v", res)
	}
	if err := engine.EngageEmergencyStop(); err != ErrEmergencyStopState {
		t.Fatalf("engaging twice must fail, got %v", err)
	}
	if err := engine.ResetEmergencyStop(); err != nil {
		t.Fatalf("reset: %v", err)
	}
	after := engine.Call(domain.ClientA, domain.ActionDiskUsage, map[string]any{"device_id": "dev-demo-1"})
	if !after.OK {
		t.Fatalf("calls must work again after the reset: %+v", after)
	}
}

func TestUnknownClientAndTool(t *testing.T) {
	engine := newTestEngine(t)
	if res := engine.Call(domain.ClientID("client-z"), domain.ActionDevicesList, nil); res.ResultCode != domain.ResultDeniedUnknownClient {
		t.Fatalf("expected denied_unknown_client, got %+v", res)
	}
	if res := engine.Call(domain.ClientA, domain.Action("reboot"), nil); res.ResultCode != domain.ResultUnknownTool {
		t.Fatalf("expected unknown_tool, got %+v", res)
	}
}

func TestInvalidArgs(t *testing.T) {
	engine := newTestEngine(t)
	res := engine.Call(domain.ClientA, domain.ActionDiskUsage, map[string]any{})
	if res.ResultCode != domain.ResultInvalidArgs {
		t.Fatalf("expected invalid_args, got %+v", res)
	}
}

func TestCreateApprovalRequest(t *testing.T) {
	engine := newTestEngine(t)
	approval, err := engine.CreateApprovalRequest(domain.ClientA, "dev-demo-1", domain.ActionServiceHealth, map[string]any{
		"device_id": "dev-demo-1",
		"service":   "demo-agent",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if approval.Decision != domain.DecisionPending {
		t.Fatalf("expected a pending request, got %q", approval.Decision)
	}
	same, err := engine.CreateApprovalRequest(domain.ClientA, "dev-demo-1", domain.ActionServiceHealth, map[string]any{
		"device_id": "dev-demo-1",
		"service":   "demo-agent",
	})
	if err != nil {
		t.Fatalf("create again: %v", err)
	}
	if same.RequestID != approval.RequestID {
		t.Fatal("an existing pending request must be reused")
	}
}

func TestCreateApprovalRequestRejectsBadInput(t *testing.T) {
	engine := newTestEngine(t)
	if _, err := engine.CreateApprovalRequest(domain.ClientA, "dev-demo-1", domain.ActionDiskUsage, map[string]any{"device_id": "dev-demo-1"}); err != ErrUnsupportedAction {
		t.Fatalf("expected ErrUnsupportedAction, got %v", err)
	}
	if _, err := engine.CreateApprovalRequest(domain.ClientA, "dev-demo-2", domain.ActionServiceHealth, map[string]any{"device_id": "dev-demo-2", "service": "demo-agent"}); err != ErrNotAuthorized {
		t.Fatalf("expected ErrNotAuthorized, got %v", err)
	}
	if _, err := engine.CreateApprovalRequest(domain.ClientA, "dev-unknown", domain.ActionServiceHealth, map[string]any{"device_id": "dev-unknown", "service": "demo-agent"}); err != ErrDeviceNotFound {
		t.Fatalf("expected ErrDeviceNotFound, got %v", err)
	}
	if _, err := engine.CreateApprovalRequest(domain.ClientID("nope"), "dev-demo-1", domain.ActionServiceHealth, map[string]any{"device_id": "dev-demo-1", "service": "demo-agent"}); err != ErrUnknownClient {
		t.Fatalf("expected ErrUnknownClient, got %v", err)
	}
}

func TestDecideUnknownRequest(t *testing.T) {
	engine := newTestEngine(t)
	if _, err := engine.Approve("apr-999999"); err != ErrApprovalNotFound {
		t.Fatalf("expected ErrApprovalNotFound, got %v", err)
	}
}

func TestDecideTwiceFails(t *testing.T) {
	engine := newTestEngine(t)
	pending := engine.Call(domain.ClientA, domain.ActionServiceHealth, map[string]any{
		"device_id": "dev-demo-1", "service": "demo-agent",
	})
	if _, err := engine.Approve(pending.RequestID); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if _, err := engine.Deny(pending.RequestID); err != domain.ErrApprovalNotPending {
		t.Fatalf("expected ErrApprovalNotPending, got %v", err)
	}
}

func TestAuditTrailIsRedacted(t *testing.T) {
	engine := newTestEngine(t)
	engine.Call(domain.ClientA, domain.ActionDiskUsage, map[string]any{"device_id": "dev-demo-1"})
	engine.Call(domain.ClientA, domain.ActionServiceHealth, map[string]any{"device_id": "dev-demo-1", "service": "demo-agent"})

	events := engine.AuditEvents()
	if len(events) < 2 {
		t.Fatalf("expected at least two audit events, got %d", len(events))
	}
	for _, event := range events {
		if event.ClientCode != "client-a" {
			t.Fatalf("unexpected client code %q", event.ClientCode)
		}
		if event.DeviceCode != "demo-node-1" {
			t.Fatalf("audit must use the device code, got %q", event.DeviceCode)
		}
		for _, forbidden := range []string{"192.0.2.10", "demo-node-1.example", "/home/"} {
			if strings.Contains(event.Note, forbidden) || strings.Contains(event.DeviceCode, forbidden) {
				t.Fatalf("audit event leaked %q: %+v", forbidden, event)
			}
		}
		if event.PolicyVersion != PolicyVersion {
			t.Fatalf("unexpected policy version %q", event.PolicyVersion)
		}
	}
}

func TestAuditRecordsOperatorDecisions(t *testing.T) {
	engine := newTestEngine(t)
	pending := engine.Call(domain.ClientA, domain.ActionServiceHealth, map[string]any{
		"device_id": "dev-demo-1", "service": "demo-agent",
	})
	if _, err := engine.Approve(pending.RequestID); err != nil {
		t.Fatalf("approve: %v", err)
	}
	found := false
	for _, event := range engine.AuditEvents() {
		if event.Action == "approval_decide" && event.RequestID == pending.RequestID {
			found = true
			if event.Decision != domain.AuditDecisionApproved {
				t.Fatalf("unexpected decision %q", event.Decision)
			}
		}
	}
	if !found {
		t.Fatal("the operator decision must be audited")
	}
}

func TestRevokeVoidsPendingApproval(t *testing.T) {
	engine := newTestEngine(t)
	args := map[string]any{"device_id": "dev-demo-1", "service": "demo-agent"}
	pending := engine.Call(domain.ClientA, domain.ActionServiceHealth, args)
	if pending.ResultCode != domain.ResultApprovalPending {
		t.Fatalf("expected pending, got %+v", pending)
	}

	if _, err := engine.RevokeGrant(domain.ClientA, "dev-demo-1"); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	// The old pending request must be void: it can no longer be approved.
	if _, err := engine.Approve(pending.RequestID); !errors.Is(err, domain.ErrApprovalCanceled) {
		t.Fatalf("a voided request must not be approvable, got %v", err)
	}
	for _, approval := range engine.Approvals() {
		if approval.RequestID == pending.RequestID && !approval.Canceled() {
			t.Fatalf("the revoked request must be canceled: %+v", approval)
		}
	}

	res := engine.Call(domain.ClientA, domain.ActionServiceHealth, args)
	if res.OK || res.ResultCode != domain.ResultDeniedGrantRevoked {
		t.Fatalf("a revoked grant must block the call, got %+v", res)
	}
}

func TestRevokeVoidsApprovedButUnusedApproval(t *testing.T) {
	engine := newTestEngine(t)
	args := map[string]any{"device_id": "dev-demo-1", "service": "demo-agent"}
	pending := engine.Call(domain.ClientA, domain.ActionServiceHealth, args)
	if _, err := engine.Approve(pending.RequestID); err != nil {
		t.Fatalf("approve: %v", err)
	}

	if _, err := engine.RevokeGrant(domain.ClientA, "dev-demo-1"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	for _, approval := range engine.Approvals() {
		if approval.RequestID == pending.RequestID {
			if !approval.Canceled() || approval.Usable(time.Now()) {
				t.Fatalf("an approved but unused request must be void after a revoke: %+v", approval)
			}
		}
	}
}

func TestEmergencyStopVoidsTheWholeQueue(t *testing.T) {
	engine := newTestEngine(t)
	approvedArgs := map[string]any{"device_id": "dev-demo-1", "service": "demo-agent"}
	pendingArgs := map[string]any{"device_id": "dev-demo-1", "service": "demo-indexer"}

	approved := engine.Call(domain.ClientA, domain.ActionServiceHealth, approvedArgs)
	if _, err := engine.Approve(approved.RequestID); err != nil {
		t.Fatalf("approve: %v", err)
	}
	stillPending := engine.Call(domain.ClientA, domain.ActionServiceHealth, pendingArgs)
	if stillPending.ResultCode != domain.ResultApprovalPending {
		t.Fatalf("expected a second pending request, got %+v", stillPending)
	}

	if err := engine.EngageEmergencyStop(); err != nil {
		t.Fatalf("engage: %v", err)
	}
	for _, approval := range engine.Approvals() {
		if !approval.Canceled() {
			t.Fatalf("emergency stop must void every pending and unused approved request: %+v", approval)
		}
	}

	if err := engine.ResetEmergencyStop(); err != nil {
		t.Fatalf("reset: %v", err)
	}

	// Releasing the stop must not make the old approval usable again.
	res := engine.Call(domain.ClientA, domain.ActionServiceHealth, approvedArgs)
	if res.OK {
		t.Fatalf("an approval voided by the emergency stop must not authorize a call: %+v", res)
	}
	if res.ResultCode != domain.ResultApprovalPending {
		t.Fatalf("a fresh request must be opened instead, got %+v", res)
	}
	if res.RequestID == approved.RequestID {
		t.Fatal("the voided request must not be reused")
	}
	for _, approval := range engine.Approvals() {
		if approval.RequestID == approved.RequestID && !approval.Canceled() {
			t.Fatalf("the old approval must stay canceled: %+v", approval)
		}
	}
}

func TestPolicyVersionChangeVoidsAnApproval(t *testing.T) {
	engine := newTestEngine(t)
	args := map[string]any{"device_id": "dev-demo-1", "service": "demo-agent"}
	pending := engine.Call(domain.ClientA, domain.ActionServiceHealth, args)
	if _, err := engine.Approve(pending.RequestID); err != nil {
		t.Fatalf("approve: %v", err)
	}

	engine.SetPolicyVersion("m0-demo-2")
	if engine.PolicyVersion() != "m0-demo-2" {
		t.Fatalf("unexpected policy version %q", engine.PolicyVersion())
	}

	res := engine.Call(domain.ClientA, domain.ActionServiceHealth, args)
	if res.OK {
		t.Fatalf("an approval from an older policy must never authorize a call: %+v", res)
	}
	if res.ResultCode != domain.ResultApprovalPending || res.RequestID == pending.RequestID {
		t.Fatalf("a fresh request under the new policy was expected, got %+v", res)
	}
	for _, approval := range engine.Approvals() {
		if approval.RequestID == pending.RequestID && !approval.Canceled() {
			t.Fatalf("the stale approval must be void: %+v", approval)
		}
		if approval.RequestID == res.RequestID && approval.PolicyVersion != "m0-demo-2" {
			t.Fatalf("a new request must carry the current policy version: %+v", approval)
		}
	}
}

func TestAuditTimeUsesTheEngineClock(t *testing.T) {
	engine := newTestEngine(t)
	fixed := time.Unix(1700000000, 0).UTC()
	engine.SetClock(func() time.Time { return fixed })
	engine.Call(domain.ClientA, domain.ActionDiskUsage, map[string]any{"device_id": "dev-demo-1"})
	events := engine.AuditEvents()
	if len(events) == 0 {
		t.Fatal("expected an audit event")
	}
	last := events[len(events)-1]
	if !last.Time.Equal(fixed) {
		t.Fatalf("the audit time must come from the engine clock, got %s want %s", last.Time, fixed)
	}
	if last.Time.Location() != time.UTC {
		t.Fatalf("the audit time must be recorded in UTC, got %s", last.Time.Location())
	}
}

func TestUnknownArgumentIsRejectedByTheEngine(t *testing.T) {
	engine := newTestEngine(t)
	res := engine.Call(domain.ClientA, domain.ActionDiskUsage, map[string]any{"device_id": "dev-demo-1", "sudo": "true"})
	if res.OK || res.ResultCode != domain.ResultInvalidArgs {
		t.Fatalf("an unknown argument must be rejected, got %+v", res)
	}
}
func TestDevicesAreCopies(t *testing.T) {
	engine := newTestEngine(t)
	devices := engine.Devices()
	devices[0].Code = "tampered"
	if engine.Devices()[0].Code == "tampered" {
		t.Fatal("Devices must return copies")
	}
}

func TestEngineIsConcurrencySafe(t *testing.T) {
	engine := newTestEngine(t)
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			engine.Call(domain.ClientA, domain.ActionDevicesList, nil)
			engine.Call(domain.ClientB, domain.ActionDiskUsage, map[string]any{"device_id": "dev-demo-2"})
		}()
	}
	for i := 0; i < 8; i++ {
		<-done
	}
	if len(engine.AuditEvents()) < 16 {
		t.Fatalf("expected at least 16 audit events, got %d", len(engine.AuditEvents()))
	}
}
