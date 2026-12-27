package control

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/store"
)

func newGate(t *testing.T) (*Manager, *store.Store) {
	t.Helper()
	ledger, err := store.OpenInDir(t.TempDir())
	if err != nil {
		t.Fatalf("open the ledger: %v", err)
	}
	t.Cleanup(func() { _ = ledger.Close() })
	gate, err := New(Config{
		Store:    ledger,
		Keyring:  keyring.NewMemory(),
		Executor: executor.New(executor.Options{Timeout: time.Second}),
	})
	if err != nil {
		t.Fatalf("build the gate: %v", err)
	}
	return gate, ledger
}

func putDevice(t *testing.T, ledger *store.Store, id string, adoption domain.AdoptionState) domain.OnboardDevice {
	t.Helper()
	now := time.Now().UTC()
	device := domain.OnboardDevice{
		ID: id, Code: "dev-" + id, Alias: id, Address: "127.0.0.1", Port: 22,
		Username: "hometower", Platform: "linux", Adoption: adoption,
		Reachability: domain.ReachabilityOnline, CreatedAt: now, UpdatedAt: now,
	}
	if err := ledger.SaveDevice(device); err != nil {
		t.Fatalf("save the device: %v", err)
	}
	return device
}

func newClient(t *testing.T, gate *Manager) domain.Client {
	t.Helper()
	client, _, _, err := gate.CreateClient("test agent")
	if err != nil {
		t.Fatalf("create the client: %v", err)
	}
	return client
}

func visibleIDs(t *testing.T, gate *Manager, client domain.Client) []string {
	t.Helper()
	res := gate.Call(context.Background(), client, domain.ActionDevicesList, nil)
	if !res.OK || res.ResultCode != domain.ResultOK {
		t.Fatalf("devices_list must succeed: %+v", res)
	}
	devices, ok := res.Data["devices"].([]map[string]any)
	if !ok {
		t.Fatalf("devices_list must return a device list: %+v", res.Data)
	}
	ids := make([]string, 0, len(devices))
	for _, entry := range devices {
		id, _ := entry["deviceId"].(string)
		ids = append(ids, id)
	}
	return ids
}

// --------------------------------------------------------------------------
// visibleDevicesLocked
// --------------------------------------------------------------------------

func TestDevicesListHidesEveryDeviceThatMayNotRun(t *testing.T) {
	gate, ledger := newGate(t)
	client := newClient(t, gate)

	managed := putDevice(t, ledger, "managed", domain.AdoptionManaged)
	revoked := putDevice(t, ledger, "revoked", domain.AdoptionRevoked)
	unsupported := putDevice(t, ledger, "unsupported", domain.AdoptionUnsupported)
	pending := putDevice(t, ledger, "pending", domain.AdoptionPendingVerify)

	for _, id := range []string{managed.ID, revoked.ID, unsupported.ID, pending.ID} {
		if _, _, err := gate.SetGrant(client.ID, id, []domain.Action{domain.ActionDeviceProfile}); err != nil {
			t.Fatalf("grant %s: %v", id, err)
		}
	}

	ids := visibleIDs(t, gate, client)
	if len(ids) != 1 || ids[0] != managed.ID {
		t.Fatalf("only the managed device may be visible, got %v", ids)
	}

	// Revoking the takeover hides the device even though the grant itself
	// was never revoked.
	managed.Adoption = domain.AdoptionRevoked
	if err := ledger.SaveDevice(managed); err != nil {
		t.Fatalf("revoke the device: %v", err)
	}
	if ids := visibleIDs(t, gate, client); len(ids) != 0 {
		t.Fatalf("a revoked device must never stay visible, got %v", ids)
	}
}

// --------------------------------------------------------------------------
// decide
// --------------------------------------------------------------------------

func savePending(t *testing.T, gate *Manager, ledger *store.Store, client domain.Client, deviceID, version string) domain.Approval {
	t.Helper()
	now := gate.clock()
	approval := domain.Approval{
		RequestID:      "req-" + gate.newID(),
		Client:         domain.ClientID(client.ID),
		DeviceID:       deviceID,
		Action:         domain.ActionServiceHealth,
		NormalizedArgs: fmt.Sprintf(`{"device_id":%q,"service":"demo-agent"}`, deviceID),
		PolicyVersion:  version,
		CreatedAt:      now,
		ExpiresAt:      now.Add(time.Hour),
		SingleUse:      true,
		Decision:       domain.DecisionPending,
	}
	if err := ledger.SaveApproval(approval); err != nil {
		t.Fatalf("save the approval: %v", err)
	}
	return approval
}

func assertDeniedAudit(t *testing.T, ledger *store.Store) {
	t.Helper()
	events, err := ledger.AuditEvents(200)
	if err != nil {
		t.Fatalf("read the audit trail: %v", err)
	}
	for _, event := range events {
		if event.Action == "approval_decide" && event.Decision == domain.AuditDecisionDenied {
			return
		}
	}
	t.Fatal("a refused approval must leave a denied audit record")
}

func TestApproveIsRefusedWhileTheEmergencyStopIsEngaged(t *testing.T) {
	gate, ledger := newGate(t)
	client := newClient(t, gate)
	device := putDevice(t, ledger, "dev-1", domain.AdoptionManaged)

	if _, err := gate.EngageEmergencyStop(); err != nil {
		t.Fatalf("engage the stop: %v", err)
	}
	approval := savePending(t, gate, ledger, client, device.ID, gate.policyVersion())

	if _, err := gate.Approve(approval.RequestID); !errors.Is(err, ErrEmergencyStopEngaged) {
		t.Fatalf("an approval must not be granted during the stop, got %v", err)
	}
	stored, err := ledger.ApprovalByID(approval.RequestID)
	if err != nil {
		t.Fatalf("read the approval: %v", err)
	}
	if stored.Decision != domain.DecisionPending {
		t.Fatalf("a refused approval must stay pending, got %s", stored.Decision)
	}
	assertDeniedAudit(t, ledger)
}

func TestApproveIsRefusedForARevokedClient(t *testing.T) {
	gate, ledger := newGate(t)
	client := newClient(t, gate)
	device := putDevice(t, ledger, "dev-1", domain.AdoptionManaged)

	if _, _, err := gate.RevokeClient(client.ID); err != nil {
		t.Fatalf("revoke the client: %v", err)
	}
	approval := savePending(t, gate, ledger, client, device.ID, gate.policyVersion())

	if _, err := gate.Approve(approval.RequestID); !errors.Is(err, ErrClientRevoked) {
		t.Fatalf("an approval must not be granted for a revoked credential, got %v", err)
	}
	assertDeniedAudit(t, ledger)
}

func TestApproveIsRefusedUnderAStalePolicyVersion(t *testing.T) {
	gate, ledger := newGate(t)
	client := newClient(t, gate)
	device := putDevice(t, ledger, "dev-1", domain.AdoptionManaged)

	approval := savePending(t, gate, ledger, client, device.ID, "m2-local-999")

	if _, err := gate.Approve(approval.RequestID); !errors.Is(err, ErrPolicyChanged) {
		t.Fatalf("an approval created under an old policy must be refused, got %v", err)
	}
	stored, err := ledger.ApprovalByID(approval.RequestID)
	if err != nil {
		t.Fatalf("read the approval: %v", err)
	}
	if stored.Decision != domain.DecisionPending {
		t.Fatalf("a refused approval must stay pending, got %s", stored.Decision)
	}
	assertDeniedAudit(t, ledger)
}

func TestApproveStillWorksUnderTheCurrentPolicy(t *testing.T) {
	gate, ledger := newGate(t)
	client := newClient(t, gate)
	device := putDevice(t, ledger, "dev-1", domain.AdoptionManaged)

	approval := savePending(t, gate, ledger, client, device.ID, gate.policyVersion())

	approved, err := gate.Approve(approval.RequestID)
	if err != nil {
		t.Fatalf("a valid approval must be granted: %v", err)
	}
	if approved.Decision != domain.DecisionApproved {
		t.Fatalf("the approval must be recorded as approved, got %s", approved.Decision)
	}
}

func TestDenyStaysAvailableInEveryRefusedState(t *testing.T) {
	gate, ledger := newGate(t)
	client := newClient(t, gate)
	device := putDevice(t, ledger, "dev-1", domain.AdoptionManaged)

	if _, err := gate.EngageEmergencyStop(); err != nil {
		t.Fatalf("engage the stop: %v", err)
	}
	approval := savePending(t, gate, ledger, client, device.ID, "m2-local-999")

	denied, err := gate.Deny(approval.RequestID)
	if err != nil {
		t.Fatalf("a denial must stay available: %v", err)
	}
	if denied.Decision != domain.DecisionDenied {
		t.Fatalf("the approval must be recorded as denied, got %s", denied.Decision)
	}
}

// --------------------------------------------------------------------------
// failExec
// --------------------------------------------------------------------------

func TestFailExecTellsAnEmergencyStopFromATimeout(t *testing.T) {
	gate, _ := newGate(t)

	timeout := gate.failExec(domain.CallResult{}, fmt.Errorf("cut: %w", executor.ErrInterrupted), "the fixed command failed")
	if timeout.ResultCode != domain.ResultStatusUnknown || timeout.Decision != domain.AuditDecisionInterrupted {
		t.Fatalf("an interrupted call must stay status_unknown: %+v", timeout)
	}
	if strings.Contains(timeout.Message, "cut off by the emergency stop") {
		t.Fatalf("a timeout must not be reported as an emergency stop: %q", timeout.Message)
	}
	if !strings.Contains(timeout.Message, "timeout") {
		t.Fatalf("a timeout must be named as such: %q", timeout.Message)
	}

	if _, err := gate.EngageEmergencyStop(); err != nil {
		t.Fatalf("engage the stop: %v", err)
	}
	stopped := gate.failExec(domain.CallResult{}, errors.New("the connection was closed"), "the fixed command failed")
	if stopped.ResultCode != domain.ResultStatusUnknown || stopped.Decision != domain.AuditDecisionInterrupted {
		t.Fatalf("a call cut by the stop must stay status_unknown: %+v", stopped)
	}
	if !strings.Contains(stopped.Message, "emergency stop") {
		t.Fatalf("a call cut by the stop must say so: %q", stopped.Message)
	}
}

// --------------------------------------------------------------------------
// one-time approval atomicity
// --------------------------------------------------------------------------

func TestOneTimeApprovalIsConsumedByExactlyOneConcurrentCall(t *testing.T) {
	gate, ledger := newGate(t)
	client := newClient(t, gate)
	// The device has no credential in the keyring, so the winning call fails
	// right after it consumed the approval. What matters here is that exactly
	// one caller got past the gate.
	device := putDevice(t, ledger, "dev-1", domain.AdoptionManaged)
	if _, _, err := gate.SetGrant(client.ID, device.ID, []domain.Action{domain.ActionServiceHealth}); err != nil {
		t.Fatalf("grant: %v", err)
	}
	if _, _, err := gate.SetDevicePolicy(device.ID, []string{"/"}, []string{"demo-agent"}); err != nil {
		t.Fatalf("whitelist: %v", err)
	}

	args := map[string]any{"device_id": device.ID, "service": "demo-agent"}
	first := gate.Call(context.Background(), client, domain.ActionServiceHealth, args)
	if first.ResultCode != domain.ResultApprovalPending {
		t.Fatalf("the first call must open an approval: %+v", first)
	}
	if _, err := gate.Approve(first.RequestID); err != nil {
		t.Fatalf("approve: %v", err)
	}

	// Explicitly targeting the same approved request id exercises the strict
	// single-use consumption path: exactly one caller may win.
	explicitArgs := map[string]any{
		"device_id": device.ID, "service": "demo-agent", "approval_request_id": first.RequestID,
	}
	const callers = 8
	results := make([]domain.CallResult, callers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for index := 0; index < callers; index++ {
		wg.Add(1)
		go func(slot int) {
			defer wg.Done()
			<-start
			results[slot] = gate.Call(context.Background(), client, domain.ActionServiceHealth, explicitArgs)
		}(index)
	}
	close(start)
	wg.Wait()

	won, replayed := 0, 0
	for _, res := range results {
		if res.ResultCode == domain.ResultDeniedApprovalReplay {
			replayed++
			continue
		}
		won++
	}
	if won != 1 || replayed != callers-1 {
		codes := make([]domain.ResultCode, 0, callers)
		for _, res := range results {
			codes = append(codes, res.ResultCode)
		}
		t.Fatalf("exactly one caller may consume the approval, got %d winner(s) and %d replay(s): %v", won, replayed, codes)
	}

	stored, err := ledger.ApprovalByID(first.RequestID)
	if err != nil {
		t.Fatalf("read the approval: %v", err)
	}
	if !stored.Consumed() {
		t.Fatal("the approval must be recorded as consumed")
	}
}

func TestHealthPlatformChangeFailsBeforeDispatch(t *testing.T) {
	gate, ledger := newGate(t)
	c := newClient(t, gate)
	d := putDevice(t, ledger, "test", domain.AdoptionManaged)
	d.OSFamily = domain.OSFamilyLinux
	if err := ledger.SaveDevice(d); err != nil {
		t.Fatal(err)
	}
	if _, _, err := gate.SetGrant(c.ID, d.ID, []domain.Action{domain.ActionSystemHealth}); err != nil {
		t.Fatal(err)
	}
	d.OSFamily = domain.OSFamilyWindows
	if err := ledger.SaveDevice(d); err != nil {
		t.Fatal(err)
	}
	if _, _, err := gate.SetGrant(c.ID, d.ID, []domain.Action{domain.ActionSystemHealth}); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("granted health on Windows")
	}
	result := gate.Call(context.Background(), c, domain.ActionSystemHealth, map[string]any{"device_id": d.ID})
	if result.ResultCode != domain.ResultDeniedHealthUnsupported || !result.AuditWritten {
		t.Fatalf("unexpected result: %+v", result)
	}
}
