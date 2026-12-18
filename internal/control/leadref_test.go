package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/store"
)

func newClockedGate(t *testing.T, now *time.Time) (*Manager, *store.Store) {
	t.Helper()
	ledger, err := store.OpenInDir(t.TempDir())
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}
	t.Cleanup(func() { _ = ledger.Close() })
	gate, err := New(Config{
		Store:    ledger,
		Keyring:  keyring.NewMemory(),
		Executor: executor.New(executor.Options{Timeout: time.Second}),
		Now:      func() time.Time { return *now },
	})
	if err != nil {
		t.Fatalf("gate: %v", err)
	}
	return gate, ledger
}

func discoveredRefs(t *testing.T, gate *Manager, client domain.Client) []string {
	t.Helper()
	res := gate.Call(context.Background(), client, domain.ActionDiscoveredDevices, nil)
	if !res.OK {
		t.Fatalf("discovered_devices failed: %+v", res)
	}
	devices, _ := res.Data["devices"].([]map[string]any)
	refs := make([]string, 0, len(devices))
	for _, entry := range devices {
		ref, _ := entry["lead_ref"].(string)
		refs = append(refs, ref)
	}
	return refs
}

func TestLeadRefsAreRandomClientBoundAndNotDerivedFromAddress(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	gate, ledger := newClockedGate(t, &now)
	lead := seedNASLead(t, ledger, "lead-0123456789ab", "HomeNAS")
	a, _, _, err := gate.CreateClientWithCapabilities("client a", true, false)
	if err != nil {
		t.Fatalf("client a: %v", err)
	}
	b, _, _, err := gate.CreateClientWithCapabilities("client b", true, false)
	if err != nil {
		t.Fatalf("client b: %v", err)
	}
	refsA := discoveredRefs(t, gate, a)
	refsB := discoveredRefs(t, gate, b)
	if len(refsA) != 1 || len(refsB) != 1 {
		t.Fatalf("expected one ref per client, got %v and %v", refsA, refsB)
	}
	refA, refB := refsA[0], refsB[0]
	if !strings.HasPrefix(refA, "ref-") || len(refA) != 4+24 {
		t.Fatalf("lead_ref must be ref- plus 24 hex characters: %q", refA)
	}
	if refA == refB {
		t.Fatalf("two clients must receive different random refs: %q", refA)
	}
	if refA == lead.ID || refB == lead.ID {
		t.Fatalf("lead_ref must not expose the internal lead id: %q %q", refA, refB)
	}
	sum := sha256.Sum256([]byte(strings.ToLower(lead.Address)))
	derived := "lead-" + hex.EncodeToString(sum[:])[:12]
	for _, ref := range []string{refA, refB} {
		if ref == derived || strings.Contains(ref, hex.EncodeToString(sum[:])[:8]) {
			t.Fatalf("lead_ref must not be derived from the address hash: %q", ref)
		}
	}
	// The same client reuses its active reference for the same lead.
	if again := discoveredRefs(t, gate, a); len(again) != 1 || again[0] != refA {
		t.Fatalf("an active client ref should be reused: %v (first %q)", again, refA)
	}
}

func TestLeadRefScopeEnforcementAndUniformRefusals(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	gate, ledger := newClockedGate(t, &now)
	lead := seedNASLead(t, ledger, "lead-111122223333", "HomeNAS")

	clientA, _, _, err := gate.CreateClientWithCapabilities("client a", true, true)
	if err != nil {
		t.Fatalf("client a: %v", err)
	}
	clientB, _, _, err := gate.CreateClientWithCapabilities("client b", true, true)
	if err != nil {
		t.Fatalf("client b: %v", err)
	}
	requestOnly, _, _, err := gate.CreateClientWithCapabilities("request only", false, true)
	if err != nil {
		t.Fatalf("request only: %v", err)
	}
	refA := discoveredRefs(t, gate, clientA)[0]

	// Cross-client use is refused uniformly by both tools.
	crossGuide := gate.Call(context.Background(), clientB, domain.ActionOnboardingGuide, map[string]any{"lead_ref": refA})
	crossRequest := gate.Call(context.Background(), clientB, domain.ActionRequestOnboarding, map[string]any{
		"lead_ref": refA, "suggested_username": "hometower",
	})
	unknownGuide := gate.Call(context.Background(), clientB, domain.ActionOnboardingGuide, map[string]any{
		"lead_ref": "ref-ffffffffffffffffffffffff",
	})
	unknownRequest := gate.Call(context.Background(), clientB, domain.ActionRequestOnboarding, map[string]any{
		"lead_ref": "ref-ffffffffffffffffffffffff", "suggested_username": "hometower",
	})
	for name, res := range map[string]domain.CallResult{
		"cross guide": crossGuide, "cross request": crossRequest,
		"unknown guide": unknownGuide, "unknown request": unknownRequest,
	} {
		if res.OK || res.ResultCode != domain.ResultNotFound {
			t.Fatalf("%s must be uniformly refused as not_found: %+v", name, res)
		}
		if res.Message != invalidLeadRefMessage {
			t.Fatalf("%s must use the uniform opaque message, got %q", name, res.Message)
		}
	}

	// A request-only client gets no discovery metadata, only the minimal
	// proposal receipt, even with a valid client-bound ref.
	gate.mu.Lock()
	requestOnlyRef := gate.issueLeadRefLocked(requestOnly.ID, lead.ID, gate.clock())
	gate.mu.Unlock()
	created := gate.Call(context.Background(), requestOnly, domain.ActionRequestOnboarding, map[string]any{
		"lead_ref": requestOnlyRef, "suggested_username": "hometower",
	})
	if !created.OK || created.ResultCode != domain.ResultOK {
		t.Fatalf("request-only valid ref must still create a proposal: %+v", created)
	}
	if len(created.Data) != 3 {
		t.Fatalf("request-only receipt must hold only proposal_id, status and expires_at: %v", created.Data)
	}
	for _, forbidden := range []string{"device_name", "vendor", "services", "os_hint", "protocol_hint", "next_step"} {
		if _, exists := created.Data[forbidden]; exists {
			t.Fatalf("request-only receipt must not include %q: %v", forbidden, created.Data)
		}
	}
	if gate.Call(context.Background(), requestOnly, domain.ActionDiscoveredDevices, nil).ResultCode != domain.ResultDeniedScope {
		t.Fatal("a request-only client must not call discovered_devices")
	}
	if gate.Call(context.Background(), requestOnly, domain.ActionOnboardingGuide, map[string]any{
		"os_family": "linux",
	}).ResultCode != domain.ResultDeniedScope {
		t.Fatal("a request-only client must not call onboarding_guide")
	}

	// Withdrawing allowDiscoveryRead immediately refuses the discovery tools
	// and invalidates the refs already issued to that client.
	off := false
	if _, _, err := gate.UpdateClientCapabilities(clientA.ID, &off, nil); err != nil {
		t.Fatalf("withdraw discovery scope: %v", err)
	}
	if res := gate.Call(context.Background(), clientA, domain.ActionDiscoveredDevices, nil); res.ResultCode != domain.ResultDeniedScope {
		t.Fatalf("discovered_devices must be denied after scope withdrawal: %+v", res)
	}
	if res := gate.Call(context.Background(), clientA, domain.ActionOnboardingGuide, map[string]any{"lead_ref": refA}); res.ResultCode != domain.ResultDeniedScope {
		t.Fatalf("onboarding_guide must be denied after scope withdrawal: %+v", res)
	}
	on := true
	if _, _, err := gate.UpdateClientCapabilities(clientA.ID, &on, nil); err != nil {
		t.Fatalf("restore discovery scope: %v", err)
	}
	if res := gate.Call(context.Background(), clientA, domain.ActionOnboardingGuide, map[string]any{"lead_ref": refA}); res.ResultCode != domain.ResultNotFound {
		t.Fatalf("a ref issued before withdrawal must stay invalid: %+v", res)
	}
}

func TestLeadRefExpiresAndClientRevokeInvalidates(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	gate, ledger := newClockedGate(t, &now)
	seedNASLead(t, ledger, "lead-444455556666", "HomeNAS")
	client, _, _, err := gate.CreateClientWithCapabilities("expiring client", true, true)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	oldRef := discoveredRefs(t, gate, client)[0]
	now = now.Add(LeadRefTTL + time.Second)
	expired := gate.Call(context.Background(), client, domain.ActionOnboardingGuide, map[string]any{"lead_ref": oldRef})
	if expired.OK || expired.ResultCode != domain.ResultNotFound || expired.Message != invalidLeadRefMessage {
		t.Fatalf("an expired ref must be refused cleanly: %+v", expired)
	}
	freshRef := discoveredRefs(t, gate, client)[0]
	if freshRef == oldRef {
		t.Fatal("a fresh discovery must issue a new ref after expiry")
	}

	if _, _, err := gate.RevokeClient(client.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	gate.mu.Lock()
	remaining := len(gate.leadRefs)
	gate.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("revoking a client must invalidate its refs, %d remain", remaining)
	}
}
