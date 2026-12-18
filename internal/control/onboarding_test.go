package control

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/store"
)

func seedNASLead(t *testing.T, ledger *store.Store, id, name string) domain.DiscoveryLead {
	t.Helper()
	lead := domain.DiscoveryLead{
		ID:           id,
		DeviceName:   name,
		Hostname:     "homenas.local",
		Address:      "192.0.2.50",
		Port:         22,
		ServiceType:  "_ssh._tcp.local.",
		Source:       "mdns",
		Vendor:       "Synology",
		MACPrefix:    "00:11:32",
		DeviceKind:   "server",
		OSHint:       domain.OSFamilyLinux,
		ProtocolHint: domain.ProtocolSSH,
		Services:     []string{"SSH", "SMB"},
		Sources:      []string{"mdns", "arp", "netbios"},
		State:        domain.LeadPending,
		DiscoveredAt: time.Now().UTC(),
	}
	if err := ledger.SaveLead(lead); err != nil {
		t.Fatalf("save lead: %v", err)
	}
	return lead
}

func testLeadRef(t *testing.T, gate *Manager, client domain.Client, lead domain.DiscoveryLead) string {
	t.Helper()
	gate.mu.Lock()
	defer gate.mu.Unlock()
	ref := gate.issueLeadRefLocked(client.ID, lead.ID, gate.clock())
	if ref == "" {
		t.Fatal("a lead reference must be issued")
	}
	return ref
}

func TestOnboardingToolsAreOptInAndRedacted(t *testing.T) {
	gate, ledger := newGate(t)
	lead := seedNASLead(t, ledger, "lead-0123456789ab", "HomeNAS")

	// Default client has both flags false and is refused with denied_scope.
	closed, _, _, err := gate.CreateClientWithCapabilities("closed agent", false, false)
	if err != nil {
		t.Fatalf("create closed client: %v", err)
	}
	for _, call := range []struct {
		name string
		args map[string]any
	}{
		{"discovered_devices", nil},
		{"onboarding_guide", map[string]any{"lead_ref": lead.ID}},
		{"request_onboarding", map[string]any{"lead_ref": lead.ID, "suggested_username": "hometower"}},
	} {
		res := gate.Call(context.Background(), closed, domain.Action(call.name), call.args)
		if res.OK || res.ResultCode != domain.ResultDeniedScope {
			t.Fatalf("%s must be denied_scope for a default client: %+v", call.name, res)
		}
	}

	// A discovery reader can list redacted leads and get a guide.
	reader, _, _, err := gate.CreateClientWithCapabilities("reader", true, false)
	if err != nil {
		t.Fatalf("create reader: %v", err)
	}
	res := gate.Call(context.Background(), reader, domain.ActionDiscoveredDevices, nil)
	if !res.OK || res.ResultCode != domain.ResultOK {
		t.Fatalf("discovered_devices must succeed: %+v", res)
	}
	devices, ok := res.Data["devices"].([]map[string]any)
	if !ok || len(devices) != 1 {
		t.Fatalf("expected one redacted lead, got %#v", res.Data)
	}
	entry := devices[0]
	entryRef, _ := entry["lead_ref"].(string)
	if !strings.HasPrefix(entryRef, "ref-") || entryRef == lead.ID || len(entryRef) != 28 {
		t.Fatalf("lead_ref must be an opaque random token: %#v", entry)
	}
	if entry["device_name"] != "HomeNAS" ||
		entry["vendor"] != "Synology" || entry["device_kind"] != "server" ||
		entry["os_hint"] != "linux" || entry["protocol_hint"] != "ssh" ||
		entry["ssh_open"] != true || entry["adb_open"] != false ||
		entry["onboarding_status"] != "not_added" {
		t.Fatalf("unexpected redacted entry: %#v", entry)
	}
	encoded, _ := json.Marshal(res.Data)
	for _, forbidden := range []string{"192.0.2.50", "00:11:32", "macPrefix", "address", "username", "fingerprint", "/home/"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("discovered_devices leaked %q: %s", forbidden, encoded)
		}
	}

	// Unknown arguments are rejected.
	bad := gate.Call(context.Background(), reader, domain.ActionDiscoveredDevices, map[string]any{"sudo": "true"})
	if bad.OK || bad.ResultCode != domain.ResultInvalidArgs {
		t.Fatalf("unknown argument must be invalid_args: %+v", bad)
	}
	// Filter and query work.
	connectable := gate.Call(context.Background(), reader, domain.ActionDiscoveredDevices, map[string]any{"filter": "connectable", "query": "synology"})
	if !connectable.OK || len(connectable.Data["devices"].([]map[string]any)) != 1 {
		t.Fatalf("connectable query must find the NAS: %+v", connectable)
	}
	none := gate.Call(context.Background(), reader, domain.ActionDiscoveredDevices, map[string]any{"query": "not-there"})
	if len(none.Data["devices"].([]map[string]any)) != 0 {
		t.Fatalf("a non matching query must be empty: %+v", none)
	}

	// Guide is tailored to Synology and reflects the client capability.
	guide := gate.Call(context.Background(), reader, domain.ActionOnboardingGuide, map[string]any{"lead_ref": entryRef})
	if !guide.OK {
		t.Fatalf("onboarding_guide must succeed: %+v", guide)
	}
	if guide.Data["os_hint"] != "linux" || guide.Data["protocol_hint"] != "ssh" ||
		guide.Data["ssh_open"] != true || guide.Data["onboarding_status"] != "not_added" ||
		guide.Data["can_request_onboarding"] != false {
		t.Fatalf("unexpected guide fields: %#v", guide.Data)
	}
	summary, _ := guide.Data["summary"].(string)
	if !strings.Contains(summary, "already enabled") || !strings.Contains(summary, "Synology") {
		t.Fatalf("Synology SSH summary missing: %q", summary)
	}
	if prereqs, ok := guide.Data["prerequisites"].([]string); !ok || len(prereqs) == 0 {
		t.Fatalf("prerequisites missing: %#v", guide.Data["prerequisites"])
	}
	if strings.Contains(string(mustJSON(guide.Data)), "192.0.2.50") || strings.Contains(string(mustJSON(guide.Data)), "00:11:32") {
		t.Fatalf("guide leaked discovery identifiers: %v", guide.Data)
	}
	generic := gate.Call(context.Background(), reader, domain.ActionOnboardingGuide, map[string]any{"os_family": "windows"})
	if !generic.OK || generic.Data["os_hint"] != "windows" {
		t.Fatalf("generic windows guide failed: %+v", generic)
	}

	// Ambiguous device_name returns candidate refs without leaking addresses.
	seedNASLead(t, ledger, "lead-abcdef012345", "HomeNAS")
	ambiguous := gate.Call(context.Background(), reader, domain.ActionOnboardingGuide, map[string]any{"device_name": "HomeNAS"})
	if !ambiguous.OK || ambiguous.Data["ambiguous"] != true {
		t.Fatalf("ambiguous name must return candidates: %+v", ambiguous)
	}
	if cands, ok := ambiguous.Data["candidates"].([]map[string]any); !ok || len(cands) != 2 {
		t.Fatalf("expected two candidate refs: %#v", ambiguous.Data)
	}
	if strings.Contains(string(mustJSON(ambiguous.Data)), "192.0.2.50") {
		t.Fatalf("ambiguous answer leaked an address: %v", ambiguous.Data)
	}

	// Request onboarding refuses privileged usernames and long notes.
	requester, _, _, err := gate.CreateClientWithCapabilities("requester", true, true)
	if err != nil {
		t.Fatalf("create requester: %v", err)
	}
	requesterRef := testLeadRef(t, gate, requester, lead)
	for _, name := range []string{"root", "Administrator", "admin", "SYSTEM"} {
		denied := gate.Call(context.Background(), requester, domain.ActionRequestOnboarding, map[string]any{
			"lead_ref": requesterRef, "suggested_username": name,
		})
		if denied.OK || denied.ResultCode != domain.ResultDeniedInvalidArgument {
			t.Fatalf("privileged username %q must be denied_invalid_argument: %+v", name, denied)
		}
	}
	longNote := strings.Repeat("a", 161)
	tooLong := gate.Call(context.Background(), requester, domain.ActionRequestOnboarding, map[string]any{
		"lead_ref": requesterRef, "suggested_username": "hometower", "note": longNote,
	})
	if tooLong.OK || tooLong.ResultCode != domain.ResultInvalidArgs {
		t.Fatalf("a note over 160 characters must be refused: %+v", tooLong)
	}

	created := gate.Call(context.Background(), requester, domain.ActionRequestOnboarding, map[string]any{
		"lead_ref": requesterRef, "suggested_username": "hometower",
		"suggested_alias": "HomeNAS", "note": "please onboard",
	})
	if !created.OK || created.ResultCode != domain.ResultOK || created.Data["status"] != "pending_operator_confirmation" {
		t.Fatalf("request_onboarding failed: %+v", created)
	}
	proposalID, _ := created.Data["proposal_id"].(string)
	if !strings.HasPrefix(proposalID, "prop-") {
		t.Fatalf("proposal id missing: %#v", created.Data)
	}
	encodedCreated, _ := json.Marshal(created.Data)
	for _, forbidden := range []string{"192.0.2.50", "00:11:32", "hometower@", "/home/"} {
		if strings.Contains(string(encodedCreated), forbidden) {
			t.Fatalf("request_onboarding leaked %q: %s", forbidden, encodedCreated)
		}
	}
	status := gate.Call(context.Background(), requester, domain.ActionDiscoveredDevices, nil)
	devices = status.Data["devices"].([]map[string]any)
	foundPending := false
	for _, item := range devices {
		if item["lead_ref"] == requesterRef && item["onboarding_status"] == "proposal_pending" {
			foundPending = true
		}
	}
	if !foundPending {
		t.Fatalf("pending proposal status missing: %#v", devices)
	}

	// Every proposal creation is in the redacted audit trail.
	events, err := ledger.AuditEvents(200)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	encodedEvents, _ := json.Marshal(events)
	if !strings.Contains(string(encodedEvents), "onboarding_proposal_request") {
		t.Fatalf("proposal creation was not audited: %s", encodedEvents)
	}
	for _, forbidden := range []string{"192.0.2.50", "00:11:32", "hometower"} {
		if strings.Contains(string(encodedEvents), forbidden) {
			t.Fatalf("audit leaked %q: %s", forbidden, encodedEvents)
		}
	}
}

func TestEmergencyStopRevokeAndCapabilityDisableCancelProposals(t *testing.T) {
	gate, ledger := newGate(t)
	lead := seedNASLead(t, ledger, "lead-111122223333", "HomeNAS")
	newRequester := func(name string) (domain.Client, string, string, string) {
		t.Helper()
		client, token, _, err := gate.CreateClientWithCapabilities(name, true, true)
		if err != nil {
			t.Fatalf("create client: %v", err)
		}
		res := gate.Call(context.Background(), client, domain.ActionRequestOnboarding, map[string]any{
			"lead_ref": testLeadRef(t, gate, client, lead), "suggested_username": "hometower",
		})
		if !res.OK {
			t.Fatalf("request: %+v", res)
		}
		return client, token, res.Data["proposal_id"].(string), ""
	}
	pendingStatus := func(id string) domain.ProposalStatus {
		t.Helper()
		proposal, err := ledger.Proposal(id)
		if err != nil {
			t.Fatalf("proposal: %v", err)
		}
		return proposal.Status
	}

	// Emergency stop cancels every pending proposal.
	_, _, firstID, _ := newRequester("emergency agent")
	if _, err := gate.EngageEmergencyStop(); err != nil {
		t.Fatalf("engage stop: %v", err)
	}
	if got := pendingStatus(firstID); got != domain.ProposalCanceled {
		t.Fatalf("emergency stop must cancel pending proposal, got %s", got)
	}
	closed := gate.Call(context.Background(), domain.Client{}, domain.ActionDiscoveredDevices, nil)
	if closed.ResultCode != domain.ResultDeniedEmergencyStop {
		t.Fatalf("onboarding tools must return denied_emergency_stop: %+v", closed)
	}
	if _, err := gate.ResetEmergencyStop(); err != nil {
		t.Fatalf("reset stop: %v", err)
	}

	// Revoking the client cancels its pending proposals.
	client, _, secondID, _ := newRequester("revoked agent")
	if _, _, err := gate.RevokeClient(client.ID); err != nil {
		t.Fatalf("revoke client: %v", err)
	}
	if got := pendingStatus(secondID); got != domain.ProposalCanceled {
		t.Fatalf("client revoke must cancel pending proposal, got %s", got)
	}

	// Disabling the onboarding capability cancels its pending proposals.
	client2, _, thirdID, _ := newRequester("capability agent")
	off := false
	_, result, err := gate.UpdateClientCapabilities(client2.ID, nil, &off)
	if err != nil {
		t.Fatalf("disable capability: %v", err)
	}
	if result.CanceledProposals != 1 {
		t.Fatalf("disabling capability must report one canceled proposal: %+v", result)
	}
	if got := pendingStatus(thirdID); got != domain.ProposalCanceled {
		t.Fatalf("disabling onboarding capability must cancel pending proposal, got %s", got)
	}
	if gate.Call(context.Background(), client2, domain.ActionRequestOnboarding, map[string]any{
		"lead_ref": testLeadRef(t, gate, client2, lead), "suggested_username": "hometower",
	}).ResultCode != domain.ResultDeniedScope {
		t.Fatal("a disabled capability must refuse new onboarding requests")
	}
}

func TestProposalExpiresAndIsAudited(t *testing.T) {
	ledger, err := store.OpenInDir(t.TempDir())
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}
	t.Cleanup(func() { _ = ledger.Close() })
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	gate, err := New(Config{
		Store:    ledger,
		Keyring:  keyring.NewMemory(),
		Executor: executor.New(executor.Options{Timeout: time.Second}),
		Now:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("gate: %v", err)
	}
	lead := seedNASLead(t, ledger, "lead-444455556666", "HomeNAS")
	client, _, _, err := gate.CreateClientWithCapabilities("clock agent", true, true)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	created := gate.Call(context.Background(), client, domain.ActionRequestOnboarding, map[string]any{
		"lead_ref": testLeadRef(t, gate, client, lead), "suggested_username": "hometower",
	})
	if !created.OK {
		t.Fatalf("request: %+v", created)
	}
	proposalID := created.Data["proposal_id"].(string)
	now = now.Add(16 * time.Minute)
	res := gate.Call(context.Background(), client, domain.ActionDiscoveredDevices, nil)
	if !res.OK {
		t.Fatalf("discovered_devices: %+v", res)
	}
	proposal, err := ledger.Proposal(proposalID)
	if err != nil {
		t.Fatalf("proposal: %v", err)
	}
	if proposal.Status != domain.ProposalExpired {
		t.Fatalf("an overdue proposal must expire, got %s", proposal.Status)
	}
	events, err := ledger.AuditEvents(200)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	encoded, _ := json.Marshal(events)
	if !strings.Contains(string(encoded), "onboarding_proposal_expire") {
		t.Fatalf("expiration must be audited: %s", encoded)
	}
}

func mustJSON(value any) []byte {
	encoded, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return encoded
}

func TestOnboardingGuideWindowsSSHAlreadyOpen(t *testing.T) {
	guide := buildOnboardingGuide(
		"TABLET-TEST01", "", domain.OSFamilyWindows, domain.ProtocolSSH,
		true, false, "not_added", true,
	)
	summary, _ := guide["summary"].(string)
	if !strings.Contains(summary, "already reachable") || !strings.Contains(summary, "OpenSSH") {
		t.Fatalf("Windows guide must acknowledge reachable OpenSSH: %q", summary)
	}
	if strings.Contains(summary, "Enable the Windows OpenSSH Server") {
		t.Fatalf("Windows guide must not ask to enable OpenSSH again: %q", summary)
	}
	if !strings.Contains(summary, "no need to re-enable") {
		t.Fatalf("Windows guide must say there is no need to re-enable OpenSSH: %q", summary)
	}
	if prereqs, ok := guide["prerequisites"].([]string); !ok || len(prereqs) == 0 {
		t.Fatalf("prerequisites missing: %#v", guide["prerequisites"])
	}
	encoded := strings.ToLower(string(mustJSON(guide)))
	for _, forbidden := range []string{"sshd", "root"} {
		if strings.Contains(encoded, forbidden) {
			t.Fatalf("Windows already-open guide must not mention %q: %s", forbidden, encoded)
		}
	}
	if !strings.Contains(encoded, "authorized_keys") || !strings.Contains(encoded, "non-administrator") {
		t.Fatalf("Windows guide must steer to a non-admin authorized_keys account: %s", encoded)
	}
}

func TestOnboardingGuideUnknownOSDoesNotClaimLinux(t *testing.T) {
	guide := buildOnboardingGuide(
		"OFFICE-DEVICE", "", "", "",
		false, false, "not_added", true,
	)
	summary, _ := guide["summary"].(string)
	lowered := strings.ToLower(summary)
	if strings.Contains(lowered, "linux device") || strings.Contains(lowered, "enable openssh on the linux") {
		t.Fatalf("unknown OS must not be labelled Linux: %q", summary)
	}
	if !strings.Contains(lowered, "not auto-detected") || !strings.Contains(lowered, "confirm") {
		t.Fatalf("unknown OS guide must ask the operator to confirm the OS: %q", summary)
	}
	encoded := strings.ToLower(string(mustJSON(guide)))
	if strings.Contains(encoded, "linux device") || strings.Contains(encoded, "linux account") || strings.Contains(encoded, "sshd") {
		t.Fatalf("unknown OS guide leaked platform-specific instructions: %s", encoded)
	}
}
