package control

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
)

func TestRejectedInputAndDisplayNamesNeverReachAuditOrResponses(t *testing.T) {
	gate, ledger := newGate(t)
	displayMarker := "SecretDisplayNameMarkerXYZ"
	argMarker := "SecretArgumentKeyMarkerXYZ"
	toolMarker := "SecretToolNameMarkerXYZ"

	client, _, _, err := gate.CreateClientWithCapabilities(displayMarker, true, true)
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	unknownTool := gate.Call(context.Background(), client, domain.Action(toolMarker), nil)
	badArgs := gate.Call(context.Background(), client, domain.ActionDevicesList, map[string]any{
		argMarker: "true",
	})
	for name, res := range map[string]domain.CallResult{"unknown tool": unknownTool, "unknown arg": badArgs} {
		encoded, _ := json.Marshal(res)
		for _, marker := range []string{displayMarker, argMarker, toolMarker} {
			if strings.Contains(string(encoded), marker) {
				t.Fatalf("%s response leaked %q: %s", name, marker, encoded)
			}
		}
		if res.OK || res.ResultCode != domain.ResultUnknownTool && res.ResultCode != domain.ResultInvalidArgs {
			t.Fatalf("%s must be refused: %+v", name, res)
		}
	}

	// Trigger proposal creation and cancellation so the audit path that used
	// to copy ClientName into ClientCode is exercised.
	lead := seedNASLead(t, ledger, "lead-aaaabbbbcccc", "HomeNAS")
	gate.mu.Lock()
	ref := gate.issueLeadRefLocked(client.ID, lead.ID, gate.clock())
	gate.mu.Unlock()
	created := gate.Call(context.Background(), client, domain.ActionRequestOnboarding, map[string]any{
		"lead_ref": ref, "suggested_username": "hometower",
	})
	if !created.OK {
		t.Fatalf("request onboarding: %+v", created)
	}
	createdJSON, _ := json.Marshal(created)
	if strings.Contains(string(createdJSON), displayMarker) {
		t.Fatalf("request response leaked the display name: %s", createdJSON)
	}
	off := false
	if _, _, err := gate.UpdateClientCapabilities(client.ID, nil, &off); err != nil {
		t.Fatalf("cancel proposals: %v", err)
	}
	if _, _, err := gate.RevokeClient(client.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	events, err := ledger.AuditEvents(500)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	encodedEvents, _ := json.Marshal(events)
	for _, marker := range []string{displayMarker, argMarker, toolMarker} {
		if strings.Contains(string(encodedEvents), marker) {
			t.Fatalf("audit events leaked %q: %s", marker, encodedEvents)
		}
	}
	sawUnknownTool := false
	sawClientCode := false
	for _, event := range events {
		if event.Action == string(domain.ActionUnknownTool) {
			sawUnknownTool = true
		}
		if event.ClientCode == client.Code && event.Action == "onboarding_proposal_cancel" {
			sawClientCode = true
		}
		if event.ClientCode == displayMarker {
			t.Fatalf("audit ClientCode must never be the display name: %+v", event)
		}
	}
	if !sawUnknownTool {
		t.Fatalf("unknown tool must be recorded with the fixed action: %+v", events)
	}
	if !sawClientCode {
		t.Fatalf("proposal cancellation must use the generated client code: %+v", events)
	}
}

func TestGrantRejectsEmptyActionsAndAlwaysSerializesArray(t *testing.T) {
	gate, ledger := newGate(t)
	client := newClient(t, gate)
	device := putDevice(t, ledger, "dev-1", domain.AdoptionManaged)
	if _, _, err := gate.SetGrant(client.ID, device.ID, []domain.Action{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("saving a grant with no actions must be ErrInvalidInput, got %v", err)
	}
	if _, _, err := gate.SetGrant(client.ID, device.ID, nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("saving a nil action list must be ErrInvalidInput, got %v", err)
	}

	if err := ledger.SaveGrant(domain.AgentGrant{
		ClientID: client.ID, DeviceID: device.ID, Actions: nil,
		PolicyVersion: gate.policyVersion(), UpdatedAt: gate.clock(),
	}); err != nil {
		t.Fatalf("save legacy empty grant: %v", err)
	}
	stored, err := ledger.Grant(client.ID, device.ID)
	if err != nil {
		t.Fatalf("read grant: %v", err)
	}
	if stored.Actions == nil {
		t.Fatal("a scanned grant must have a non-nil actions slice")
	}
	encoded, err := json.Marshal(stored)
	if err != nil {
		t.Fatalf("marshal grant: %v", err)
	}
	if strings.Contains(string(encoded), `"actions":null`) || !strings.Contains(string(encoded), `"actions":[]`) {
		t.Fatalf("grant JSON must serialize actions as []: %s", encoded)
	}
	zero, err := json.Marshal(domain.AgentGrant{})
	if err != nil {
		t.Fatalf("marshal zero grant: %v", err)
	}
	if strings.Contains(string(zero), `"actions":null`) || !strings.Contains(string(zero), `"actions":[]`) {
		t.Fatalf("zero grant JSON must serialize actions as []: %s", zero)
	}
}

func TestApprovalFreshRequestsAfterTerminalStatesAndExplicitRejection(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	gate, ledger := newClockedGate(t, &now)
	client := newClient(t, gate)
	device := putDevice(t, ledger, "dev-1", domain.AdoptionManaged)
	if _, _, err := gate.SetGrant(client.ID, device.ID, []domain.Action{domain.ActionServiceHealth}); err != nil {
		t.Fatalf("grant: %v", err)
	}
	if _, _, err := gate.SetDevicePolicy(device.ID, []string{"/"}, []string{"demo-agent"}); err != nil {
		t.Fatalf("whitelist: %v", err)
	}
	normalized := `{"device_id":"dev-1","service":"demo-agent"}`
	version := gate.policyVersion()

	makeApproval := func(id string, decision domain.Decision, mutate func(*domain.Approval)) domain.Approval {
		approval := domain.Approval{
			RequestID: id, Client: domain.ClientID(client.ID), DeviceID: device.ID,
			Action: domain.ActionServiceHealth, NormalizedArgs: normalized,
			PolicyVersion: version, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
			SingleUse: true, Decision: decision,
		}
		if mutate != nil {
			mutate(&approval)
		}
		if err := ledger.SaveApproval(approval); err != nil {
			t.Fatalf("save approval %s: %v", id, err)
		}
		return approval
	}

	terminal := []struct {
		id       string
		explicit domain.ResultCode
		setup    func(*domain.Approval)
	}{
		{
			id: "req-consumed", explicit: domain.ResultDeniedApprovalReplay,
			setup: func(a *domain.Approval) { a.Decision = domain.DecisionApproved; a.ConsumedAt = now },
		},
		{
			id: "req-expired", explicit: domain.ResultDeniedApprovalExpired,
			setup: func(a *domain.Approval) { a.Decision = domain.DecisionPending; a.ExpiresAt = now.Add(-time.Minute) },
		},
		{
			id: "req-denied", explicit: domain.ResultDeniedApprovalDenied,
			setup: func(a *domain.Approval) { a.Decision = domain.DecisionDenied; a.DecidedAt = now },
		},
		{
			id: "req-canceled", explicit: domain.ResultDeniedApprovalDenied,
			setup: func(a *domain.Approval) {
				a.Decision = domain.DecisionCanceled
				a.CanceledAt = now
				a.DecidedAt = now
			},
		},
	}
	args := map[string]any{"device_id": device.ID, "service": "demo-agent"}
	for _, tc := range terminal {
		makeApproval(tc.id, domain.DecisionPending, tc.setup)
		explicitArgs := map[string]any{
			"device_id": device.ID, "service": "demo-agent", "approval_request_id": tc.id,
		}
		explicit := gate.Call(context.Background(), client, domain.ActionServiceHealth, explicitArgs)
		if explicit.ResultCode != tc.explicit {
			t.Fatalf("explicit %s must be rejected as %s, got %+v", tc.id, tc.explicit, explicit)
		}
		fresh := gate.Call(context.Background(), client, domain.ActionServiceHealth, args)
		if fresh.ResultCode != domain.ResultApprovalPending || fresh.RequestID == "" ||
			fresh.RequestID == tc.id {
			t.Fatalf("a fresh request after %s must open a new pending approval, got %+v", tc.id, fresh)
		}
	}
	if _, err := ledger.ApprovalByID("req-consumed"); err != nil {
		t.Fatalf("seed approval missing: %v", err)
	}
}

func TestAgentProjectionsHideAliasPathsFilesystemsAndQueryRawText(t *testing.T) {
	gate, ledger := newGate(t)
	backslash := string([]byte{92})
	homeMarker := strings.Join([]string{"", "home", "alice"}, "/")
	winMarker := "C:" + backslash + "Users" + backslash + "alice" + backslash + "secret"
	shareMarker := "//alice@nas/share"
	macMarker := strings.Join([]string{"aa", "bb", "cc", "dd", "ee", "ff"}, "-")

	device := putDevice(t, ledger, "dev-marker", domain.AdoptionManaged)
	device.Code = "node-safe"
	device.Alias = strings.Join([]string{"192.0.2.55", "fd12::7", macMarker, homeMarker, winMarker, "user@host"}, " ")
	device.Platform = "Linux " + homeMarker
	if err := ledger.SaveDevice(device); err != nil {
		t.Fatalf("save device: %v", err)
	}
	client := newClient(t, gate)
	if _, _, err := gate.SetGrant(client.ID, device.ID, []domain.Action{domain.ActionDeviceProfile, domain.ActionDiskUsage}); err != nil {
		t.Fatalf("grant: %v", err)
	}
	for _, action := range []domain.Action{domain.ActionDevicesList, domain.ActionDeviceProfile} {
		var args map[string]any
		if action == domain.ActionDeviceProfile {
			args = map[string]any{"device_id": device.ID}
		}
		res := gate.Call(context.Background(), client, action, args)
		if !res.OK {
			t.Fatalf("%s failed: %+v", action, res)
		}
		encoded, _ := json.Marshal(res)
		for _, marker := range []string{"192.0.2.55", "fd12::7", macMarker, homeMarker, winMarker, "user@host"} {
			if strings.Contains(string(encoded), marker) {
				t.Fatalf("%s leaked %q: %s", action, marker, encoded)
			}
		}
	}
	profile := gate.Call(context.Background(), client, domain.ActionDeviceProfile, map[string]any{"device_id": device.ID})
	profileDevice := profile.Data["device"].(map[string]any)
	if profileDevice["alias"] != "node-safe" {
		t.Fatalf("unsafe alias must fall back to code, got %v", profileDevice["alias"])
	}

	if safeFilesystemClass(shareMarker) != "network-share" ||
		safeFilesystemClass("/dev/disk/by-id/ata-EXAMPLE") != "block-device" ||
		safeFilesystemClass("tmpfs") != "virtual-fs" ||
		safeFilesystemClass("NTFS") != "local-disk" {
		t.Fatal("filesystem classifier must map every raw form to a closed safe class")
	}
	for input, want := range map[string]string{
		"/":              "/",
		"/var":           "/var",
		"C:" + backslash: "C:",
		homeMarker:       "custom-mount-1",
		"/srv/alex":      "custom-mount-1",
		winMarker:        "custom-mount-1",
	} {
		if got := safeMountProjection(input); got != want {
			t.Fatalf("safeMountProjection(%q) = %q, want %q", input, got, want)
		}
	}

	// discovered_devices query matching uses only the already-projected
	// agent-safe fields, never the raw hostname or name. A path-bearing
	// discovery label is replaced as a whole before query filtering.
	safeLead := domain.DiscoveryLead{
		ID: "lead-query-safe", DeviceName: "Printer Alpha", Hostname: "hidden-alice-host",
		Address: "192.0.2.90", Port: 22, Source: "mdns", Vendor: "Synology",
		ProtocolHint: domain.ProtocolSSH, Services: []string{"SSH"}, State: domain.LeadPending,
		DiscoveredAt: time.Now().UTC(),
	}
	pathLead := domain.DiscoveryLead{
		ID: "lead-query-path", DeviceName: "Printer " + homeMarker, Hostname: "hidden-alice-host",
		Address: "192.0.2.91", Port: 22, Source: "mdns", Vendor: "Synology",
		ProtocolHint: domain.ProtocolSSH, Services: []string{"SSH"}, State: domain.LeadPending,
		DiscoveredAt: time.Now().UTC(),
	}
	if err := ledger.SaveLead(safeLead); err != nil {
		t.Fatalf("save safe lead: %v", err)
	}
	if err := ledger.SaveLead(pathLead); err != nil {
		t.Fatalf("save path lead: %v", err)
	}
	reader, _, _, err := gate.CreateClientWithCapabilities("reader", true, false)
	if err != nil {
		t.Fatalf("create reader: %v", err)
	}
	for _, rawQuery := range []string{"alice", "hidden-alice-host", "home/alice"} {
		res := gate.Call(context.Background(), reader, domain.ActionDiscoveredDevices, map[string]any{"query": rawQuery})
		if !res.OK {
			t.Fatalf("discovered_devices query failed: %+v", res)
		}
		if entries := res.Data["devices"].([]map[string]any); len(entries) != 0 {
			t.Fatalf("query %q must not match raw masked text: %v", rawQuery, entries)
		}
	}
	matched := gate.Call(context.Background(), reader, domain.ActionDiscoveredDevices, map[string]any{"query": "printer"})
	entries := matched.Data["devices"].([]map[string]any)
	if !matched.OK || len(entries) != 1 {
		t.Fatalf("only the safe name may match: %+v", matched)
	}
	entryJSON, _ := json.Marshal(entries[0])
	if strings.Contains(string(entryJSON), homeMarker) || !strings.Contains(string(entryJSON), "Printer Alpha") {
		t.Fatalf("safe projected device name must survive: %s", entryJSON)
	}
	neutral := gate.Call(context.Background(), reader, domain.ActionDiscoveredDevices, map[string]any{"query": "lan device"})
	neutralEntries := neutral.Data["devices"].([]map[string]any)
	if !neutral.OK || len(neutralEntries) != 1 || neutralEntries[0]["device_name"] != "LAN device" {
		t.Fatalf("a path-bearing name must become the neutral label: %+v", neutral)
	}
}
