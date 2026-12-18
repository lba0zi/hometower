package control

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/domain"
)

func TestRound2UnknownToolActionIsNormalizedBeforeEarlyRefusals(t *testing.T) {
	gate, ledger := newGate(t)
	client := newClient(t, gate)
	arbitrary := domain.Action("Ada Lovelace secret tool")
	if _, err := gate.EngageEmergencyStop(); err != nil {
		t.Fatalf("engage stop: %v", err)
	}
	res := gate.Call(context.Background(), client, arbitrary, nil)
	if res.Action != domain.ActionUnknownTool {
		t.Fatalf("an unknown tool action must be unknown_tool even during an emergency stop, got %q", res.Action)
	}
	encoded, _ := json.Marshal(res)
	if strings.Contains(string(encoded), "Ada Lovelace") {
		t.Fatalf("the arbitrary tool name leaked from an early refusal: %s", encoded)
	}

	// Audit-unavailable path must also normalize before returning.
	if err := ledger.Close(); err != nil {
		t.Fatalf("close ledger: %v", err)
	}
	gate2, ledger2 := newGate(t)
	client2 := newClient(t, gate2)
	ledger2.SetAuditFault(context.DeadlineExceeded)
	res = gate2.Call(context.Background(), client2, arbitrary, nil)
	if res.Action != domain.ActionUnknownTool {
		t.Fatalf("an unknown tool action must be unknown_tool when audit is unavailable, got %q", res.Action)
	}
	encoded, _ = json.Marshal(res)
	if strings.Contains(string(encoded), "Ada Lovelace") {
		t.Fatalf("the arbitrary tool name leaked from an audit-unavailable refusal: %s", encoded)
	}
}

func TestRound3PathBearingDiscoveryLabelsAreNeutralizedBeforeSearchAndOutput(t *testing.T) {
	gate, ledger := newGate(t)
	backslash := string([]byte{92})
	volumesJournal := strings.Join([]string{"", "Volumes", "Ada Lovelace", "Private", "Journal"}, "/")
	dataName := strings.Join([]string{"", "data", "Ada Lovelace"}, "/")
	mediaName := strings.Join([]string{"", "media", "Ada Lovelace"}, "/")
	winName := "C:" + backslash + "Users" + backslash + "O'Connor" + backslash + "Secret Docs"
	names := []string{
		"Lab " + volumesJournal,
		dataName,
		mediaName,
		winName,
	}
	for index, name := range names {
		seedNASLead(t, ledger, "lead-path-"+strings.Repeat("a", index+1), name)
	}
	client, _, _, err := gate.CreateClientWithCapabilities("path reader", true, true)
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	listed := gate.Call(context.Background(), client, domain.ActionDiscoveredDevices, nil)
	if !listed.OK {
		t.Fatalf("discovered_devices failed: %+v", listed)
	}
	entries, ok := listed.Data["devices"].([]map[string]any)
	if !ok || len(entries) != len(names) {
		t.Fatalf("expected %d leads, got %#v", len(names), listed.Data)
	}
	forbiddenBodies := []string{"Journal", "Lovelace", "O'Connor", "Secret", "/Volumes/", "/data/", "/media/", "C:" + backslash + "Users"}
	listedJSON, _ := json.Marshal(listed.Data)
	for _, marker := range forbiddenBodies {
		if strings.Contains(string(listedJSON), marker) {
			t.Fatalf("discovered_devices leaked %q: %s", marker, listedJSON)
		}
	}
	for _, entry := range entries {
		if entry["device_name"] != "LAN device" {
			t.Fatalf("path-bearing device name must be neutralized, got %v", entry["device_name"])
		}
	}
	for _, rawQuery := range []string{"Journal", "Lovelace", "O'Connor", "Secret"} {
		res := gate.Call(context.Background(), client, domain.ActionDiscoveredDevices, map[string]any{"query": rawQuery})
		if !res.OK {
			t.Fatalf("query %q failed: %+v", rawQuery, res)
		}
		if got := res.Data["devices"].([]map[string]any); len(got) != 0 {
			t.Fatalf("query %q must return zero matches, got %v", rawQuery, got)
		}
	}
	notFound := gate.Call(context.Background(), client, domain.ActionOnboardingGuide, map[string]any{"device_name": "Journal"})
	if notFound.OK || notFound.ResultCode != domain.ResultNotFound {
		t.Fatalf("guide lookup by leaked path fragment must not match: %+v", notFound)
	}
	for index, entry := range entries {
		leadRef, _ := entry["lead_ref"].(string)
		guide := gate.Call(context.Background(), client, domain.ActionOnboardingGuide, map[string]any{"lead_ref": leadRef})
		if !guide.OK {
			t.Fatalf("guide for lead %d failed: %+v", index, guide)
		}
		guideJSON, _ := json.Marshal(guide.Data)
		for _, marker := range forbiddenBodies {
			if strings.Contains(string(guideJSON), marker) {
				t.Fatalf("onboarding_guide leaked %q: %s", marker, guideJSON)
			}
		}
		if guide.Data["device_name"] != "LAN device" {
			t.Fatalf("guide device_name must be neutral, got %v", guide.Data["device_name"])
		}
		requested := gate.Call(context.Background(), client, domain.ActionRequestOnboarding, map[string]any{
			"lead_ref": leadRef, "suggested_username": "hometower",
		})
		if !requested.OK {
			t.Fatalf("request_onboarding for lead %d failed: %+v", index, requested)
		}
		requestJSON, _ := json.Marshal(requested.Data)
		for _, marker := range forbiddenBodies {
			if strings.Contains(string(requestJSON), marker) {
				t.Fatalf("request_onboarding leaked %q: %s", marker, requestJSON)
			}
		}
		if requested.Data["device_name"] != "LAN device" {
			t.Fatalf("request_onboarding device_name must be neutral, got %v", requested.Data["device_name"])
		}
		proposalID, _ := requested.Data["proposal_id"].(string)
		proposal, err := ledger.Proposal(proposalID)
		if err != nil {
			t.Fatalf("read proposal: %v", err)
		}
		if proposal.DeviceName != "LAN device" {
			t.Fatalf("stored proposal must carry the neutral device name, got %q", proposal.DeviceName)
		}
	}
}
