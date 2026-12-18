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
