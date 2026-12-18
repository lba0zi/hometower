package domain

import (
	"errors"
	"testing"
	"time"
)

func newApproval(now time.Time) Approval {
	return Approval{
		RequestID:      "req-1",
		Client:         ClientA,
		DeviceID:       "dev-1",
		Action:         ActionServiceHealth,
		NormalizedArgs: `{"device_id":"dev-1","service":"demo-agent"}`,
		PolicyVersion:  "m0-demo-1",
		CreatedAt:      now,
		ExpiresAt:      now.Add(10 * time.Minute),
		SingleUse:      true,
		Decision:       DecisionPending,
	}
}

func TestApprovalLifecycle(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	a := newApproval(now)

	if a.Usable(now) {
		t.Fatal("pending approval must not be usable")
	}
	if err := a.Approve(now); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if !a.Usable(now) {
		t.Fatal("approved approval must be usable")
	}
	if err := a.Consume(now); err != nil {
		t.Fatalf("consume: %v", err)
	}
	if !a.Consumed() {
		t.Fatal("approval must be marked consumed")
	}
	if err := a.Consume(now); !errors.Is(err, ErrApprovalConsumed) {
		t.Fatalf("replay must fail with ErrApprovalConsumed, got %v", err)
	}
	if a.Usable(now) {
		t.Fatal("consumed approval must not be usable")
	}
}

func TestApprovalExpiry(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	a := newApproval(now)
	later := now.Add(11 * time.Minute)
	if !a.Expired(later) {
		t.Fatal("approval must be expired after its window")
	}
	if err := a.Approve(later); !errors.Is(err, ErrApprovalExpired) {
		t.Fatalf("approving an expired request must fail, got %v", err)
	}
	a2 := newApproval(now)
	if err := a2.Approve(now); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if err := a2.Consume(later); !errors.Is(err, ErrApprovalExpired) {
		t.Fatalf("consuming an expired approval must fail, got %v", err)
	}
}

func TestApprovalDecisionIsTerminal(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	a := newApproval(now)
	if err := a.Deny(now); err != nil {
		t.Fatalf("deny: %v", err)
	}
	if err := a.Approve(now); !errors.Is(err, ErrApprovalNotPending) {
		t.Fatalf("a denied approval must not be approvable, got %v", err)
	}
	if a.Usable(now) {
		t.Fatal("denied approval must never be usable")
	}
}

func TestApprovalCancelVoidsPendingAndApproved(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()

	pending := newApproval(now)
	if err := pending.Cancel(now); err != nil {
		t.Fatalf("a pending request must be cancelable: %v", err)
	}
	if !pending.Canceled() || pending.Decision != DecisionCanceled {
		t.Fatalf("expected a canceled decision, got %q", pending.Decision)
	}
	if pending.CanceledAt.IsZero() {
		t.Fatal("a canceled approval must record when it was canceled")
	}
	if pending.Usable(now) {
		t.Fatal("a canceled approval must never be usable")
	}
	if err := pending.Approve(now); !errors.Is(err, ErrApprovalCanceled) {
		t.Fatalf("a canceled request must not be approvable, got %v", err)
	}
	if err := pending.Deny(now); !errors.Is(err, ErrApprovalCanceled) {
		t.Fatalf("a canceled request must not be deniable, got %v", err)
	}
	if err := pending.Consume(now); !errors.Is(err, ErrApprovalCanceled) {
		t.Fatalf("a canceled approval must not be consumable, got %v", err)
	}
	if err := pending.Cancel(now); !errors.Is(err, ErrApprovalCanceled) {
		t.Fatalf("canceling twice must fail, got %v", err)
	}

	approved := newApproval(now)
	if err := approved.Approve(now); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if err := approved.Cancel(now); err != nil {
		t.Fatalf("an approved but unused record must be cancelable: %v", err)
	}
	if approved.Usable(now) {
		t.Fatal("a canceled approval must not be usable")
	}
}

func TestApprovalCancelRejectsTerminalRecords(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()

	denied := newApproval(now)
	if err := denied.Deny(now); err != nil {
		t.Fatalf("deny: %v", err)
	}
	if err := denied.Cancel(now); !errors.Is(err, ErrApprovalNotPending) {
		t.Fatalf("a denied record must not be cancelable, got %v", err)
	}

	consumed := newApproval(now)
	if err := consumed.Approve(now); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if err := consumed.Consume(now); err != nil {
		t.Fatalf("consume: %v", err)
	}
	if err := consumed.Cancel(now); !errors.Is(err, ErrApprovalConsumed) {
		t.Fatalf("a consumed record must not be cancelable, got %v", err)
	}
}

func TestApprovalMatchesBinding(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	a := newApproval(now)
	args := `{"device_id":"dev-1","service":"demo-agent"}`
	if !a.Matches(ClientA, "dev-1", ActionServiceHealth, args) {
		t.Fatal("approval must match its own binding")
	}
	cases := []struct {
		name   string
		client ClientID
		device string
		action Action
		args   string
	}{
		{"other client", ClientB, "dev-1", ActionServiceHealth, args},
		{"other device", ClientA, "dev-2", ActionServiceHealth, args},
		{"other action", ClientA, "dev-1", ActionDiskUsage, args},
		{"other args", ClientA, "dev-1", ActionServiceHealth, `{"device_id":"dev-1","service":"other"}`},
	}
	for _, tc := range cases {
		if a.Matches(tc.client, tc.device, tc.action, tc.args) {
			t.Fatalf("approval must not match %s", tc.name)
		}
	}
}
