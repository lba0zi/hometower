package onboarding

import (
	"database/sql"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/store"
)

func TestRound2ExpireAuditFailureRollsBackAndNeverDropsErrors(t *testing.T) {
	ledger, err := store.OpenInDir(t.TempDir())
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}
	t.Cleanup(func() { _ = ledger.Close() })
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	manager, err := New(Config{
		Store:   ledger,
		Keyring: keyring.NewMemory(),
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	if err := ledger.SaveProposal(domain.OnboardingProposal{
		ID: "prop-expire-rollback", ClientID: "cli-expire", LeadID: "lead-expire",
		Status: domain.ProposalPending, CreatedAt: now.Add(-20 * time.Minute),
		ExpiresAt: now.Add(-time.Minute),
	}); err != nil {
		t.Fatalf("seed proposal: %v", err)
	}
	db, err := sql.Open("sqlite", ledger.Path())
	if err != nil {
		t.Fatalf("open raw ledger: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TRIGGER fail_expire_audit BEFORE INSERT ON audit_events
		WHEN NEW.action = 'onboarding_proposal_expire' BEGIN SELECT RAISE(ABORT, 'forced expire audit failure'); END`); err != nil {
		t.Fatalf("install trigger: %v", err)
	}
	if _, err := manager.Proposals(); err == nil {
		t.Fatal("an expired proposal whose audit insert fails must return an error")
	}
	proposal, err := ledger.Proposal("prop-expire-rollback")
	if err != nil || proposal.Status != domain.ProposalPending {
		t.Fatalf("the failed expiry transaction must leave the proposal pending: %+v %v", proposal, err)
	}
	if _, err := db.Exec("DROP TRIGGER fail_expire_audit"); err != nil {
		t.Fatalf("drop trigger: %v", err)
	}
	if _, err := manager.Proposals(); err != nil {
		t.Fatalf("expiry must succeed after the audit table recovers: %v", err)
	}
	proposal, err = ledger.Proposal("prop-expire-rollback")
	if err != nil || proposal.Status != domain.ProposalExpired {
		t.Fatalf("the proposal must expire once the audit write is possible: %+v %v", proposal, err)
	}
	events, err := ledger.AuditEvents(100)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	found := false
	for _, event := range events {
		if event.Action == "onboarding_proposal_expire" {
			found = true
		}
	}
	if !found {
		t.Fatal("the committed expiry must carry its audit event")
	}
}
