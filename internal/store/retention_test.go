package store

import (
	"github.com/lba0zi/hometower/internal/domain"
	"testing"
	"time"
)

func TestRetainAudit(t *testing.T) {
	db, e := OpenInDir(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	now := time.Now().UTC()
	for _, id := range []string{"old", "pending", "related", "recent", "edge"} {
		ev := domain.AuditEvent{ID: id, Time: now.AddDate(0, 0, -40), ResultCode: domain.ResultOK, Decision: domain.AuditDecisionAutoAllowed}
		switch id {
		case "pending":
			ev.Decision = domain.AuditDecisionApprovalPending
		case "recent":
			ev.Time = now
			ev.RequestID = "same"
		case "related":
			ev.RequestID = "same"
		case "edge":
			ev.Time = now.AddDate(0, 0, -30)
		}
		if err := db.AppendAudit(ev); err != nil {
			t.Fatal(err)
		}
	}
	if _, e = db.RetainAudit(1, now); e == nil {
		t.Fatal("short retention")
	}
	if n, e := db.RetainAudit(30, now); e != nil || n != 1 {
		t.Fatal(n, e)
	}
	events, e := db.AuditEvents(10)
	if e != nil || len(events) != 5 {
		t.Fatal(len(events), e)
	}
	for _, ev := range events {
		if ev.ID == "old" {
			t.Fatal("old row retained")
		}
	}
}
