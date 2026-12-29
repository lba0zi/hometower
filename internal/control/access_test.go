package control

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/store"
)

func readRule(a domain.Action, s string, mode domain.AccessMode, seconds int) RuleInput {
	return RuleInput{AccessRule: domain.AccessRule{Action: a, Service: s, Mode: mode}, DurationSeconds: seconds}
}

func TestAccessExpirationAndSingleUse(t *testing.T) {
	m, db := newGate(t)
	c := newClient(t, m)
	d := putDevice(t, db, "test", domain.AdoptionManaged)
	now := time.Now().UTC()
	m.now = func() time.Time { return now }
	ctx := context.Background()
	a := domain.ActionDeviceProfile
	args := map[string]any{"device_id": d.ID}
	opts := &AccessSettings{Rules: []RuleInput{readRule(a, "", domain.AccessTimed, 3600)}}
	set := func() (domain.AgentGrant, error) {
		g, _, err := m.SetGrantAccess(c.ID, d.ID, []domain.Action{a}, opts)
		return g, err
	}
	grant, err := set()
	if err != nil {
		t.Fatal(err)
	}
	deadline := grant.AccessRules[0].ExpiresAt
	if !deadline.Equal(now.Add(time.Hour)) {
		t.Fatal("server deadline")
	}
	if _, err = set(); !errors.Is(err, ErrPolicyChanged) {
		t.Fatal("stale editor accepted")
	}
	opts.ExpectedVersion = grant.PolicyVersion
	opts.Rules[0].DurationSeconds = 0
	opts.Rules[0].ExpiresAt = deadline.Add(time.Minute)
	if _, err = set(); err == nil {
		t.Fatal("client extended deadline")
	}
	opts.Rules[0].ExpiresAt = deadline
	now = deadline.Add(-time.Nanosecond)
	grant, err = set()
	if err != nil || !grant.AccessRules[0].ExpiresAt.Equal(deadline) {
		t.Fatal("resave extended access", err)
	}
	if r := m.Call(ctx, c, a, args); !r.OK || r.Decision != domain.AuditDecisionAutoAllowed {
		t.Fatalf("timed read: %+v", r)
	}
	now = deadline
	if r := m.Call(ctx, c, a, args); r.ResultCode != domain.ResultDeniedNotAuthorized || len(visibleIDs(t, m, c)) != 0 {
		t.Fatal("expired grant visible or executable")
	}
	opts.ExpectedVersion = grant.PolicyVersion
	opts.Rules[0] = readRule(a, "", domain.AccessAsk, 0)
	grant, err = set()
	if err != nil {
		t.Fatal(err)
	}
	pending := m.Call(ctx, c, a, args)
	if pending.ResultCode != domain.ResultApprovalPending {
		t.Fatal("expected ask")
	}
	if _, err := m.Approve(pending.RequestID); err != nil {
		t.Fatal(err)
	}
	args["approval_request_id"] = pending.RequestID
	if r := m.Call(ctx, c, a, args); !r.OK || r.Decision != domain.AuditDecisionApproved {
		t.Fatal("explicit approval did not cover this read")
	}
	if r := m.Call(ctx, c, a, args); r.ResultCode != domain.ResultDeniedApprovalReplay {
		t.Fatal("replay")
	}
	opts.ExpectedVersion = grant.PolicyVersion
	opts.Rules[0] = readRule(a, "", domain.AccessPermanent, 0)
	if _, err := set(); err != nil {
		t.Fatal(err)
	}
	if r := m.Call(ctx, c, a, args); r.OK {
		t.Fatal("stale id used as automatic authorization")
	}
	delete(args, "approval_request_id")
	if r := m.Call(ctx, c, a, args); !r.OK || r.Approval != nil {
		t.Fatal("permanent read failed")
	}
}

func TestAccessSettingsFailClosed(t *testing.T) {
	m, db := newGate(t)
	c := newClient(t, m)
	d := putDevice(t, db, "test", domain.AdoptionManaged)
	a := domain.ActionServiceHealth
	if _, _, err := m.SetDevicePolicy(d.ID, []string{"/"}, []string{"telemetry"}); err != nil {
		t.Fatal(err)
	}
	valid := readRule(a, "telemetry", domain.AccessPermanent, 0)
	for _, rules := range [][]RuleInput{
		nil, {valid, valid}, {readRule(a, "*", domain.AccessPermanent, 0)}, {readRule(a, "", domain.AccessPermanent, 0)},
		{readRule(a, "telemetry", "unknown", 0)}, {readRule(a, "telemetry", domain.AccessTimed, 5)},
		{readRule(a, "telemetry", domain.AccessPermanent, 3600)},
		{readRule(domain.ActionConfigUpdate, "", domain.AccessPermanent, 0)},
	} {
		if _, _, err := m.SetGrantAccess(c.ID, d.ID, []domain.Action{a}, &AccessSettings{Rules: rules}); err == nil {
			t.Fatalf("invalid rules accepted: %v", rules)
		}
	}
	if _, _, err := m.SetGrantAccess(c.ID, d.ID, []domain.Action{domain.ActionConfigUpdate}, &AccessSettings{Rules: []RuleInput{readRule(domain.ActionConfigUpdate, "", domain.AccessPermanent, 0)}}); err == nil {
		t.Fatal("write auto-approval accepted")
	}
	db.SetAuditFault(errors.New("test audit fault"))
	if _, _, err := m.SetGrantAccess(c.ID, d.ID, []domain.Action{a}, &AccessSettings{Rules: []RuleInput{valid}}); !errors.Is(err, store.ErrAuditWrite) {
		t.Fatal(err)
	}
	db.SetAuditFault(nil)
	if _, err := db.Grant(c.ID, d.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("unaudited grant persisted")
	}
}

func TestAccessDiskPrivacy(t *testing.T) {
	m, db := newGate(t)
	c := newClient(t, m)
	d := putDevice(t, db, "test", domain.AdoptionManaged)
	d.OSFamily = domain.OSFamilyLinux
	d.Protocol = domain.ProtocolSSH
	if err := db.SaveDevice(d); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.SetDevicePolicy(d.ID, []string{"/"}, nil); err != nil {
		t.Fatal(err)
	}
	opts := &AccessSettings{Rules: []RuleInput{readRule(domain.ActionDiskUsage, "", domain.AccessTimed, 86400), readRule(domain.ActionSystemHealth, "", domain.AccessPermanent, 0)}}
	grant, _, err := m.SetGrantAccess(c.ID, d.ID, []domain.Action{domain.ActionDiskUsage, domain.ActionSystemHealth}, opts)
	if err != nil {
		t.Fatal(err)
	}
	check := func(now time.Time, want bool) {
		t.Helper()
		m.mu.Lock()
		_, _, p := m.gateLocked(context.Background(), c, domain.ActionSystemHealth, map[string]any{"device_id": d.ID}, now)
		m.mu.Unlock()
		if p == nil {
			t.Fatal("missing health plan")
		}
		defer m.finish(p)
		if p.includeRoot != want {
			t.Fatal("incorrect root mount visibility")
		}
	}
	check(grant.UpdatedAt, true)
	check(grant.UpdatedAt.Add(24*time.Hour), false)
	opts.ExpectedVersion = grant.PolicyVersion
	opts.Rules[0] = readRule(domain.ActionDiskUsage, "", domain.AccessAsk, 0)
	if _, _, err := m.SetGrantAccess(c.ID, d.ID, grant.Actions, opts); err != nil {
		t.Fatal(err)
	}
	check(m.clock(), false)
	r := m.Call(context.Background(), c, domain.ActionDiskUsage, map[string]any{"device_id": d.ID, "mount": "/outside"})
	if r.ResultCode != domain.ResultDeniedMountNotAllowed || r.Approval != nil {
		t.Fatal("opened approval outside whitelist")
	}
}

func TestLimitedConcurrentReads(t *testing.T) {
	m, db := newGate(t)
	c := newClient(t, m)
	d := putDevice(t, db, "test", domain.AdoptionManaged)
	a := domain.ActionDeviceProfile
	rule := readRule(a, "", domain.AccessLimited, 0)
	rule.NewUses = 5
	opts := &AccessSettings{Rules: []RuleInput{rule}}
	grant, _, err := m.SetGrantAccess(c.ID, d.ID, []domain.Action{a}, opts)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan bool, 20)
	for range 20 {
		go func() { done <- m.Call(context.Background(), c, a, map[string]any{"device_id": d.ID}).OK }()
	}
	n := 0
	for range 20 {
		if <-done {
			n++
		}
	}
	if n != 5 || len(visibleIDs(t, m, c)) != 0 {
		t.Fatalf("successful reads: %d", n)
	}
	opts.ExpectedVersion = grant.PolicyVersion
	opts.Rules[0] = RuleInput{AccessRule: grant.AccessRules[0]}
	if _, _, err = m.SetGrantAccess(c.ID, d.ID, []domain.Action{a}, opts); !errors.Is(err, ErrPolicyChanged) {
		t.Fatal("stale counter accepted", err)
	}
	if db.ConsumeRead(grant, a, "") {
		t.Fatal("stale read reserved")
	}
}

func TestPetitionAuditFailureAfterGate(t *testing.T) {
	m, db := newGate(t)
	c := newClient(t, m)
	d := putDevice(t, db, "test", domain.AdoptionManaged)
	if _, _, err := m.SetGrantAccess(c.ID, d.ID, []domain.Action{domain.ActionDeviceProfile}, nil); err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"device_id": d.ID, "operation": "disk_usage", "purpose": "diagnosis"}
	fail := func() domain.CallResult {
		m.mu.Lock()
		now := m.clock()
		res, code, next := m.gateLocked(context.Background(), c, domain.ActionRequestAccess, args, now)
		db.SetAuditFault(errors.New("offline after preflight"))
		defer db.SetAuditFault(nil)
		return m.dispatchLocked(res, code, next, now, now)
	}
	if r := fail(); r.ResultCode != domain.ResultAuditUnavailable || len(m.accessInbox) != 0 || r.RequestID != "" {
		t.Fatalf("unaudited petition retained: %+v", r)
	}
	first := m.Call(context.Background(), c, domain.ActionRequestAccess, args)
	if !first.OK || !first.AuditWritten {
		t.Fatal(first)
	}
	if r := fail(); r.ResultCode != domain.ResultAuditUnavailable || len(m.accessInbox) != 1 || m.accessInbox[first.RequestID] == nil {
		t.Fatalf("duplicate displaced original: %+v", r)
	}
}
