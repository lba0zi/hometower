package control

import (
	"fmt"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/executor"
	"testing"
	"time"
)

func TestAgentServiceReview(t *testing.T) {
	m, db, srv, d := inspectionFixture(t)
	c := newClient(t, m)
	other := newClient(t, m)
	args := map[string]any{"device_id": d.ID, "operation": "restart", "service": "a"}
	submit := func() domain.CallResult { return m.Call(t.Context(), c, domain.ActionServiceControl, args) }
	if submit().OK {
		t.Fatal("missing grant")
	}
	grant := func() {
		if _, _, e := m.SetGrant(c.ID, d.ID, []domain.Action{domain.ActionServiceControl}); e != nil {
			t.Fatal(e)
		}
	}
	grant()
	args["service"] = "unknown"
	if submit().OK {
		t.Fatal("outside scope")
	}
	args["service"] = "a"
	r := submit()
	if !r.OK || r.RequestID == "" || submit().OK || srv.ExecCount() != 0 {
		t.Fatal(r)
	}
	if m.Call(t.Context(), other, domain.ActionApprovalStatus, map[string]any{"request_id": r.RequestID}).OK {
		t.Fatal("cross client status")
	}
	cmd := "env LC_ALL=C systemctl --no-ask-password restart -- a.service"
	srv.SetOutput(testUnitQuery, activeUnit)
	srv.SetOutput(cmd, "")
	preview := func(id string) OperationDecision {
		v, token, err := m.ReviewOperation(t.Context(), OperationDecision{ID: id, Action: "preview"})
		if err != nil || v.Status != "preview" || token == "" || srv.ExecCountFor(cmd) != 0 {
			t.Fatal(v, err)
		}
		return OperationDecision{ID: id, Action: "confirm", Confirm: token}
	}
	q := preview(r.RequestID)
	if _, _, e := m.RevokeGrant(c.ID, d.ID); e != nil {
		t.Fatal(e)
	}
	grant()
	if _, _, err := m.ReviewOperation(t.Context(), q); err == nil {
		t.Fatal("revoked action accepted")
	}
	r = submit()
	q = preview(r.RequestID)
	bad := q
	bad.Confirm = "incorrect"
	if _, _, e := m.ReviewOperation(t.Context(), bad); e == nil {
		t.Fatal("bad token")
	}
	v, _, e := m.ReviewOperation(t.Context(), q)
	if e != nil || v.Status != "verified" {
		t.Fatal(v, e)
	}
	if _, _, e := m.ReviewOperation(t.Context(), q); e == nil || srv.ExecCountFor(cmd) != 1 {
		t.Fatal("replay")
	}
	status := m.Call(t.Context(), c, domain.ActionApprovalStatus, map[string]any{"request_id": q.ID})
	if !status.OK || status.Data["status"] != "verified" {
		t.Fatal(status)
	}
	events, _ := db.AuditEvents(50)
	for _, want := range []string{"service_control", "service_preview", "operation_review", "service_restart"} {
		found := false
		for _, ev := range events {
			if ev.RequestID == q.ID && ev.Action == want {
				found = true
			}
		}
		if !found {
			t.Error("missing audit", want)
		}
	}
}
func TestAgentProcessReview(t *testing.T) {
	m, _, srv, d := inspectionFixture(t)
	c := newClient(t, m)
	other := newClient(t, m)
	for _, cl := range []domain.Client{c, other} {
		_, _, err := m.SetGrantAccess(cl.ID, d.ID, []domain.Action{domain.ActionProcesses, domain.ActionProcessTerminate}, &AccessSettings{Rules: []RuleInput{readRule(domain.ActionProcesses, "", domain.AccessPermanent, 0)}})
		if err != nil {
			t.Fatal(err)
		}
	}
	const boot = "00000000-0000-0000-0000-000000000001"
	srv.SetOutput(executor.ProcessListCommand, boot+"\n1000\nyes\n2 0 S 123 1 root\n33 1000 S 3000 97 worker\n")
	call := func(cl domain.Client, h string) domain.CallResult {
		return m.Call(t.Context(), cl, domain.ActionProcessTerminate, map[string]any{"device_id": d.ID, "process_handle": h})
	}
	if call(c, "33").OK {
		t.Fatal("accepted PID")
	}
	read := m.Call(t.Context(), c, domain.ActionProcesses, map[string]any{"device_id": d.ID})
	if !read.OK {
		t.Fatal(read)
	}
	rows := read.Data["processes"].([]map[string]any)
	if len(rows) != 2 || rows[0]["processHandle"] != nil {
		t.Fatal(rows)
	}
	h, ok := rows[1]["processHandle"].(string)
	if !ok || h == "" || call(other, h).OK {
		t.Fatal("invalid handle", rows)
	}
	r := call(c, h)
	if !r.OK || call(c, h).OK {
		t.Fatal(r)
	}
	check := fmt.Sprintf(executor.ProcessCheckFormat, 33, 1000, boot, "97", "worker", 0)
	send := fmt.Sprintf(executor.ProcessCheckFormat, 33, 1000, boot, "97", "worker", 1)
	srv.SetOutput(check, "preview\n")
	srv.SetOutput(send, "verified\n")
	v, tok, err := m.ReviewOperation(t.Context(), OperationDecision{ID: r.RequestID, Action: "preview"})
	if err != nil || v.Status != "preview" || srv.ExecCountFor(send) != 0 {
		t.Fatal(v, err)
	}
	v, _, err = m.ReviewOperation(t.Context(), OperationDecision{ID: r.RequestID, Action: "confirm", Confirm: tok})
	if err != nil || v.Status != "verified" || srv.ExecCountFor(send) != 1 {
		t.Fatal(v, err)
	}
}
func TestOperationExpiryAndDenial(t *testing.T) {
	m, _, srv, d := inspectionFixture(t)
	c := newClient(t, m)
	if _, _, e := m.SetGrant(c.ID, d.ID, []domain.Action{domain.ActionServiceControl}); e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	m.now = func() time.Time { return now }
	submit := func() string {
		r := m.Call(t.Context(), c, domain.ActionServiceControl, map[string]any{"device_id": d.ID, "operation": "stop", "service": "a"})
		if !r.OK {
			t.Fatal(r)
		}
		return r.RequestID
	}
	id := submit()
	v, _, err := m.ReviewOperation(t.Context(), OperationDecision{ID: id, Action: "deny", Reason: "risk"})
	if err != nil || v.Status != "denied" {
		t.Fatal(v, err)
	}
	id = submit()
	now = now.Add(6 * time.Minute)
	if _, _, err = m.ReviewOperation(t.Context(), OperationDecision{ID: id, Action: "preview"}); err == nil || srv.ExecCount() != 0 {
		t.Fatal("expired request")
	}
}
