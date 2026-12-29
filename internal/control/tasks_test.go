package control

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/executor"
)

func TestTaskShutdownAndAudit(t *testing.T) {
	m, ledger, srv, d := inspectionFixture(t)
	view, _ := m.Inspection(d.ID)
	q := TaskRequest{Action: "inspect", Order: []string{d.ID}, Versions: map[string]string{d.ID: view.Version}, Parallel: 1, Operation: "disk_usage"}
	if _, err := m.UpdateTasks(q); !errors.Is(err, ErrPolicyChanged) {
		t.Fatalf("unconfigured disk accepted: %v", err)
	}
	q.Operation = "system_health"
	srv.SetDelay(executor.SystemHealthCommand(false), time.Second)
	id, err := m.UpdateTasks(q)
	if err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(time.Second * 2); srv.ExecCount() == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no dispatch")
		}
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	m.RunInspections(ctx)
	tasks, err := m.Tasks()
	if err != nil || len(tasks) != 1 || tasks[0].State != "canceled" || tasks[0].Targets[0].State != "interrupted" {
		t.Fatal(tasks, err)
	}
	if _, err = m.UpdateTasks(q); !errors.Is(err, ErrPolicyChanged) {
		t.Fatal("accepted after shutdown")
	}
	events, err := ledger.AuditEvents(50)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, e := range events {
		if e.RequestID == id {
			got[e.Action] = true
		}
	}
	for _, a := range []string{"task_submit", "system_health", "task_finish"} {
		if !got[a] {
			t.Errorf("missing linked %s: %v", a, got)
		}
	}
}

func TestTaskCancelWithAuditFault(t *testing.T) {
	m, db, srv, d := inspectionFixture(t)
	c := newClient(t, m)
	a := domain.ActionSystemHealth
	if _, _, err := m.SetGrantAccess(c.ID, d.ID, []domain.Action{a}, &AccessSettings{Rules: []RuleInput{readRule(a, "", domain.AccessPermanent, 0)}}); err != nil {
		t.Fatal(err)
	}
	srv.SetDelay(executor.SystemHealthCommand(false), time.Second)
	res := m.Call(t.Context(), c, domain.ActionTaskCreate, map[string]any{"device_id": d.ID, "operation": string(a)})
	if !res.OK {
		t.Fatal(res)
	}
	defer m.shutdownTasks()
	// A fault before dispatch must prevent the job from running at all. For
	// the cancellation scenario, first observe the delayed command in flight.
	for deadline := time.Now().Add(5 * time.Second); srv.ExecCountFor(executor.SystemHealthCommand(false)) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("inspection did not start")
		}
	}
	db.SetAuditFault(errors.New("unavailable"))
	out := m.Call(t.Context(), c, domain.ActionTaskCancel, map[string]any{"task_id": res.Data["taskId"]})
	db.SetAuditFault(nil)
	if out.OK || out.AuditWritten || out.ResultCode != domain.ResultAuditUnavailable {
		t.Fatal(out)
	}
	m.tasks.workers.Wait()
	if m.tasks.history[0].State != "canceled" {
		t.Fatal("cancellation blocked by audit failure")
	}
}

func TestTaskExpiryAndEviction(t *testing.T) {
	m, _ := newGate(t)
	version := m.policyVersion()
	now := m.clock()
	m.tasks.history = []Task{{ID: "expired"}, {ID: "current"}, {ID: "changed"}}
	m.tasks.receipts = map[string]*taskReceipt{
		"expired": {version: version, expires: now},
		"evicted": {version: version, expires: now.Add(time.Minute)},
		"changed": {version: "other", expires: now.Add(time.Minute)},
		"current": {version: version, expires: now.Add(time.Minute)},
	}
	m.pruneReceiptsLocked()
	if len(m.tasks.receipts) != 1 || m.tasks.receipts["current"] == nil {
		t.Fatal("receipt survived expiry, eviction or policy change")
	}
}

func TestTaskAuditFaultBeforeDispatch(t *testing.T) {
	m, db, srv, d := inspectionFixture(t)
	c := newClient(t, m)
	a := domain.ActionSystemHealth
	if _, _, err := m.SetGrantAccess(c.ID, d.ID, []domain.Action{a}, &AccessSettings{Rules: []RuleInput{readRule(a, "", domain.AccessPermanent, 0)}}); err != nil {
		t.Fatal(err)
	}
	defer m.shutdownTasks()
	// Hold the gate to inject a fault after admission, before the worker can
	// acquire the lock to recheck audit readiness and dispatch the command.
	m.mu.Lock()
	now := m.clock()
	res, code, p := m.gateLocked(t.Context(), c, domain.ActionTaskCreate, map[string]any{"device_id": d.ID, "operation": string(a)}, now)
	db.SetAuditFault(errors.New("unavailable"))
	defer db.SetAuditFault(nil)
	result := m.dispatchLocked(res, code, p, time.Now(), now)
	m.tasks.workers.Wait()
	if result.OK || result.AuditWritten || result.ResultCode != domain.ResultAuditUnavailable || srv.ExecCount() != 0 || len(m.tasks.history) != 1 || m.tasks.history[0].State != "canceled" {
		t.Fatal("an unaudited task must never dispatch", result)
	}
}
