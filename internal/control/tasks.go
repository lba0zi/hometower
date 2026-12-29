package control

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
)

// Only pseudonymous results are persisted. Tasks never load executable work
// from disk: interrupted samples remain unknown until checked by the owner.
type TaskResult struct {
	Code   string            `json:"code"`
	State  string            `json:"state"`
	Result domain.ResultCode `json:"result,omitempty"`
}
type Task struct {
	PlanID        string       `json:"planId,omitempty"`
	Caller        string       `json:"caller,omitempty"`
	Operation     string       `json:"operation,omitempty"`
	ID            string       `json:"id"`
	Started       time.Time    `json:"started"`
	State         string       `json:"state"`
	Parallel      int          `json:"parallel"`
	StopOnFailure bool         `json:"stopOnFailure"`
	Targets       []TaskResult `json:"targets"`
}
type TaskRequest struct {
	Ref           string            `json:"ref,omitempty"`
	Registration  string            `json:"registration,omitempty"`
	Exact         string            `json:"exact,omitempty"`
	Confirm       string            `json:"confirm,omitempty"`
	StartAt       int64             `json:"startAt,omitempty"`
	Minutes       int               `json:"minutes,omitempty"`
	Revision      string            `json:"revision,omitempty"`
	Operation     string            `json:"operation"`
	Action        string            `json:"action"`
	ID            string            `json:"id"`
	Versions      map[string]string `json:"versions"`
	Order         []string          `json:"order"`
	Parallel      int               `json:"parallel"`
	StopOnFailure bool              `json:"stopOnFailure"`
}
type taskQueue struct {
	plans    []TaskPlan
	planErr  error
	closing  bool
	workers  sync.WaitGroup
	receipts map[string]*taskReceipt
	history  []Task
	cancel   context.CancelFunc
	broken   bool
}

type taskContextKey struct{}
type inspectionTaskContext struct {
	id, operation string
	plan          *TaskPlan
}

func taskOptions(d domain.OnboardDevice, s domain.InspectionSettings) []string {
	var available []string
	if healthCapable(d) {
		available = append(available, string(domain.ActionSystemHealth))
	}
	if s.Disk {
		available = append(available, string(domain.ActionDiskUsage))
	}
	if len(s.Services) > 0 {
		available = append(available, string(domain.ActionServiceHealth))
	}
	return available
}

// Drain before releasing the store or the exclusive backup lock. Add and
// shutdown are serialized by the manager lock, Wait never holds that lock.
func (m *Manager) shutdownTasks() {
	m.mu.Lock()
	q := &m.tasks
	q.closing = true
	if q.cancel != nil {
		q.cancel()
	}
	q.receipts = nil
	m.mu.Unlock()
	q.workers.Wait()
}

func (m *Manager) taskAudit(id, action, caller string, result domain.ResultCode) error {
	decision := domain.AuditDecisionAutoAllowed
	if result != domain.ResultOK {
		decision = domain.AuditDecisionFailed
	}
	return m.record(domain.AuditEvent{RequestID: id, ClientCode: caller, Decision: decision, ResultCode: result, Action: action})
}

func (m *Manager) finishTaskLocked(t *Task) {
	q := &m.tasks
	q.cancel()
	q.cancel = nil
	if m.saveTasksLocked() != nil {
		q.broken = true
	}
	code := domain.ResultOK
	if t.State != "success" || q.broken {
		code = domain.ResultError
	}
	caller := t.Caller
	if caller == "" {
		caller = "operator"
	}
	if m.taskAudit(t.ID, "task_finish", caller, code) != nil {
		delete(q.receipts, t.ID)
		q.broken = true
	}
}

func (m *Manager) loadTasksLocked() error {
	q := &m.tasks
	if q.broken {
		return ErrAuditUnavailable
	}
	if q.history != nil {
		return nil
	}
	path := m.store.Path() + ".tasks"
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		q.history = []Task{}
		return nil
	}
	if err != nil || !st.Mode().IsRegular() || st.Size() > 2<<20 {
		return ErrInvalidInput
	}
	b, err := os.ReadFile(path)
	var items []Task
	if err != nil || json.Unmarshal(b, &items) != nil || len(items) > 100 {
		return ErrInvalidInput
	}
	for i := range items {
		t := &items[i]
		if t.State == "running" {
			t.State = "interrupted"
			for k, r := range t.Targets {
				switch r.State {
				case "running":
					t.Targets[k].State = "interrupted"
				case "queued":
					t.Targets[k].State = "skipped"
				}
			}
		}
	}
	q.history = items
	return nil
}
func (m *Manager) saveTasksLocked() error {
	if err := writeTaskFile(m.store.Path()+".tasks", m.tasks.history); err != nil {
		return err
	}
	m.pruneReceiptsLocked()
	return nil
}
func writeTaskFile(path string, items any) error {
	b, err := json.Marshal(items)
	if err != nil {
		return err
	}
	if len(b) > 2<<20 {
		return ErrInvalidInput
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tasks-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
func (m *Manager) Tasks() ([]Task, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.loadTasksLocked(); err != nil {
		return nil, err
	}
	out := slices.Clone(m.tasks.history)
	for i := range out {
		out[i].Targets = slices.Clone(out[i].Targets)
	}
	return out, nil
}

func (m *Manager) UpdateTasks(r TaskRequest) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.Action == "schedule" || r.Action == "pause" || r.Action == "resume" || r.Action == "remove" {
		return m.updatePlansLocked(r)
	}
	return m.submitTaskLocked(r, nil)
}
func (m *Manager) submitTaskLocked(r TaskRequest, plan *TaskPlan) (string, error) {
	q := &m.tasks
	if r.Action == "cancel" {
		if q.cancel == nil || q.history[0].ID != r.ID {
			return "", ErrPolicyChanged
		}
		q.cancel()
		if err := m.taskAudit(r.ID, "task_cancel", "operator", domain.ResultOK); err != nil {
			return r.ID, ErrAuditUnavailable
		}
		return r.ID, nil
	}
	if r.Action != "inspect" || len(r.Order) == 0 || len(r.Order) > 32 || len(r.Versions) != len(r.Order) || r.Parallel < 1 || r.Parallel > 4 {
		return "", ErrInvalidInput
	}
	if m.stop {
		return "", ErrEmergencyStopEngaged
	}
	if q.closing || q.cancel != nil {
		return "", ErrPolicyChanged
	}
	if err := m.loadTasksLocked(); err != nil {
		return "", err
	}
	job := Task{Operation: r.Operation, ID: "task-" + m.newID(), Started: m.clock(), State: "running", Parallel: r.Parallel, StopOnFailure: r.StopOnFailure}
	if plan != nil {
		job.PlanID = plan.ID
	}
	seen := map[string]bool{}
	for _, id := range r.Order {
		if seen[id] || id == "" {
			return "", ErrInvalidInput
		}
		seen[id] = true
		d, err := m.store.Device(id)
		if err != nil || !supportsInspection(d) || d.Paused || m.rounds[id] {
			return "", ErrPolicyChanged
		}
		s, err := m.store.Inspection(id)
		if err != nil || r.Versions[id] != s.Revision+":"+m.policyVersion() || len(taskOptions(d, s.Settings)) == 0 || (r.Operation != "" && !slices.Contains(taskOptions(d, s.Settings), r.Operation) && (plan == nil || !plan.special())) {
			return "", ErrPolicyChanged
		}
		job.Targets = append(job.Targets, TaskResult{Code: d.Code, State: "queued"})
	}
	if !m.store.AuditWritable() {
		return "", ErrAuditUnavailable
	}
	prev := q.history
	q.history = append([]Task{job}, prev[:min(len(prev), 99)]...)
	if err := m.saveTasksLocked(); err != nil {
		q.history = prev
		if m.taskAudit(job.ID, "task_submit", "operator", domain.ResultError) != nil {
			return "", ErrAuditUnavailable
		}
		return "", err
	}
	if m.taskAudit(job.ID, "task_submit", "operator", domain.ResultOK) != nil {
		q.history = prev
		if m.saveTasksLocked() != nil {
			q.broken = true
		}
		return "", ErrAuditUnavailable
	}
	q.workers.Add(1)
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), taskContextKey{}, inspectionTaskContext{id: job.ID, operation: r.Operation, plan: plan}))
	q.cancel = cancel
	go m.runTask(ctx, r)
	return job.ID, nil
}
func (m *Manager) runTask(ctx context.Context, r TaskRequest) {
	defer m.tasks.workers.Done()
	var workers sync.WaitGroup
	next := 0
	failed := false
	for range r.Parallel {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for {
				m.mu.Lock()
				q := &m.tasks
				t := &q.history[0]
				if next >= len(r.Order) || ctx.Err() != nil || m.stop || q.broken || (failed && r.StopOnFailure) {
					m.mu.Unlock()
					return
				}
				i := next
				next++
				row := &t.Targets[i]
				row.State = "running"
				if m.saveTasksLocked() != nil {
					q.broken = true
					q.cancel()
					m.mu.Unlock()
					return
				}
				m.mu.Unlock()
				id := r.Order[i]
				var code domain.ResultCode
				var err error
				task, _ := ctx.Value(taskContextKey{}).(inspectionTaskContext)
				if task.plan != nil && task.plan.special() {
					code, err = m.runInput(ctx, *task.plan, task.id)
				} else {
					err = m.inspectionResult(ctx, id, r.Versions[id], true, &code)
				}
				m.mu.Lock()
				switch {
				case ctx.Err() != nil:
					row.State = "interrupted"
				case err != nil || code != "":
					failed = true
					row.State = "failed"
					row.Result = code
					if row.Result == "" {
						row.Result = domain.ResultError
					}
				default:
					row.State = "success"
				}
				if m.saveTasksLocked() != nil {
					q.broken = true
					q.cancel()
				}
				m.mu.Unlock()
			}
		}()
	}
	workers.Wait()
	m.mu.Lock()
	defer m.mu.Unlock()
	t := &m.tasks.history[0]
	for i, r := range t.Targets {
		if r.State == "queued" {
			t.Targets[i].State = "skipped"
		}
	}
	switch {
	case ctx.Err() != nil:
		t.State = "canceled"
	case failed:
		t.State = "failed"
	default:
		t.State = "success"
	}
	m.finishTaskLocked(t)
}
