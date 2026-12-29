package control

import (
	"encoding/json"
	"maps"
	"os"
	"slices"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
)

// A plan is a fixed set of inspection scopes. Never replay an arbitrary
// TaskRequest, saved command, file name or action from this sidecar.
type TaskPlan struct {
	Ref           string            `json:"ref,omitempty"`
	Pin           string            `json:"pin,omitempty"`
	Sealed        []byte            `json:"sealed,omitempty"`
	Latest        string            `json:"latest,omitempty"`
	ID            string            `json:"id"`
	Revision      string            `json:"revision"`
	Operation     string            `json:"operation"`
	Order         []string          `json:"order"`
	Bindings      map[string]string `json:"bindings"`
	Versions      map[string]string `json:"versions"`
	Next          time.Time         `json:"next"`
	Minutes       int               `json:"minutes"`
	Parallel      int               `json:"parallel"`
	StopOnFailure bool              `json:"stopOnFailure"`
	Paused        bool              `json:"paused"`
	Skipped       int64             `json:"skipped"`
	Stale         bool              `json:"stale"`
}

const maxTaskPlans = 32

func (p TaskPlan) valid() bool {
	if p.ID == "" || p.Revision == "" || p.Parallel < 1 || p.Parallel > 4 ||
		len(p.Order) < 1 || len(p.Order) > 32 || len(p.Order) != len(p.Versions) || len(p.Order) != len(p.Bindings) ||
		(p.Minutes != 0 && (p.Minutes < 5 || p.Minutes > 10080)) || p.Next.IsZero() || p.Skipped < 0 {
		return false
	}
	switch domain.Action(p.Operation) {
	case "", domain.ActionSystemHealth, domain.ActionDiskUsage, domain.ActionServiceHealth:
		if p.Ref != "" || p.Pin != "" || len(p.Sealed) > 0 || p.Latest != "" {
			return false
		}
	case planCommand, planBackup:
		if p.Ref == "" || len(p.Pin) != 64 || len(p.Order) != 1 || p.Parallel != 1 || len(p.Sealed) > domain.MaxRegisteredFileBytes+28 || (p.Latest == "") != (len(p.Sealed) == 0) || p.Operation == planCommand && len(p.Sealed) > 0 {
			return false
		}
	default:
		return false
	}
	for i, id := range p.Order {
		if id == "" || slices.Contains(p.Order[:i], id) || p.Versions[id] == "" || p.Bindings[id] == "" {
			return false
		}
	}
	return true
}

func (m *Manager) loadPlansLocked() error {
	q := &m.tasks
	if q.planErr != nil || q.plans != nil {
		return q.planErr
	}
	path := m.store.Path() + ".plans"
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		q.plans = []TaskPlan{}
		return nil
	}
	q.planErr = ErrInvalidInput
	if err != nil || !info.Mode().IsRegular() || info.Size() > 2<<20 {
		return q.planErr
	}
	raw, e := os.ReadFile(path)
	var plans []TaskPlan
	if e != nil || json.Unmarshal(raw, &plans) != nil || plans == nil || len(plans) > maxTaskPlans {
		return q.planErr
	}
	seen := map[string]bool{}
	for _, p := range plans {
		if seen[p.ID] || !p.valid() {
			return q.planErr
		}
		seen[p.ID] = true
	}
	q.plans = plans
	q.planErr = nil
	return nil
}

func (m *Manager) TaskPlans() ([]TaskPlan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.loadPlansLocked(); e != nil {
		return nil, e
	}
	out := slices.Clone(m.tasks.plans)
	for i := range out {
		out[i].Order = slices.Clone(out[i].Order)
		// Scope hashes and revision bindings never leave the scheduler.
		out[i].Versions = nil
		out[i].Bindings = nil
		out[i].Sealed = nil
		out[i].Pin = ""
	}
	return out, nil
}

func (m *Manager) savePlansLocked(next []TaskPlan) error {
	if err := writeTaskFile(m.store.Path()+".plans", next); err != nil {
		return err
	}
	m.tasks.plans = next
	return nil
}

func (p TaskPlan) matches(m *Manager, d domain.OnboardDevice, s domain.InspectionSchedule) bool {
	v, e := m.store.PolicyVersion()
	return e == nil && supportsInspection(d) && !d.Paused && p.Bindings[d.ID] == deviceScope(d) && p.Versions[d.ID] == s.Revision+":"+v
}

// Recheck each target against the exact approval scope and existing
// per-device power/backoff constraints. A busy target never retargets a job.
func (m *Manager) planHeldLocked(s domain.InspectionSchedule, l *inspectionLane) bool {
	if s.LowBattery || s.NotBefore.After(m.clock()) || m.rounds[s.DeviceID] && l == nil {
		return true
	}
	if l == nil {
		l = m.inspections[s.DeviceID]
	}
	return l != nil && s.Revision == "" && (l.lowBattery || l.onBattery && l.lastAttempt.Add(30*time.Minute).After(m.clock()))
}

func (m *Manager) checkPlanLocked(p *TaskPlan, creating bool) (held bool, err error) {
	for _, id := range p.Order {
		d, e := m.store.Device(id)
		if e != nil {
			return false, ErrPolicyChanged
		}
		s, e := m.store.Inspection(id)
		if e != nil {
			return false, e
		}
		if creating {
			p.Bindings[id] = deviceScope(d)
		}
		options := taskOptions(d, s.Settings)
		if p.special() {
			if x, pin := p.input(m, d); x == nil || pin != p.Pin {
				return false, ErrPolicyChanged
			}
		}
		if !p.matches(m, d, s) || !p.special() && (len(options) == 0 || (p.Operation != "" && !slices.Contains(options, p.Operation))) {
			return false, ErrPolicyChanged
		}
		held = held || m.planHeldLocked(s, nil)
	}
	return held, nil
}

func (m *Manager) updatePlansLocked(r TaskRequest) (string, error) {
	q := &m.tasks
	if q.closing || q.broken && (r.Action == "schedule" || r.Action == "resume") {
		return "", ErrPolicyChanged
	}
	if err := m.loadPlansLocked(); err != nil {
		return "", err
	}
	next := slices.Clone(q.plans)
	starting := r.Action == "schedule" || r.Action == "resume"
	if starting && m.stop {
		return "", ErrEmergencyStopEngaged
	}
	now := m.clock()
	id := r.ID
	if r.Action == "schedule" {
		if len(next) >= maxTaskPlans || len(r.Order) > 32 || len(r.Versions) != len(r.Order) || r.Minutes < 0 || r.Minutes > 10080 {
			return "", ErrInvalidInput
		}
		at := time.UnixMilli(r.StartAt).UTC()
		if r.StartAt == 0 {
			at = now.Add(time.Duration(r.Minutes) * time.Minute)
		}
		if !at.After(now) || at.After(now.Add(366*24*time.Hour)) {
			return "", ErrInvalidInput
		}
		id = "plan-" + m.newID()
		p := TaskPlan{ID: id, Revision: m.newID(), Next: at, Minutes: r.Minutes, Parallel: r.Parallel, StopOnFailure: r.StopOnFailure,
			Order: slices.Clone(r.Order), Versions: maps.Clone(r.Versions), Bindings: map[string]string{}, Operation: r.Operation}
		if p.special() {
			p.Ref = r.Ref
			if e := p.authorizeInput(m, r); e != nil {
				return "", e
			}
		}
		if _, e := m.checkPlanLocked(&p, true); e != nil {
			return "", e
		}
		if !p.valid() {
			return "", ErrInvalidInput
		}
		next = append(next, p)
	} else {
		i := slices.IndexFunc(next, func(p TaskPlan) bool { return p.ID == id && p.Revision == r.Revision })
		if i < 0 {
			return "", ErrPolicyChanged
		}
		p := &next[i]
		switch r.Action {
		case "remove":
			next = slices.Delete(next, i, i+1)
		case "pause":
			if p.Paused {
				return "", ErrPolicyChanged
			}
			p.Paused = true
			p.Revision = m.newID()
		case "resume":
			if !p.Paused || p.Stale || (p.Minutes == 0 && !p.Next.After(now)) {
				return "", ErrPolicyChanged
			}
			if _, e := m.checkPlanLocked(p, false); e != nil {
				return "", e
			}
			if !p.Next.After(now) {
				p.advance(now, true)
			}
			p.Paused = false
			p.Revision = m.newID()
		default:
			return "", ErrInvalidInput
		}
	}
	// A pause is also a cancellation of any still-running batch for this plan.
	if !starting && q.cancel != nil && q.history[0].PlanID == id {
		q.cancel()
	}
	auditErr := m.taskAudit(id, "plan_"+r.Action, "operator", domain.ResultOK)
	if starting && auditErr != nil {
		return "", ErrAuditUnavailable
	}
	if e := m.savePlansLocked(next); e != nil {
		_ = m.taskAudit(id, "plan_"+r.Action, "operator", domain.ResultError)
		return "", e
	}
	if auditErr != nil {
		return id, ErrAuditUnavailable
	}
	return id, nil
}

func (p *TaskPlan) advance(now time.Time, skip bool) {
	if p.Minutes == 0 {
		p.Paused = true
		if skip {
			p.Skipped++
		}
		return
	}
	every := time.Duration(p.Minutes) * time.Minute
	n := now.Sub(p.Next)/every + 1
	p.Next = now.Add(every - now.Sub(p.Next)%every)
	if skip {
		p.Skipped += int64(n)
	}
}

// Claim the next deadline on disk before opening SSH. Never replay a missed
// occurrence after a restart, busy queue, unknown result or emergency stop.
func (m *Manager) tickPlansLocked() {
	q := &m.tasks
	if q.closing || q.broken || m.stop || m.loadPlansLocked() != nil {
		return
	}
	now := m.clock()
	for i, p := range q.plans {
		if p.Paused || p.Next.After(now) {
			continue
		}
		skip := now.Sub(p.Next) >= time.Minute
		if !skip && q.cancel != nil {
			continue
		}
		held, err := m.checkPlanLocked(&p, false)
		if err != nil {
			p.Stale, p.Paused, skip = true, true, true
		}
		if held && !skip {
			continue
		}
		p.advance(now, skip)
		p.Revision = m.newID()
		next := slices.Clone(q.plans)
		next[i] = p
		if err := m.savePlansLocked(next); err != nil {
			q.planErr = err
			return
		}
		if skip {
			code := domain.ResultError
			if p.Stale {
				code = domain.ResultDeniedPolicyChanged
			}
			_ = m.taskAudit(p.ID, "plan_skip", "operator", code)
			continue
		}
		r := TaskRequest{Action: "inspect", Order: p.Order, Versions: p.Versions, Operation: p.Operation, Parallel: p.Parallel, StopOnFailure: p.StopOnFailure}
		if _, err := m.submitTaskLocked(r, &p); err != nil {
			p.Skipped++
			next = slices.Clone(q.plans)
			next[i] = p
			if e := m.savePlansLocked(next); e != nil {
				q.planErr = e
			}
			_ = m.taskAudit(p.ID, "plan_skip", "operator", domain.ResultError)
		}
		return
	}
}

// An emergency stop cancels active work and suspends future owner schedules.
// Releasing the stop does not authorize an overdue or future recurrence.
func (m *Manager) pauseAllPlansLocked() error {
	if e := m.loadPlansLocked(); e != nil {
		return e
	}
	next := slices.Clone(m.tasks.plans)
	changed := false
	for i := range next {
		if !next[i].Paused {
			changed = true
			next[i].Paused = true
			next[i].Revision = m.newID()
		}
	}
	if !changed {
		return nil
	}
	if e := m.savePlansLocked(next); e != nil {
		m.tasks.planErr = e
		return e
	}
	return nil
}
