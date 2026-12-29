package control

import (
	"context"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
)

// Receipt payloads are scoped to one live client and policy version. They
// are never restored from disk. The owner history stores outcome codes only.
type taskReceipt struct {
	client, device, version, scope string
	action                         domain.Action
	expires                        time.Time
	data                           map[string]any
}

func (m *Manager) pruneReceiptsLocked() {
	q := &m.tasks
	if len(q.receipts) == 0 {
		return
	}
	version, err := m.store.PolicyVersion()
	live := map[string]bool{}
	for _, item := range q.history {
		live[item.ID] = true
	}
	now := m.clock()
	for k, v := range q.receipts {
		if err != nil || !live[k] || !now.Before(v.expires) || version != v.version {
			delete(q.receipts, k)
		}
	}
}

func (m *Manager) agentTaskLocked(c domain.Client, a domain.Action, args map[string]any, res domain.CallResult, now time.Time) (domain.CallResult, string, *plan) {
	reject := func() (domain.CallResult, string, *plan) {
		res.ResultCode = domain.ResultDeniedNotAuthorized
		res.Decision = domain.AuditDecisionDenied
		res.Message = "No matching task or direct read grant. Use the individual tool for approval."
		return res, "", nil
	}
	q := &m.tasks
	m.pruneReceiptsLocked()
	id := stringArg(args, "task_id")
	rec := q.receipts[id]
	policy, err := m.store.PolicyVersion()
	if err != nil || q.closing || q.broken {
		return reject()
	}
	if a == domain.ActionTaskCreate {
		if q.cancel != nil || m.loadTasksLocked() != nil {
			return reject()
		}
		rec = &taskReceipt{client: c.ID, device: stringArg(args, "device_id"), action: domain.Action(stringArg(args, "operation")), version: policy, expires: now.Add(10 * time.Minute)}
	}
	if rec == nil || rec.client != c.ID || rec.version != policy || (rec.action != domain.ActionSystemHealth && rec.action != domain.ActionDiskUsage) {
		return reject()
	}
	g, err := m.store.Grant(c.ID, rec.device)
	mode := g.ReadMode(rec.action, "", now)
	if err != nil || (mode != domain.AccessPermanent && mode != domain.AccessTimed) {
		return reject()
	}
	d, err := m.store.Device(rec.device)
	if err != nil || !healthCapable(d) || d.Paused || !d.Adoption.Executable() {
		return reject()
	}
	if a == domain.ActionTaskCreate {
		rec.scope = deviceScope(d)
		id = "task-" + m.newID()
		job := Task{ID: id, Started: now, State: "running", Parallel: 1, Caller: c.Code, Operation: string(rec.action), Targets: []TaskResult{{Code: d.Code, State: "queued"}}}
		prev := q.history
		q.history = append([]Task{job}, prev[:min(len(prev), 99)]...)
		if err := m.saveTasksLocked(); err != nil {
			q.history = prev
			return reject()
		}
		if q.receipts == nil {
			q.receipts = map[string]*taskReceipt{}
		}
		q.receipts[id] = rec
		ctx, cancel := context.WithCancel(context.Background())
		q.cancel = cancel
		// The worker waits for the gate lock, and reauthorizes before dispatch.
		q.workers.Add(1)
		go m.runAgentTask(ctx, id, c)
	} else if rec.scope != deviceScope(d) {
		return reject()
	}
	for i := range q.history {
		t := &q.history[i]
		if t.ID != id {
			continue
		}
		if a == domain.ActionTaskCancel {
			if i != 0 || q.cancel == nil {
				return reject()
			}
			q.cancel()
		}
		res.RequestID = id
		res.OK = true
		res.Decision = domain.AuditDecisionAutoAllowed
		res.ResultCode = domain.ResultOK
		res.Data = map[string]any{"taskId": id, "status": t.State, "operation": string(rec.action), "expiresAt": rec.expires.Format(time.RFC3339)}
		if a == domain.ActionTaskStatus && t.State == "failed" && t.Targets[0].Result != "" {
			res.Data["resultCode"] = string(t.Targets[0].Result)
		}
		if a == domain.ActionTaskStatus && t.State == "success" && rec.data != nil {
			data := rec.data
			// A separately timed disk grant can expire before the health receipt.
			if rec.action == domain.ActionSystemHealth {
				data = cloneReading(data)
				if h, ok := data["health"].(domain.SystemHealth); ok {
					h.Root = nil
					data["health"] = h
				}
			}
			res.Data["data"] = data
		}
		return res, d.Code, nil
	}
	return reject()
}

func (m *Manager) runAgentTask(ctx context.Context, id string, c domain.Client) {
	defer m.tasks.workers.Done()
	m.mu.Lock()
	q := &m.tasks
	rec := q.receipts[id]
	t := &q.history[0]
	result := domain.CallResult{ResultCode: domain.ResultDeniedPolicyChanged}
	eligible := rec != nil && !m.stop && ctx.Err() == nil && rec.version == m.policyVersion() && m.clock().Before(rec.expires)
	if eligible {
		d, err := m.store.Device(rec.device)
		eligible = err == nil && deviceScope(d) == rec.scope
	}
	if eligible {
		now := m.clock()
		t.Targets[0].State = "running"
		if m.saveTasksLocked() == nil {
			args := map[string]any{"device_id": rec.device, "fresh": true}
			res, code, p := m.gateLocked(ctx, c, rec.action, args, now)
			if res.RequestID == "" {
				res.RequestID = id
			}
			result = m.dispatchLocked(res, code, p, time.Now(), now)
			m.mu.Lock()
		} else {
			q.broken = true
		}
	}
	switch {
	case ctx.Err() != nil:
		t.State = "canceled"
	case !result.OK || !result.AuditWritten:
		t.State = "failed"
		t.Targets[0].Result = result.ResultCode
	default:
		t.State = "success"
		rec.data = result.Data
	}
	t.Targets[0].State = t.State
	m.finishTaskLocked(t)
	m.mu.Unlock()
}
