package control

import (
	"context"
	"crypto/rand"
	"fmt"
	"slices"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/policy"
)

// Each handle identifies a process incarnation, never a PID supplied by the caller.
type processIdentity struct {
	client, device, scope, version string
	process                        executor.Process
	expires                        time.Time
}
type operationQueue struct {
	items   map[string]*operationProposal
	handles map[string]processIdentity
}
type OperationReview struct {
	ID        string    `json:"id"`
	Device    string    `json:"device"`
	Client    string    `json:"client"`
	Operation string    `json:"operation"`
	Target    string    `json:"target"`
	Status    string    `json:"status"`
	State     string    `json:"state,omitempty"`
	Expires   time.Time `json:"expires"`
}
type operationProposal struct {
	OperationReview
	action                        domain.Action
	client, device, scope, policy string
	request                       ServiceRequest
	confirm                       string
	proc                          executor.Process
}
type OperationDecision struct {
	ID      string `json:"id"`
	Action  string `json:"action"`
	Confirm string `json:"confirm"`
	Reason  string `json:"reason"`
}

func (m *Manager) pruneOperationsLocked() {
	now := m.clock()
	o := &m.opQueue
	for id, h := range o.handles {
		if !now.Before(h.expires) {
			delete(o.handles, id)
		}
	}
	for id, p := range o.items {
		if p.Status == "checking" || p.Status == "running" {
			continue
		}
		if !now.Before(p.Expires.Add(10 * time.Minute)) {
			delete(o.items, id)
			continue
		}
		if (p.Status == "pending" || p.Status == "preview") && !now.Before(p.Expires) {
			p.Status = "expired"
			p.confirm = ""
			p.request.Confirm = ""
		}
	}
}
func (m *Manager) processHandle(p *plan, proc executor.Process) string {
	if !proc.Mutable() {
		return ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	g, err := m.store.Grant(p.client.ID, p.device.ID)
	if err != nil || g.Revoked || !g.Allows(domain.ActionProcessTerminate) || m.stop || p.policy != m.policyVersion() {
		return ""
	}
	q := &m.opQueue
	m.pruneOperationsLocked()
	if len(q.handles) >= 4096 {
		return ""
	}
	if q.handles == nil {
		q.handles = map[string]processIdentity{}
	}
	id := "proc-" + rand.Text()
	q.handles[id] = processIdentity{p.client.ID, p.device.ID, deviceScope(p.device), p.policy, proc, m.clock().Add(2 * time.Minute)}
	return id
}

func (m *Manager) validOperationLocked(p *operationProposal) bool {
	if m.stop || !m.clock().Before(p.Expires) || m.policyVersion() != p.policy {
		return false
	}
	d, err := m.store.Device(p.device)
	if err != nil || !serviceAllowed(d) || deviceScope(d) != p.scope {
		return false
	}
	c, err := m.store.Client(p.client)
	if err != nil || c.Revoked || c.Paused {
		return false
	}
	g, err := m.store.Grant(c.ID, d.ID)
	if err != nil || g.Revoked || !g.Allows(p.action) {
		return false
	}
	if p.action == domain.ActionProcessTerminate {
		return g.ReadMode(domain.ActionProcesses, "", m.clock()) != domain.AccessDeny && p.proc.Mutable()
	}
	pol, err := m.devicePolicyLocked(d.ID)
	return err == nil && pol.AllowsService(p.Target) && executor.ServiceMutable(p.Target)
}

func operationReceipt(p *operationProposal, res domain.CallResult) (domain.CallResult, string, *plan) {
	res.RequestID = p.ID
	res.OK = true
	res.Decision = domain.AuditDecisionAutoAllowed
	res.ResultCode = domain.ResultOK
	res.Data = map[string]any{"requestId": p.ID, "status": p.Status, "expiresAt": p.Expires.Format(time.RFC3339)}
	return res, p.Device, nil
}
func (m *Manager) operationStatusLocked(c domain.Client, id string, res domain.CallResult) (domain.CallResult, string, *plan) {
	m.pruneOperationsLocked()
	p := m.opQueue.items[id]
	if p == nil || p.client != c.ID {
		res.ResultCode = domain.ResultDeniedNotAuthorized
		res.Decision = domain.AuditDecisionDenied
		return res, "", nil
	}
	if (p.Status == "pending" || p.Status == "preview") && !m.validOperationLocked(p) {
		p.Status = "invalidated"
	}
	return operationReceipt(p, res)
}
func (m *Manager) proposeOperationLocked(c domain.Client, d domain.OnboardDevice, pol domain.DevicePolicy, args map[string]any, res domain.CallResult) (domain.CallResult, string, *plan) {
	deny := func() (domain.CallResult, string, *plan) {
		res.ResultCode = domain.ResultDeniedNotAuthorized
		res.Decision = domain.AuditDecisionDenied
		res.Message = "Check the operation grant and service allowlist or request a fresh eligible process handle."
		return res, d.Code, nil
	}
	m.pruneOperationsLocked()
	o := &m.opQueue
	if !serviceAllowed(d) || len(o.items) >= 256 {
		return deny()
	}
	s, err := m.store.Inspection(d.ID)
	v, ve := m.store.PolicyVersion()
	if err != nil || ve != nil {
		return deny()
	}
	p := &operationProposal{action: res.Action, client: c.ID, device: d.ID, policy: v, scope: deviceScope(d)}
	p.ID = "ops-" + rand.Text()
	p.Client = c.Code
	p.Device = d.Code
	p.Status = "pending"
	p.Expires = m.clock().Add(5 * time.Minute)
	p.request = ServiceRequest{Version: s.Revision + ":" + v, proposalID: p.ID}
	switch res.Action {
	case domain.ActionServiceControl:
		op, name := stringArg(args, "operation"), stringArg(args, "service")
		if (op != "start" && op != "stop" && op != "restart") || policy.ValidService(name) != nil || !pol.AllowsService(name) || !executor.ServiceMutable(name) {
			return deny()
		}
		p.Operation, p.Target = op, name
		p.request.Name = name
	case domain.ActionProcessTerminate:
		id := stringArg(args, "process_handle")
		h, ok := o.handles[id]
		if !ok || h.scope != p.scope || h.version != v || h.client != c.ID || h.device != d.ID || !h.process.Mutable() {
			return deny()
		}
		p.Operation, p.proc = "terminate", h.process
		p.Target = fmt.Sprintf("%s · PID %d", p.proc.Name, p.proc.PID)
		p.Expires = h.expires
	default:
		return deny()
	}
	p.request.Action = p.Operation
	if !m.validOperationLocked(p) {
		return deny()
	}
	count := 0
	for _, prev := range o.items {
		if prev.client != c.ID {
			continue
		}
		count++
		if prev.device == d.ID && prev.Operation == p.Operation && prev.Target == p.Target && prev.policy == v && (prev.Status == "pending" || prev.Status == "preview" || prev.Status == "checking" || prev.Status == "running") {
			return deny()
		}
	}
	if count >= 32 {
		return deny()
	}
	if o.items == nil {
		o.items = map[string]*operationProposal{}
	}
	o.items[p.ID] = p
	if p.Operation == "terminate" {
		delete(o.handles, stringArg(args, "process_handle"))
	}
	return operationReceipt(p, res)
}

func (m *Manager) Operations() []OperationReview {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneOperationsLocked()
	out := []OperationReview{}
	for _, p := range m.opQueue.items {
		if (p.Status == "pending" || p.Status == "preview") && !m.validOperationLocked(p) {
			p.Status = "invalidated"
		}
		out = append(out, p.OperationReview)
	}
	slices.SortFunc(out, func(a, b OperationReview) int { return a.Expires.Compare(b.Expires) })
	return out
}

// A preview belongs to this proposal and to the owner who received the
// separate confirmation capability. Never return the internal service token.
func (m *Manager) ReviewOperation(ctx context.Context, in OperationDecision) (OperationReview, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneOperationsLocked()
	p := m.opQueue.items[in.ID]
	var empty OperationReview
	if p == nil || (p.Status != "pending" && p.Status != "preview") {
		return empty, "", ErrPolicyChanged
	}
	if !m.validOperationLocked(p) {
		p.Status = "invalidated"
		return empty, "", ErrPolicyChanged
	}
	event := domain.AuditEvent{RequestID: p.ID, Action: "operation_review", ClientCode: "operator", DeviceCode: p.Device, Decision: domain.AuditDecisionApproved, ResultCode: domain.ResultOK}
	switch in.Action {
	case "deny":
		switch in.Reason {
		case "scope", "risk", "unneeded", "":
		default:
			return empty, "", ErrInvalidInput
		}
		p.Status = "denied"
		p.confirm = ""
		p.request.Confirm = ""
		event.Decision = domain.AuditDecisionDenied
		event.Note = in.Reason
		if m.record(event) != nil {
			return empty, "", ErrAuditUnavailable
		}
		return p.OperationReview, "", nil
	case "preview":
		if in.Confirm != "" {
			return empty, "", ErrInvalidInput
		}
		p.request.Confirm = ""
		if p.Operation == "terminate" {
			d, err := m.store.Device(p.device)
			if err != nil {
				return empty, "", err
			}
			lane := m.laneLocked(d)
			if len(lane.token) != 0 {
				return empty, "", ErrPolicyChanged
			}
			if lane.processes == nil || !m.clock().Before(lane.processExpiry) {
				lane.processes = map[string]executor.Process{}
				lane.processExpiry = p.Expires
			}
			p.request.Name = rand.Text()
			lane.processes[p.request.Name] = p.proc
		}
		p.Status = "checking"
	case "confirm":
		if p.Status != "preview" || p.confirm == "" || p.confirm != in.Confirm || p.request.Confirm == "" {
			return empty, "", ErrPolicyChanged
		}
		if m.record(event) != nil {
			return empty, "", ErrAuditUnavailable
		}
		p.Status = "running"
	default:
		return empty, "", ErrInvalidInput
	}
	p.confirm = ""
	req := p.request
	p.request.Confirm = ""
	id := p.device
	m.mu.Unlock()
	out, err := m.ManageService(ctx, id, req)
	m.mu.Lock()
	if err != nil {
		p.Status = "failed"
		return empty, "", err
	}
	p.State = out.State
	if in.Action == "preview" && out.Outcome == "preview" && out.Token != "" && m.validOperationLocked(p) && m.opQueue.items[p.ID] == p {
		p.Status = "preview"
		p.request.Confirm = out.Token
		p.confirm = rand.Text()
		deadline := m.clock().Add(time.Minute)
		if deadline.Before(p.Expires) {
			p.Expires = deadline
		}
		return p.OperationReview, p.confirm, nil
	}
	p.Status = out.Outcome
	if p.Status == "preview" {
		p.Status = "invalidated"
	}
	return p.OperationReview, "", nil
}
