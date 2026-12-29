package control

import (
	"crypto/rand"
	"errors"
	"slices"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/store"
)

// Requests are ephemeral, never executable approvals. A restart drops them.
type AccessPetition struct {
	Purpose        string        `json:"purpose,omitempty"`
	ID             string        `json:"id"`
	Client         string        `json:"client"`
	Device         string        `json:"device"`
	Operation      domain.Action `json:"operation"`
	Expires        time.Time     `json:"expires"`
	Status         string        `json:"status"`
	version, scope string
	audited        bool
}

func (m *Manager) pruneInbox(now time.Time) {
	for id, p := range m.accessInbox {
		if !now.Before(p.Expires) {
			delete(m.accessInbox, id)
			continue
		}
		if p.Status != "pending" {
			continue
		}
		g, e := m.store.Grant(p.Client, p.Device)
		c, ce := m.store.Client(p.Client)
		d, de := m.store.Device(p.Device)
		pol, pe := m.devicePolicyLocked(p.Device)
		if e != nil || ce != nil || de != nil || pe != nil || c.Paused || c.Revoked || d.Paused || !d.Adoption.Executable() || deviceScope(d) != p.scope || g.Revoked || g.PolicyVersion != p.version || len(m.effectiveGrant(d, g, pol, now).Actions) == 0 {
			p.Status = "canceled"
		}
	}
}
func (m *Manager) petitionLocked(c domain.Client, action domain.Action, args map[string]any, res domain.CallResult, now time.Time) (domain.CallResult, string, *plan) {
	m.pruneInbox(now)
	reject := func() (domain.CallResult, string, *plan) {
		res.Decision = domain.AuditDecisionDenied
		res.ResultCode = domain.ResultDeniedNotAuthorized
		res.Message = "No eligible access request. Check connection_check."
		return res, "", nil
	}
	var p *AccessPetition
	if action == domain.ActionAccessStatus {
		p = m.accessInbox[stringArg(args, "request_id")]
		if p == nil || p.Client != c.ID {
			return reject()
		}
	} else {
		id := stringArg(args, "device_id")
		op := domain.Action(stringArg(args, "operation"))
		if !op.Grantable() || op == domain.ActionDirectory || op.FileProposal() || op == domain.ActionDevicesList {
			return reject()
		}
		g, err := m.store.Grant(c.ID, id)
		if err != nil || g.Revoked || g.Allows(op) {
			return reject()
		}
		d, e := m.store.Device(id)
		pol, pe := m.devicePolicyLocked(id)
		if e != nil || pe != nil || !d.Adoption.Executable() || d.Paused || len(m.effectiveGrant(d, g, pol, now).Actions) == 0 || (op.Diagnostic() || op == domain.ActionSystemHealth) && !healthCapable(d) || (op.OperationProposal() || op == domain.ActionCommandRun) && !serviceAllowed(d) {
			return reject()
		}
		purpose := stringArg(args, "purpose")
		n := 0
		for _, old := range m.accessInbox {
			if old.Client == c.ID {
				n++
				if old.Device == id && old.Operation == op && old.Status == "pending" {
					// A repeated request cannot change the reason under review.
					if old.Purpose != purpose {
						return reject()
					}
					p = old
					break
				}
			}
		}
		if p == nil {
			if n >= 16 || len(m.accessInbox) >= 256 {
				return reject()
			}
			if m.accessInbox == nil {
				m.accessInbox = make(map[string]*AccessPetition)
			}
			p = &AccessPetition{Purpose: purpose, ID: "access-" + rand.Text(), Client: c.ID, Device: id, Operation: op, Expires: now.Add(15 * time.Minute), Status: "pending", version: g.PolicyVersion, scope: deviceScope(d)}
			m.accessInbox[p.ID] = p
		}
	}
	res.OK = true
	res.ResultCode = domain.ResultOK
	res.Decision = domain.AuditDecisionAutoAllowed
	res.RequestID = p.ID
	res.Message = "access request " + p.Status + " for " + string(p.Operation)
	res.Data = map[string]any{"requestId": p.ID, "status": p.Status, "expiresAt": p.Expires.Format(time.RFC3339)}
	return res, "", nil
}

type TeamUpdate struct {
	Action     string          `json:"action"`
	ID         string          `json:"id"`
	Version    string          `json:"version"`
	Client     string          `json:"client"`
	Devices    []string        `json:"devices"`
	Operations []domain.Action `json:"operations"`
	Mode       string          `json:"mode"`
}

func (m *Manager) TeamView() (any, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneInbox(m.clock())
	pending := []AccessPetition{}
	for _, p := range m.accessInbox {
		if p.Status == "pending" {
			pending = append(pending, *p)
		}
	}
	slices.SortFunc(pending, func(a, b AccessPetition) int { return a.Expires.Compare(b.Expires) })
	stats, e := m.store.ToolCounts()
	if e != nil {
		return nil, e
	}
	v, e := m.store.PolicyVersion()
	return map[string]any{"pending": pending, "stats": stats, "version": v}, e
}

// Add only missing operations. Never refresh or weaken an existing rule.
// High-impact actions may only be requested individually, never in a template.
func (m *Manager) TeamApply(q TeamUpdate) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.clock()
	v, e := m.store.PolicyVersion()
	if e != nil || q.Version != v || m.stop || !m.store.AuditWritable() {
		return 0, ErrPolicyChanged
	}
	m.pruneInbox(now)
	var petition *AccessPetition
	if q.Action == "approve" || q.Action == "deny" {
		petition = m.accessInbox[q.ID]
		if petition == nil || petition.Status != "pending" {
			return 0, ErrPolicyChanged
		}
		q.Client = petition.Client
		q.Devices = []string{petition.Device}
		q.Operations = []domain.Action{petition.Operation}
		q.Mode = "ask"
	} else if q.Action != "batch" || len(q.Devices) < 1 || len(q.Devices) > 50 || len(q.Operations) < 1 || len(q.Operations) > 4 {
		return 0, ErrInvalidInput
	}
	client, e := m.store.Client(q.Client)
	if e != nil || client.Revoked || client.Paused {
		return 0, ErrPolicyChanged
	}
	var grants []domain.AgentGrant
	var events []domain.AuditEvent
	for i, id := range q.Devices {
		d, e := m.store.Device(id)
		if e != nil || !d.Adoption.Executable() || d.Paused || slices.Contains(q.Devices[:i], id) {
			return 0, ErrInvalidInput
		}
		if q.Action == "deny" {
			if err := m.recordAction("access_deny", d.Code, client.Code, domain.AuditDecisionDenied, domain.ResultOK, "declined "+string(petition.Operation)); err != nil {
				return 0, err
			}
			petition.Status = "denied"
			return 0, nil
		}
		g, e := m.store.Grant(client.ID, id)
		if e != nil && !errors.Is(e, store.ErrNotFound) {
			return 0, e
		}
		if g.Revoked || e != nil {
			g = domain.AgentGrant{ClientID: client.ID, DeviceID: id}
		}
		before := len(g.Actions)
		for _, op := range q.Operations {
			if petition == nil && op != domain.ActionDeviceProfile && op != domain.ActionSystemHealth && op != domain.ActionDiskUsage && op != domain.ActionServiceHealth {
				return 0, ErrInvalidInput
			}
			if g.Allows(op) {
				continue
			}
			if (op.Diagnostic() || op == domain.ActionSystemHealth) && !healthCapable(d) || (op.OperationProposal() || op == domain.ActionCommandRun) && !serviceAllowed(d) {
				return 0, ErrInvalidInput
			}
			g.Actions = append(g.Actions, op)
			if !op.ConfigurableRead() {
				continue
			}
			rule := domain.AccessRule{Action: op, Mode: domain.AccessAsk}
			switch q.Mode {
			case "ask":
			case "hour":
				rule.Mode = domain.AccessTimed
				rule.ExpiresAt = now.Add(time.Hour)
			case "day":
				rule.Mode = domain.AccessTimed
				rule.ExpiresAt = now.Add(24 * time.Hour)
			default:
				return 0, ErrInvalidInput
			}
			if op == domain.ActionServiceHealth {
				// Service exceptions must always be reviewed individually.
				continue
			}
			g.AccessRules = append(g.AccessRules, rule)
		}
		if len(g.Actions) == before {
			continue
		}
		g.UpdatedAt = now
		grants = append(grants, g)
		event := domain.AuditEvent{ID: "aud-" + m.newID(), Time: now, Action: "grant_batch", ClientCode: client.Code, DeviceCode: d.Code, Decision: domain.AuditDecisionApproved, ResultCode: domain.ResultOK}
		if petition != nil {
			event.Action = "access_approve"
			event.RequestID = petition.ID
		}
		events = append(events, event)
	}
	if len(grants) == 0 {
		return 0, ErrInvalidInput
	}
	if _, _, e = m.store.ReplaceGrants(grants, events); e != nil {
		return 0, e
	}
	if petition != nil {
		petition.Status = "approved"
	}
	return len(grants), nil
}
