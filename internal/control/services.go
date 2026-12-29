package control

import (
	"context"
	"crypto/rand"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/policy"
	"github.com/lba0zi/hometower/internal/sshclient"
)

type ServiceRequest struct {
	proposalID string
	Version    string `json:"version"`
	Name       string `json:"name"`
	Action     string `json:"action"`
	Confirm    string `json:"confirm"`
}
type ServiceResponse struct {
	Inventory executor.Inventory    `json:"inventory,omitempty"`
	Processes []executor.Process    `json:"processes,omitempty"`
	Logs      []executor.LogLine    `json:"logs,omitempty"`
	Rows      []executor.ServiceRow `json:"rows,omitempty"`
	State     string                `json:"state,omitempty"`
	Outcome   string                `json:"outcome"`
	Token     string                `json:"token,omitempty"`
}
type servicePreview struct {
	request          ServiceRequest
	token, state     string
	expires, updated time.Time
}

func serviceAllowed(d domain.OnboardDevice) bool {
	return supportsInspection(d) && d.OSFamily == domain.OSFamilyLinux && !d.Paused && d.HostKeyFingerprint != "" && d.HostKeyAlgorithm != "" && d.KeyRef != ""
}

// A desktop operation must opt into the owner-only route with the entire
// displayed SSH binding. Linux proposals, terminals, tasks and grants still
// require serviceAllowed and never supply a desktop binding.
func ownerTarget(d domain.OnboardDevice, desktop *PlatformRequest) bool {
	if desktop == nil {
		return serviceAllowed(d)
	}
	return (d.OSFamily == domain.OSFamilyMacOS || d.OSFamily == domain.OSFamilyWindows) &&
		d.SSHProfile == "" && desktop.Action == "" && desktop.Dir == "" && desktop.Name == "" && desktop.matches(d)
}

func (m *Manager) beginService(ctx context.Context, id string, q ServiceRequest, desktop *PlatformRequest) (*plan, domain.AuditEvent, servicePreview, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var empty domain.AuditEvent
	var prev servicePreview
	d, err := m.store.Device(id)
	if err != nil || !ownerTarget(d, desktop) || m.stop {
		return nil, empty, prev, ErrPolicyChanged
	}
	if desktop != nil {
		switch q.Action {
		case "list", "status", "start", "stop", "restart":
		default:
			return nil, empty, prev, ErrInvalidInput
		}
		if q.proposalID != "" {
			return nil, empty, prev, ErrInvalidInput
		}
	}
	s, err := m.store.Inspection(id)
	version, verr := m.store.PolicyVersion()
	if err != nil || verr != nil || q.Version != s.Revision+":"+version {
		return nil, empty, prev, ErrPolicyChanged
	}
	pol, err := m.devicePolicyLocked(id)
	if err != nil {
		return nil, empty, prev, err
	}
	lane := m.laneLocked(d)
	note := q.Action + " " + q.Name
	switch q.Action {
	case "terminate":
		proc, ok := lane.processes[q.Name]
		if !ok || !proc.Mutable() || !m.clock().Before(lane.processExpiry) {
			return nil, empty, prev, ErrPolicyChanged
		}
		note = "terminate PID " + strconv.Itoa(proc.PID)
	case "list", "processes", "logs", "inventory":
		if q.Name != "" || q.Confirm != "" {
			return nil, empty, prev, ErrInvalidInput
		}
	case "start", "stop", "restart", "status":
		if policy.ValidService(q.Name) != nil || !pol.AllowsService(q.Name) || (q.Action == "status" && q.Confirm != "") || (q.Action != "status" && !executor.ServiceMutableFor(d.OSFamily, q.Name)) {
			return nil, empty, prev, ErrInvalidInput
		}
	default:
		return nil, empty, prev, ErrInvalidInput
	}
	select {
	case lane.token <- struct{}{}:
	default:
		return nil, empty, prev, ErrPolicyChanged
	}
	action := "service_" + q.Action
	if q.Confirm != "" {
		prev = lane.preview
		expected := q
		expected.Confirm = ""
		if prev.token != q.Confirm || prev.request != expected || !d.UpdatedAt.Equal(prev.updated) || !m.clock().Before(prev.expires) {
			<-lane.token
			return nil, empty, prev, ErrPolicyChanged
		}
		lane.preview = servicePreview{}
	} else if q.Action == "processes" {
		lane.processes = nil
		lane.preview = servicePreview{}
	} else if q.Action != "inventory" && q.Action != "logs" && q.Action != "list" && q.Action != "status" {
		action = "service_preview"
		if q.Action == "terminate" {
			action = "service_process_preview"
		}
		lane.preview = servicePreview{}
	}
	event := domain.AuditEvent{RequestID: q.proposalID, ID: "aud-" + m.newID(), Time: m.clock(), DeviceCode: d.Code, ClientCode: "operator", Action: action, PolicyVersion: version, Decision: domain.AuditDecisionInterrupted, ResultCode: domain.ResultStatusUnknown, Note: note}
	if err := m.record(event); err != nil {
		<-lane.token
		return nil, empty, prev, err
	}
	p := m.startLocked(ctx, &plan{device: d, owner: true, action: domain.Action(action), lane: lane, policy: version})
	p.running.inspectID = id
	return p, event, prev, nil
}

// Called with the manager lock before dispatch and before publishing results.
func (m *Manager) serviceCurrent(p *plan) bool {
	return m.ownerCurrent(p, nil, "")
}

func (m *Manager) ownerCurrent(p *plan, desktop *PlatformRequest, version string) bool {
	if desktop != nil {
		s, err := m.store.Inspection(p.device.ID)
		if err != nil || version != s.Revision+":"+p.policy {
			return false
		}
	}
	d, err := m.store.Device(p.device.ID)
	return err == nil && !m.stop && p.ctx.Err() == nil && ownerTarget(d, desktop) && bindingOf(d) == bindingOf(p.device) && m.inspections[d.ID] == p.lane && m.policyVersion() == p.policy
}

// ManageService is exclusively for the local owner. MCP grants never authorize
// this path. One in-memory preview per device expires after one minute.
func (m *Manager) ManageService(ctx context.Context, id string, q ServiceRequest) (out ServiceResponse, err error) {
	return m.OwnerService(ctx, id, q, nil)
}

func (m *Manager) OwnerService(ctx context.Context, id string, q ServiceRequest, desktop *PlatformRequest) (out ServiceResponse, err error) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	p, event, prev, err := m.beginService(ctx, id, q, desktop)
	if err != nil {
		return out, err
	}
	defer m.finish(p)
	currentLocked := func() bool { return m.ownerCurrent(p, desktop, q.Version) }
	sent := false
	out.Outcome = "failed"
	defer func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		defer func() { <-p.lane.token }()
		if !currentLocked() {
			out = ServiceResponse{Outcome: "failed"}
			if sent {
				out.Outcome = "unknown"
			}
		}
		event.DurationMS = m.clock().Sub(event.Time).Milliseconds()
		event.Time = m.clock()
		event.Note += " " + out.Outcome
		switch out.Outcome {
		case "listed", "checked", "preview", "protected", "verified":
			event.Decision, event.ResultCode = domain.AuditDecisionAutoAllowed, domain.ResultOK
			if sent {
				event.Decision = domain.AuditDecisionApproved
			}
		case "unknown":
		default:
			event.Decision, event.ResultCode = domain.AuditDecisionFailed, domain.ResultError
		}
		if m.store.FinalizeAudit(event) != nil || !currentLocked() {
			out = ServiceResponse{Outcome: "failed"}
			if sent {
				out.Outcome = "unknown"
			}
			return
		}
		if currentLocked() {
			p.recordContact(m.clock())
		}
		if q.Action == "processes" && out.Outcome == "listed" {
			p.lane.processes = make(map[string]executor.Process)
			p.lane.processExpiry = m.clock().Add(5 * time.Minute)
			for i, proc := range out.Processes {
				if proc.Mutable() {
					ref := rand.Text()
					p.lane.processes[ref] = proc
					out.Processes[i].Ref = ref
				}
			}
		}
		if out.Outcome == "preview" {
			out.Token = rand.Text()
			p.lane.preview = servicePreview{q, out.Token, out.State, m.clock().Add(time.Minute), p.device.UpdatedAt}
		}
		if out.State != "" && out.Outcome != "unknown" {
			k := readingKey{action: domain.ActionServiceHealth, service: q.Name}
			delete(p.lane.cache, k)
			p.lane.last[k] = Observation{Action: k.action, Service: q.Name, ResultCode: domain.ResultOK, SampledAtUnixMS: m.clock().UnixMilli(), Data: map[string]any{"service": map[string]any{"name": q.Name, "state": out.State, "healthy": out.State == "active"}}}
		}
	}()
	d := p.device
	signer, e := m.signer(p.ctx, d)
	if e != nil {
		return out, nil
	}
	target := executor.Target{SSHStatus: &p.sshStatus, Address: d.Address, Port: d.Port, Username: d.Username, Expected: sshclient.HostKey{Algorithm: d.HostKeyAlgorithm, Fingerprint: d.HostKeyFingerprint}, Signer: signer, SSHProfile: d.SSHProfile, OSFamily: d.OSFamily, Protocol: domain.ProtocolSSH}
	m.mu.Lock()
	current := currentLocked() && m.store.AuditWritable()
	m.mu.Unlock()
	if !current {
		return out, nil
	}
	hooks := executor.Hooks{OnConn: func(c io.Closer) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if !currentLocked() || !m.clock().Before(prev.expires) || !m.store.AuditWritable() {
			p.running.cancel()
			_ = c.Close()
			return
		}
		p.running.conn = c
	}}
	switch q.Action {
	case "inventory":
		if data, e := m.exec.Inventory(p.ctx, target); e == nil {
			out.Inventory = data
			out.Outcome = "listed"
		}
		return out, nil
	case "logs":
		if logs, e := m.exec.SystemLogs(p.ctx, target); e == nil {
			out.Logs = logs
			out.Outcome = "listed"
		}
		return out, nil
	case "processes":
		if rows, e := m.exec.Processes(p.ctx, target); e == nil {
			out.Processes = rows
			out.Outcome = "listed"
		}
		return out, nil
	case "terminate":
		m.mu.Lock()
		proc := p.lane.processes[q.Name]
		sent = q.Confirm != ""
		if sent {
			delete(p.lane.processes, q.Name)
		}
		m.mu.Unlock()
		if !sent {
			hooks = executor.Hooks{}
		}
		out.Outcome = m.exec.CheckProcess(p.ctx, target, proc, sent, hooks)
		return out, nil
	case "list":
		rows, e := m.exec.ServiceInventory(p.ctx, target)
		if e == nil {
			out.Rows, out.Outcome = rows, "listed"
		}
		return out, nil
	}
	state, e := m.exec.ServiceState(p.ctx, target, q.Name)
	if e != nil {
		return out, nil
	}
	out.State = state
	if q.Action == "status" {
		out.Outcome = "checked"
		if !executor.ServiceMutableFor(d.OSFamily, q.Name) {
			out.Outcome = "protected"
		}
		return out, nil
	}
	if (q.Action == "start" && state != "inactive" && state != "failed") || (q.Action != "start" && state != "active") {
		out.Outcome = "changed"
		return out, nil
	}
	if q.Confirm == "" {
		out.Outcome = "preview"
		return out, nil
	}
	m.mu.Lock()
	current = currentLocked() && state == prev.state && m.clock().Before(prev.expires) && m.store.AuditWritable()
	if current {
		clear(p.lane.cache)
		for k := range p.lane.last {
			if k.action == domain.ActionServiceHealth && strings.TrimSuffix(k.service, ".service") == strings.TrimSuffix(q.Name, ".service") {
				delete(p.lane.last, k)
			}
		}
	}
	m.mu.Unlock()
	if !current {
		out.Outcome = "changed"
		return out, nil
	}
	sent = true
	out = ServiceResponse{Outcome: "unknown"}
	if m.exec.ChangeService(p.ctx, target, q.Name, q.Action, hooks) != nil {
		return out, nil
	}
	want := "active"
	if q.Action == "stop" {
		want = "inactive"
	}
	for i := 0; i < 3; i++ {
		if i > 0 {
			select {
			case <-p.ctx.Done():
				return out, nil
			case <-time.After(400 * time.Millisecond):
			}
		}
		observed, e := m.exec.ServiceState(p.ctx, target, q.Name)
		if e != nil {
			return out, nil
		}
		out.State = observed
		if observed == want {
			out.Outcome = "verified"
			return out, nil
		}
	}
	out.Outcome = "mismatch"
	return out, nil
}
