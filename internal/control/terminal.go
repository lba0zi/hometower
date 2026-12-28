package control

import (
	"context"
	"crypto/rand"
	"io"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/sshclient"
)

type TerminalRequest struct {
	Action  string `json:"action"`
	Version string `json:"version"`
	Token   string `json:"token"`
	Cols    int    `json:"cols"`
	Rows    int    `json:"rows"`
	Data    []byte `json:"data"`
}
type TerminalFrame struct {
	Line  bool   `json:"line,omitempty"`
	State string `json:"state"`
	Token string `json:"token,omitempty"`
	Data  []byte `json:"data,omitempty"`
}
type terminalTicket struct {
	token, version string
	endpoint       endpoint
	expires        time.Time
}
type terminalSession struct {
	p      *plan
	token  string
	input  chan TerminalRequest
	output chan []byte
}

func (q TerminalRequest) sizeOK() bool {
	return q.Cols >= 2 && q.Cols <= 500 && q.Rows >= 1 && q.Rows <= 200
}

// TerminalPreview never dials. Only one outstanding local confirmation per device.
func (m *Manager) TerminalPreview(id, version string) (TerminalFrame, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, e := m.store.Device(id)
	s, e2 := m.store.Inspection(id)
	policy, e3 := m.store.PolicyVersion()
	if e != nil || e2 != nil || e3 != nil || !serviceAllowed(d) || m.stop || version != s.Revision+":"+policy || !m.store.AuditWritable() {
		return TerminalFrame{}, ErrPolicyChanged
	}
	l := m.laneLocked(d)
	if l.terminal != nil {
		return TerminalFrame{}, ErrPolicyChanged
	}
	l.terminalTicket = terminalTicket{rand.Text(), version, bindingOf(d), m.clock().Add(time.Minute)}
	return TerminalFrame{State: "preview", Token: l.terminalTicket.token}, nil
}

func (m *Manager) beginTerminal(ctx context.Context, id string, q TerminalRequest) (*terminalSession, domain.AuditEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var ev domain.AuditEvent
	l := m.inspections[id]
	if l == nil || l.terminal != nil || q.Token == "" || q.Token != l.terminalTicket.token {
		return nil, ev, ErrPolicyChanged
	}
	t := l.terminalTicket
	l.terminalTicket = terminalTicket{}
	d, e := m.store.Device(id)
	s, e2 := m.store.Inspection(id)
	policy, e3 := m.store.PolicyVersion()
	if e != nil || e2 != nil || e3 != nil || !serviceAllowed(d) || m.stop || q.Version != t.version || q.Version != s.Revision+":"+policy || bindingOf(d) != t.endpoint || !m.clock().Before(t.expires) || !q.sizeOK() || len(q.Data) != 0 {
		return nil, ev, ErrPolicyChanged
	}
	ev = domain.AuditEvent{ID: "aud-" + m.newID(), Time: m.clock(), DeviceCode: d.Code, ClientCode: "operator", Action: "ssh_terminal", PolicyVersion: policy, Decision: domain.AuditDecisionInterrupted, ResultCode: domain.ResultStatusUnknown}
	if e = m.record(ev); e != nil {
		return nil, ev, e
	}
	p := m.startLocked(ctx, &plan{device: d, owner: true, action: "ssh_terminal", lane: l, policy: policy})
	p.running.inspectID = id
	ts := &terminalSession{p, rand.Text(), make(chan TerminalRequest, 8), make(chan []byte, 8)}
	l.terminal = ts
	return ts, ev, nil
}

func (m *Manager) TerminalInput(id string, q TerminalRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.inspections[id]
	if l == nil || l.terminal == nil || l.terminal.token != q.Token {
		return ErrPolicyChanged
	}
	ts := l.terminal
	if q.Action == "close" {
		ts.p.running.cancel()
		return nil
	}
	if ts.p.ctx.Err() != nil || m.stop {
		ts.p.running.cancel()
		return ErrPolicyChanged
	}
	if !(q.Action == "input" && len(q.Data) > 0 && len(q.Data) <= 8192 || q.Action == "resize" && q.sizeOK() && len(q.Data) == 0) {
		return ErrInvalidInput
	}
	select {
	case ts.input <- q:
		return nil
	default:
		ts.p.running.cancel()
		return ErrPolicyChanged
	}
}

func (ts *terminalSession) Write(b []byte) (int, error) {
	select {
	case ts.output <- append([]byte(nil), b...):
		return len(b), nil
	case <-ts.p.ctx.Done():
		return 0, io.ErrClosedPipe
	}
}
func (m *Manager) terminalValid(p *plan) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.serviceCurrent(p) && m.store.AuditWritable()
}

// Terminal lives exactly as long as the streaming POST. Never persist I/O.
func (m *Manager) Terminal(ctx context.Context, id string, q TerminalRequest, send func(TerminalFrame) error) (state string) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	ts, ev, e := m.beginTerminal(ctx, id, q)
	if e != nil {
		return "denied"
	}
	p := ts.p
	defer m.finish(p)
	defer func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		p.lane.terminal = nil
		ev.DurationMS = m.clock().Sub(ev.Time).Milliseconds()
		ev.Note = state
		ev.Decision, ev.ResultCode = domain.AuditDecisionApproved, domain.ResultOK
		if state == "failed" {
			ev.Decision, ev.ResultCode = domain.AuditDecisionFailed, domain.ResultError
		}
		if m.store.FinalizeAudit(ev) != nil {
			state = "failed"
		}
	}()
	setup, stopSetup := context.WithTimeout(p.ctx, 15*time.Second)
	defer stopSetup()
	d := p.device
	signer, e := m.signer(setup, d)
	if e != nil || !m.terminalValid(p) {
		return "failed"
	}
	conn, e := sshclient.Dial(setup, sshclient.Config{Address: d.Address, Port: d.Port, Username: d.Username, Signer: signer, Timeout: m.exec.Timeout(), Expected: &sshclient.HostKey{Algorithm: d.HostKeyAlgorithm, Fingerprint: d.HostKeyFingerprint}})
	if e != nil {
		return "failed"
	}
	defer conn.Close()
	m.attach(p.running, conn)
	stop := context.AfterFunc(p.ctx, func() { _ = conn.Close() })
	defer stop()
	guard := context.AfterFunc(setup, func() { _ = conn.Close() })
	defer guard()
	if !m.terminalValid(p) || d.SSHProfile == domain.SSHProfileOpenWrt && !conn.IsDropbear() {
		return "failed"
	}
	shell, e := conn.OpenPTY(q.Cols, q.Rows, ts)
	if e != nil || !guard() || !m.terminalValid(p) {
		return "failed"
	}
	stopSetup()
	if send(TerminalFrame{State: "ready", Token: ts.token, Line: shell.LineMode}) != nil {
		return "closed"
	}
	done := make(chan error, 1)
	go func() { done <- shell.Wait(); close(ts.output) }()
	tick := time.NewTicker(3 * time.Second)
	defer tick.Stop()
	idle := time.NewTimer(5 * time.Minute)
	defer idle.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return "closed"
		case <-idle.C:
			return "idle"
		case <-tick.C:
			if !m.terminalValid(p) || send(TerminalFrame{State: "ping"}) != nil {
				return "closed"
			}
		case data, ok := <-ts.output:
			if !ok {
				if <-done != nil {
					return "failed"
				}
				return "closed"
			}
			if p.ctx.Err() != nil || send(TerminalFrame{State: "output", Data: data}) != nil {
				return "closed"
			}
		case input := <-ts.input:
			if !m.terminalValid(p) {
				return "closed"
			}
			timeout := time.AfterFunc(8*time.Second, p.running.cancel)
			if input.Action == "input" {
				idle.Reset(5 * time.Minute)
				_, e = shell.Input.Write(input.Data)
			} else {
				e = shell.Resize(input.Cols, input.Rows)
			}
			timeout.Stop()
			if e != nil {
				return "failed"
			}
		}
	}
}
