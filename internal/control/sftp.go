package control

import (
	"context"
	"crypto/rand"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/sshclient"
	"github.com/lba0zi/hometower/internal/transfer"
)

type fileTicket struct {
	token, version, rootID, proposalID string
	expires, updated                   time.Time
	stamp                              transfer.Stamp
}

func (m *Manager) beginFiles(ctx context.Context, id string, q transfer.Request, checking bool, proposal *fileProposal, desktop *PlatformRequest) (*plan, domain.AuditEvent, fileTicket, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var event domain.AuditEvent
	var ticket fileTicket
	proposalID := ""
	if proposal != nil {
		if !m.liveFileProposalLocked(proposal) || proposal.deviceID != id || proposal.request.RootID != q.RootID {
			return nil, event, ticket, ErrPolicyChanged
		}
		proposalID = proposal.ID
	}
	if !q.Valid() || desktop != nil && (proposal != nil || checking || !q.ValidDesktop()) {
		return nil, event, ticket, ErrInvalidInput
	}
	d, err := m.store.Device(id)
	if err != nil || !ownerTarget(d, desktop) || m.stop {
		return nil, event, ticket, ErrPolicyChanged
	}
	s, err := m.store.Inspection(id)
	version, vErr := m.store.PolicyVersion()
	if err != nil || vErr != nil || q.Version != s.Revision+":"+version {
		return nil, event, ticket, ErrPolicyChanged
	}
	if q.RootID != "" {
		root, ok := m.fileRoot(d, q.RootID)
		if !ok || q.Write() && !root.Writable {
			return nil, event, ticket, ErrPolicyChanged
		}
	}
	lane := m.laneLocked(d)
	select {
	case lane.token <- struct{}{}:
	default:
		return nil, event, ticket, ErrPolicyChanged
	}
	action := "sftp_" + q.Action
	if checking {
		action = "directory_check"
	}
	if q.Confirm != "" {
		ticket = lane.files
		if ticket.proposalID != proposalID || ticket.rootID != q.RootID || ticket.token != q.Confirm || ticket.version != q.Version || !d.UpdatedAt.Equal(ticket.updated) || !m.clock().Before(ticket.expires) {
			<-lane.token
			return nil, event, ticket, ErrPolicyChanged
		}
	} else if q.Write() {
		action = "sftp_preview"
	}
	lane.files = fileTicket{}
	event = domain.AuditEvent{ID: "aud-" + m.newID(), Time: m.clock(), DeviceCode: d.Code, ClientCode: "operator", Action: action, PolicyVersion: version, Decision: domain.AuditDecisionInterrupted, ResultCode: domain.ResultStatusUnknown, Note: q.Action}
	if proposal != nil {
		event.ClientCode = proposal.Client
		event.RequestID = proposal.ID
	}
	if err := m.record(event); err != nil {
		<-lane.token
		return nil, event, ticket, err
	}
	p := m.startLocked(ctx, &plan{device: d, owner: true, action: domain.Action(action), lane: lane, policy: version})
	p.running.inspectID = id
	return p, event, ticket, nil
}

// Files is for the local console only. No agent grant or bearer route can
// reach it. Do not place remote paths, error strings or file data in audit.
func (m *Manager) Files(ctx context.Context, id string, q transfer.Request) (out transfer.Result, err error) {
	return m.files(ctx, id, q, "", "", nil)
}

func (m *Manager) files(ctx context.Context, id string, q transfer.Request, checkPath, scopeKey string, proposal *fileProposal) (out transfer.Result, err error) {
	return m.runFiles(ctx, id, q, checkPath, scopeKey, proposal, nil)
}

// OwnerFiles is the local owner route. A desktop binding cannot select a
// directory grant or an Agent proposal.
func (m *Manager) OwnerFiles(ctx context.Context, id string, q transfer.Request, desktop *PlatformRequest) (transfer.Result, error) {
	return m.runFiles(ctx, id, q, "", "", nil, desktop)
}

func (m *Manager) runFiles(ctx context.Context, id string, q transfer.Request, checkPath, scopeKey string, proposal *fileProposal, desktop *PlatformRequest) (out transfer.Result, err error) {
	ctx, cancel := context.WithTimeout(ctx, 22*time.Second)
	defer cancel()
	p, event, ticket, err := m.beginFiles(ctx, id, q, checkPath != "", proposal, desktop)
	if err != nil {
		return out, err
	}
	defer m.finish(p)
	currentLocked := func() bool {
		return m.ownerCurrent(p, desktop, q.Version) && (proposal == nil || m.liveFileProposalLocked(proposal))
	}
	var stamp transfer.Stamp
	sent := false
	out.Outcome = "failed"
	defer func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		defer func() { <-p.lane.token }()
		discard := func() {
			out = transfer.Result{Outcome: "failed"}
			if sent {
				out.Outcome = "unknown"
			}
		}
		if !currentLocked() {
			discard()
		}
		event.DurationMS = m.clock().Sub(event.Time).Milliseconds()
		event.Time = m.clock()
		event.Note += " " + out.Outcome
		switch out.Outcome {
		case "ok", "preview":
			event.Decision, event.ResultCode = domain.AuditDecisionAutoAllowed, domain.ResultOK
			if sent {
				event.Decision = domain.AuditDecisionApproved
			}
		case "unknown":
		default:
			event.Decision, event.ResultCode = domain.AuditDecisionFailed, domain.ResultError
		}
		if m.store.FinalizeAudit(event) != nil {
			discard()
			return
		}
		if currentLocked() {
			p.recordContact(m.clock())
			if out.Outcome == "preview" {
				out.Token = rand.Text()
				p.lane.files = fileTicket{out.Token, q.Version, q.RootID, event.RequestID, m.clock().Add(time.Minute), p.device.UpdatedAt, stamp}
			}
		} else {
			discard()
		}
	}()
	d := p.device
	signer, e := m.signer(p.ctx, d)
	if e != nil {
		return out, nil
	}
	m.mu.Lock()
	scope, ok := m.fileRoot(d, q.RootID)
	current := ok && currentLocked() && m.store.AuditWritable() && (checkPath == "" || deviceScope(d) == scopeKey)
	m.mu.Unlock()
	if !current {
		return out, nil
	}
	conn, e := sshclient.Dial(p.ctx, sshclient.Config{Address: d.Address, Port: d.Port, Username: d.Username, Signer: signer, Timeout: m.exec.Timeout(), Expected: &sshclient.HostKey{Algorithm: d.HostKeyAlgorithm, Fingerprint: d.HostKeyFingerprint}})
	if e != nil {
		p.sshStatus = executor.DialStatus(e)
		return out, nil
	}
	defer conn.Close()
	m.attach(p.running, conn)
	stop := context.AfterFunc(p.ctx, func() { _ = conn.Close() })
	defer stop()
	if d.SSHProfile == domain.SSHProfileOpenWrt && !conn.IsDropbear() {
		return out, nil
	}
	p.sshStatus = domain.ReachabilityOnline
	client, e := conn.SFTP()
	if e != nil {
		out.Outcome = "unavailable"
		return out, nil
	}
	defer client.Close()
	if checkPath != "" {
		out.Outcome = "blocked"
		if transfer.CheckRoot(client, checkPath) {
			out.Outcome = "ok"
		}
		return out, nil
	}
	registered, e := m.store.RegisteredFiles(id)
	if e != nil {
		return out, nil
	}
	paths := make([]string, 0, len(registered))
	for _, f := range registered {
		paths = append(paths, f.Path)
	}
	allow := func(candidate transfer.Stamp) bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		if !currentLocked() || !m.store.AuditWritable() {
			return false
		}
		if q.Confirm == "" {
			stamp = candidate
			return true
		}
		if candidate != ticket.stamp || !m.clock().Before(ticket.expires) {
			return false
		}
		sent = true
		return true
	}
	key := func(create bool) ([]byte, error) { return m.backupKey(p.ctx, id, create) }
	if desktop != nil {
		if len(paths) != 0 {
			return transfer.Result{Outcome: "blocked"}, nil
		}
		return transfer.RunDesktop(p.ctx, client, q, allow, key), nil
	}
	return transfer.RunAt(p.ctx, client, q, paths, allow, scope, key), nil
}
