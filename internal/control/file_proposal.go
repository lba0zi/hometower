package control

import (
	"context"
	"crypto/rand"
	"path"
	"strings"
	"time"

	"github.com/lba0zi/hometower/internal/audit"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/transfer"
)

// FileProposalSummary is only accessible in the local console. Proposals,
// drafts and review tickets are never persisted, even for pending requests.
type FileProposalSummary struct {
	ID        string        `json:"id"`
	Client    string        `json:"client"`
	Device    string        `json:"device"`
	Operation domain.Action `json:"operation"`
	Target    string        `json:"target"`
	Expires   time.Time     `json:"expires"`
}
type fileProposal struct {
	FileProposalSummary
	clientID, deviceID, policy, grant, scope string
	status, token                            string
	request                                  transfer.Request
}

func (m *Manager) liveFileProposalLocked(p *fileProposal) bool {
	if p == nil || m.stop || m.fileInbox[p.ID] != p || !m.clock().Before(p.Expires) {
		return false
	}
	v, e := m.store.PolicyVersion()
	if e != nil || v != p.policy {
		return false
	}
	d, e := m.store.Device(p.deviceID)
	if e != nil || !serviceAllowed(d) || deviceScope(d) != p.scope {
		return false
	}
	c, e := m.store.Client(p.clientID)
	if e != nil || c.Revoked || c.Paused || c.Code != p.Client {
		return false
	}
	g, e := m.store.Grant(p.clientID, p.deviceID)
	if e != nil || !g.Allows(p.Operation) || g.PolicyVersion != p.grant {
		return false
	}
	r, ok := g.Rule(p.Operation, "")
	if !ok || r.Mode != domain.AccessAsk || !r.ExpiresAt.IsZero() || r.RootID == "" || r.RootID != p.request.RootID {
		return false
	}
	root, ok := m.fileRoot(d, r.RootID)
	return ok && root.Writable && path.Join(root.Path, p.request.Name) == p.Target
}

func (m *Manager) pendingFilesLocked() []FileProposalSummary {
	rows := []FileProposalSummary{}
	for id, p := range m.fileInbox {
		if !m.clock().Before(p.Expires) {
			delete(m.fileInbox, id)
			continue
		}
		if p.status != "pending_approval" {
			continue
		}
		if !m.liveFileProposalLocked(p) {
			delete(m.fileInbox, id)
			continue
		}
		rows = append(rows, p.FileProposalSummary)
	}
	return rows
}

func (m *Manager) FileProposals() []FileProposalSummary {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pendingFilesLocked()
}

func fileReceipt(p *fileProposal, res domain.CallResult) (domain.CallResult, string, *plan) {
	res.OK = true
	res.Decision = domain.AuditDecisionAutoAllowed
	res.ResultCode = domain.ResultOK
	res.RequestID = p.ID
	res.Data = map[string]any{"requestId": p.ID, "status": p.status, "expiresAt": p.Expires.Format(time.RFC3339)}
	return res, p.Device, nil
}
func (m *Manager) fileStatusLocked(c domain.Client, id string, res domain.CallResult) (domain.CallResult, string, *plan) {
	p := m.fileInbox[id]
	if p == nil || p.clientID != c.ID || !m.liveFileProposalLocked(p) {
		res.Decision = domain.AuditDecisionDenied
		res.ResultCode = domain.ResultChangeNotFound
		res.Message = "No matching file proposal."
		return res, "", nil
	}
	return fileReceipt(p, res)
}

// No connection or file read occurs on submission. The caller supplies a
// single basename, never a directory, target path, version or confirmation.
func (m *Manager) proposeFileLocked(c domain.Client, d domain.OnboardDevice, g domain.AgentGrant, a domain.Action, args map[string]any, res domain.CallResult) (domain.CallResult, string, *plan) {
	deny := func(code domain.ResultCode) (domain.CallResult, string, *plan) {
		res.Decision = domain.AuditDecisionDenied
		res.ResultCode = code
		res.Message = "File proposal refused."
		return res, d.Code, nil
	}
	r, ok := g.Rule(a, "")
	if !ok || r.RootID == "" || r.Mode != domain.AccessAsk || !r.ExpiresAt.IsZero() || !serviceAllowed(d) {
		return deny(domain.ResultDeniedNotAuthorized)
	}
	root, ok := m.fileRoot(d, r.RootID)
	if !ok || !root.Writable {
		return deny(domain.ResultDeniedNotAuthorized)
	}
	name, _ := args["name"].(string)
	if !audit.SafeDirectoryName(name) || len(name) > 150 || name != strings.TrimSpace(name) {
		return deny(domain.ResultInvalidArgs)
	}
	q := transfer.Request{RootID: r.RootID, Name: name, Action: strings.TrimPrefix(string(a), "file_")}
	if a == domain.ActionFileUpload {
		body, ok := args["content"].(string)
		if !ok || domain.ValidateConfigContent(body) != nil {
			return deny(domain.ResultInvalidArgs)
		}
		q.Data = []byte(body)
	}
	if a != domain.ActionFileRestore && !q.Valid() {
		return deny(domain.ResultInvalidArgs)
	}
	m.pendingFilesLocked()
	n := 0
	for _, other := range m.fileInbox {
		if other.clientID != c.ID {
			continue
		}
		n++
		if other.deviceID == d.ID && other.request.RootID == r.RootID && other.request.Name == name && (other.status == "pending_approval" || other.status == "reviewing" || other.status == "executing") {
			return deny(domain.ResultDeniedChangeNotAllowed)
		}
	}
	if n >= 16 || len(m.fileInbox) >= 128 {
		return deny(domain.ResultDeniedChangeNotAllowed)
	}
	v, e := m.store.PolicyVersion()
	if e != nil {
		return deny(domain.ResultDeniedPolicyChanged)
	}
	if m.fileInbox == nil {
		m.fileInbox = map[string]*fileProposal{}
	}
	p := &fileProposal{FileProposalSummary: FileProposalSummary{ID: "sftp-" + rand.Text(), Client: c.Code, Device: d.Code, Operation: a, Target: path.Join(root.Path, name), Expires: m.clock().Add(10 * time.Minute)}, clientID: c.ID, deviceID: d.ID, policy: v, grant: g.PolicyVersion, scope: deviceScope(d), status: "pending_approval", request: q}
	m.fileInbox[p.ID] = p
	return fileReceipt(p, res)
}

type FileDecision struct {
	ID     string `json:"id"`
	Action string `json:"action"`
	Token  string `json:"token"`
}
type FileReview struct {
	Status     string `json:"status"`
	Token      string `json:"token,omitempty"`
	Before     string `json:"before"`
	After      string `json:"after"`
	Existing   bool   `json:"existing"`
	BackupTime int64  `json:"backupTime,omitempty"`
}

// DecideFile is exclusively called by the local owner. Consume the review
// ticket under the control lock before any network I/O. A concurrent
// confirmation cannot race the first, even when the SFTP call times out.
func (m *Manager) DecideFile(ctx context.Context, in FileDecision) (FileReview, error) {
	m.mu.Lock()
	p := m.fileInbox[in.ID]
	if !m.liveFileProposalLocked(p) || p.status != "pending_approval" || !m.store.AuditWritable() {
		m.mu.Unlock()
		return FileReview{}, ErrPolicyChanged
	}
	q := p.request
	switch in.Action {
	case "deny":
		err := m.record(domain.AuditEvent{Action: "file_proposal_deny", ClientCode: p.Client, DeviceCode: p.Device, RequestID: p.ID, Decision: domain.AuditDecisionDenied, ResultCode: domain.ResultOK})
		if err == nil {
			p.status = "denied"
			p.token = ""
			p.request.Data = nil
		}
		m.mu.Unlock()
		return FileReview{Status: "denied"}, err
	case "preview":
		settings, e := m.store.Inspection(p.deviceID)
		if e != nil || in.Token != "" {
			m.mu.Unlock()
			return FileReview{}, ErrPolicyChanged
		}
		q.Version = settings.Revision + ":" + p.policy
		p.status = "reviewing"
	case "confirm":
		if p.token == "" || p.token != in.Token {
			m.mu.Unlock()
			return FileReview{}, ErrPolicyChanged
		}
		q.Confirm = in.Token
		p.status = "executing"
	default:
		m.mu.Unlock()
		return FileReview{}, ErrInvalidInput
	}
	p.token = ""
	m.mu.Unlock()

	preview := in.Action == "preview"
	var review FileReview
	var result transfer.Result
	var err error
	if preview && p.Operation == domain.ActionFileRestore {
		q.Backup = ""
		result, err = m.files(ctx, p.deviceID, transfer.Request{Action: "versions", Version: q.Version, RootID: q.RootID}, "", "", p)
		if err == nil && result.Outcome == "ok" {
			for _, v := range result.Versions {
				if v.Name == q.Name && v.Source != "" {
					q.Backup = v.ID
					review.BackupTime = v.Time
					break
				}
			}
		}
	}
	if err == nil && q.Valid() {
		result, err = m.files(ctx, p.deviceID, q, "", "", p)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.liveFileProposalLocked(p) {
		if preview {
			return FileReview{}, ErrPolicyChanged
		}
		return FileReview{Status: "unknown"}, nil
	}
	if preview {
		p.status = "pending_approval"
		if err != nil || result.Outcome != "preview" || result.Token == "" {
			return FileReview{}, ErrPolicyChanged
		}
		if q.Action == "upload" {
			result.ReviewAfter = q.Data
		}
		if domain.ValidateConfigContent(string(result.ReviewBefore)) != nil || domain.ValidateConfigContent(string(result.ReviewAfter)) != nil {
			return FileReview{}, ErrInvalidInput
		}
		review.Status = "preview"
		review.Token = result.Token
		review.Before = string(result.ReviewBefore)
		review.After = string(result.ReviewAfter)
		review.Existing = result.Before != nil
		p.request = q
		p.token = result.Token
		return review, nil
	}
	p.request.Data = nil
	p.status = "failed"
	if err == nil && result.Outcome == "ok" {
		p.status = "completed"
	} else if result.Outcome == "unknown" {
		p.status = "unknown"
	}
	return FileReview{Status: p.status}, nil
}
