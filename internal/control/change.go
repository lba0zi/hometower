package control

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"path"
	"strings"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/sshclient"
)

var ErrChangeUncertain = errors.New("file change outcome unknown")

func pilotFile(f domain.RegisteredFile) bool {
	name := path.Base(f.Path)
	return f.AllowChange && path.Base(path.Dir(f.Path)) == "hometower-pilot" && !strings.HasPrefix(name, ".") && (strings.HasSuffix(name, ".json") || strings.HasSuffix(name, ".txt"))
}

// The confirmation identifies an immutable snapshot. A changed endpoint,
// registration or approval field invalidates the entire request.
func binding(c domain.ChangeRequest, d domain.OnboardDevice, f domain.RegisteredFile) string {
	b, _ := json.Marshal([]any{c.RequestID, c.Kind, c.RestoreOf, c.ClientID, c.ClientCode, c.RequesterKind, c.DeviceID, c.FileRef, c.BaseSHA256, c.NewSHA256, c.PolicyVersion, c.ExpiresAt, d.Address, d.Port, d.Username, d.HostKeyFingerprint, d.KeyRef, f})
	return domain.ContentSHA256(string(b))
}

func changeData(c domain.ChangeRequest) map[string]any {
	return map[string]any{
		"requestId":        c.RequestID,
		"status":           c.Status,
		"resultCode":       c.ResultCode,
		"expiresAt":        c.ExpiresAt,
		"readBackVerified": c.ReadBackVerified,
		"serviceEffect":    c.ServiceEffect,
	}
}

func (m *Manager) saveChange(c *domain.ChangeRequest, status string, code domain.ResultCode, decision domain.AuditDecision) error {
	c.Status = status
	c.ResultCode = string(code)
	c.UpdatedAt = m.clock()
	return m.store.SaveChangeWithAudit(*c, domain.AuditEvent{
		ID:            "aud-" + m.newID(),
		Time:          c.UpdatedAt,
		Action:        "config_" + c.Kind,
		ClientCode:    c.ClientCode,
		DeviceCode:    c.DeviceCode,
		RequestID:     c.RequestID,
		PolicyVersion: c.PolicyVersion,
		Decision:      decision,
		ResultCode:    code,
		Note:          "File change: " + status + " (" + c.FileRef + ")",
	})
}

func (m *Manager) cancelPendingChanges() error {
	rows, err := m.store.ChangeRequests()
	if err != nil {
		return err
	}
	for _, c := range rows {
		if c.Status == "pending_approval" {
			if err := m.saveChange(&c, "canceled", domain.ResultDeniedEmergencyStop, domain.AuditDecisionBlocked); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *Manager) recoverChanges() error {
	rows, err := m.store.ChangeRequests()
	if err != nil {
		return err
	}
	for _, c := range rows {
		switch c.Status {
		case "applying":
			err = m.saveChange(&c, "status_unknown", domain.ResultStatusUnknown, domain.AuditDecisionInterrupted)
		case "pending_approval":
			err = m.saveChange(&c, "canceled", domain.ResultDeniedPolicyChanged, domain.AuditDecisionBlocked)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) authorized(c domain.ChangeRequest) (domain.OnboardDevice, domain.RegisteredFile, bool) {
	d, e := m.store.Device(c.DeviceID)
	f, fe := m.store.RegisteredFile(c.DeviceID, c.FileRef)
	ok := e == nil && fe == nil && !m.stop && m.clock().Before(c.ExpiresAt) && c.PolicyVersion != "m2-local-unknown" && m.policyVersion() == c.PolicyVersion && d.Adoption.Executable() && !d.Paused && fileCapable(d) && pilotFile(f) && binding(c, d, f) == c.Binding
	if c.ClientID != "" {
		client, ce := m.store.Client(c.ClientID)
		grant, ge := m.store.Grant(c.ClientID, c.DeviceID)
		ok = ok && ce == nil && ge == nil && !client.Paused && !client.Revoked && client.Code == c.ClientCode && !grant.Revoked && grant.Allows(domain.ActionConfigUpdate)
	}
	return d, f, ok
}

func (m *Manager) refreshChange(c *domain.ChangeRequest) {
	if c.Status != "pending_approval" {
		return
	}
	if !m.clock().Before(c.ExpiresAt) {
		_ = m.saveChange(c, "expired", domain.ResultDeniedApprovalExpired, domain.AuditDecisionDenied)
	} else if _, _, ok := m.authorized(*c); !ok {
		_ = m.saveChange(c, "canceled", domain.ResultDeniedPolicyChanged, domain.AuditDecisionBlocked)
	}
}

func (m *Manager) stage(p *plan, base sshclient.FileSnapshot, restore string) (domain.ChangeRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := p.file
	now := m.clock()
	c := domain.ChangeRequest{
		RequestID:     "chg-" + m.newID(),
		DeviceID:      p.device.ID,
		DeviceCode:    p.device.Code,
		FileRef:       f.Ref,
		FileLabel:     f.Label,
		RequesterKind: "client",
		ClientID:      p.client.ID,
		ClientCode:    p.client.Code,
		BaseSHA256:    base.SHA256,
		BaseSize:      base.Size,
		NewSHA256:     domain.ContentSHA256(p.content),
		NewSize:       int64(len(p.content)),
		PolicyVersion: p.policy,
		CreatedAt:     now,
		ExpiresAt:     now.Add(m.ttl),
		Kind:          "update",
		ServiceEffect: "unverified",
	}
	if c.ClientID == "" {
		c.RequesterKind = "operator"
		c.ClientCode = "operator"
	}
	if restore != "" {
		c.Kind = "restore"
		c.RestoreOf = restore
	}
	c.Binding = binding(c, p.device, f)
	if _, _, ok := m.authorized(c); !ok || p.ctx.Err() != nil || c.NewSHA256 == base.SHA256 || domain.ValidateConfigContent(string(base.Content)) != nil || domain.ValidateConfigContent(p.content) != nil || strings.HasSuffix(f.Path, ".json") && (!json.Valid([]byte(p.content)) || !json.Valid(base.Content)) {
		return c, ErrInvalidInput
	}
	rows, err := m.store.ChangeRequests()
	if err != nil {
		return c, err
	}
	for _, old := range rows {
		if old.FileRef != f.Ref {
			continue
		}
		m.refreshChange(&old)
		if old.Status == "applying" || old.Status == "pending_approval" && old.ClientID == c.ClientID {
			return c, ErrInvalidInput
		}
	}
	if err = m.store.SaveBlob(c.RequestID+"-base", base.Content); err != nil {
		return c, err
	}
	if err = m.store.SaveBlob(c.RequestID+"-new", []byte(p.content)); err == nil {
		err = m.saveChange(&c, "pending_approval", domain.ResultApprovalPending, domain.AuditDecisionApprovalPending)
	}
	if err != nil {
		_ = m.store.DeleteBlob(c.RequestID + "-base")
		_ = m.store.DeleteBlob(c.RequestID + "-new")
	}
	return c, err
}

func (m *Manager) Preview(ctx context.Context, device, ref, content, baseSHA, restore string) (domain.ChangeRequest, error) {
	var empty domain.ChangeRequest
	if restore != "" {
		old, err := m.store.ChangeRequest(restore)
		if err != nil || old.Status != "applied" || !old.ReadBackVerified {
			return empty, ErrInvalidInput
		}
		data, err := m.store.ReadBlob(old.RequestID + "-base")
		if err != nil || domain.ContentSHA256(string(data)) != old.BaseSHA256 {
			return empty, ErrInvalidInput
		}
		device, ref, content, baseSHA = old.DeviceID, old.FileRef, string(data), old.NewSHA256
	}
	policy := m.policyVersion()
	d, err := m.store.Device(device)
	if err != nil {
		return empty, ErrInvalidInput
	}
	f, s, err := m.ReadRegisteredFileAsOperator(ctx, device, ref, false)
	if err != nil || s.SHA256 != baseSHA {
		return empty, ErrInvalidInput
	}
	return m.stage(&plan{device: d, file: f, content: content, policy: policy, ctx: ctx}, s, restore)
}

type ChangeView struct {
	domain.ChangeRequest
	Before string `json:"before"`
	After  string `json:"after"`
}

func (m *Manager) bodies(c domain.ChangeRequest) (string, string, bool) {
	a, e := m.store.ReadBlob(c.RequestID + "-base")
	b, f := m.store.ReadBlob(c.RequestID + "-new")
	return string(a), string(b), e == nil && f == nil && domain.ContentSHA256(string(a)) == c.BaseSHA256 && domain.ContentSHA256(string(b)) == c.NewSHA256
}

func (m *Manager) Changes() ([]ChangeView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rows, err := m.store.ChangeRequests()
	views := []ChangeView{}
	for _, c := range rows {
		m.refreshChange(&c)
		v := ChangeView{ChangeRequest: c}
		if c.Status == "pending_approval" {
			var ok bool
			v.Before, v.After, ok = m.bodies(c)
			if !ok {
				v.Before, v.After = "", ""
				v.Status = "failed"
			}
		}
		views = append(views, v)
	}
	return views, err
}

func (m *Manager) DecideChange(ctx context.Context, id, decision string) (domain.ChangeRequest, error) {
	if decision == "restore" {
		return m.Preview(ctx, "", "", "", "", id)
	}
	m.mu.Lock()
	c, err := m.store.ChangeRequest(id)
	if err != nil || c.Status != "pending_approval" {
		m.mu.Unlock()
		return c, ErrInvalidInput
	}
	if decision == "deny" {
		err = m.saveChange(&c, "denied", domain.ResultDeniedApprovalDenied, domain.AuditDecisionDenied)
		m.mu.Unlock()
		return c, err
	}
	m.refreshChange(&c)
	d, f, ok := m.authorized(c)
	_, content, intact := m.bodies(c)
	if decision != "approve" || !ok || !intact || c.Status != "pending_approval" {
		m.mu.Unlock()
		return c, ErrInvalidInput
	}
	// Commit approval consumption and audit before dialing. No replay after
	// interruption, even if the final result cannot be persisted.
	if err = m.saveChange(&c, "applying", domain.ResultApprovalPending, domain.AuditDecisionApproved); err != nil {
		m.mu.Unlock()
		return c, err
	}
	p := m.startLocked(ctx, &plan{device: d, file: f, action: domain.ActionConfigUpdate})
	p.running.activity.ClientID = c.ClientID
	if c.Kind == "restore" {
		p.running.activity.Action = "config_restore"
	}
	m.mu.Unlock()
	defer m.finish(p)
	signer, err := m.signer(p.ctx, d)
	status, code, verdict := "failed", domain.ResultDeniedKeyring, domain.AuditDecisionFailed
	if err == nil {
		target := executor.Target{
			Address:  d.Address,
			Port:     d.Port,
			Username: d.Username,
			OSFamily: d.OSFamily,
			Protocol: deviceProtocolOf(d),
			Expected: sshclient.HostKey{Algorithm: d.HostKeyAlgorithm,
				Fingerprint: d.HostKeyFingerprint,
			},
			Signer: signer,
		}
		hooks := executor.Hooks{OnConn: func(conn io.Closer) { m.attach(p.running, conn) }}
		snapshot, err := m.exec.ApplyRegisteredFile(p.ctx, target, f, c.BaseSHA256, []byte(content), hooks, func() bool {
			m.mu.Lock()
			defer m.mu.Unlock()
			_, _, valid := m.authorized(c)
			_, _, intact := m.bodies(c)
			return valid && intact && m.store.AuditWritable() && p.ctx.Err() == nil
		})
		switch {
		case err == nil && snapshot.SHA256 == c.NewSHA256 && p.ctx.Err() == nil:
			status, code, verdict = "applied", domain.ResultOK, domain.AuditDecisionApproved
			c.FileWritten = true
			c.ReadBackVerified = true
			c.AppliedAt = m.clock()
		case errors.Is(err, sshclient.ErrFileConflict):
			status, code = "conflict", domain.ResultChangeConflict
		case errors.Is(err, sshclient.ErrFileWriteInvalid):
			code = domain.ResultDeniedChangeNotAllowed
		default:
			status, code, verdict = "status_unknown", domain.ResultStatusUnknown, domain.AuditDecisionInterrupted
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dropInspectionsLocked(d.ID)
	if err = m.saveChange(&c, status, code, verdict); err != nil {
		// Keep the consumed state even when audit finalization fails. Any
		// later lookup must report uncertainty instead of suggesting a retry.
		_ = m.store.MarkChangeUnknown(c.RequestID)
		c.Status = "status_unknown"
		c.ResultCode = string(domain.ResultStatusUnknown)
		c.ReadBackVerified = false
		c.FileWritten = false
		return c, ErrChangeUncertain
	}
	return c, nil
}
