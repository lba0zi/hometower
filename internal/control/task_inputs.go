package control

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/json"
	"slices"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
)

const (
	planCommand = "scheduled_command"
	planBackup  = "configuration_snapshot"
)

func (p TaskPlan) special() bool { return p.Operation == planCommand || p.Operation == planBackup }

// No free-form text, shell options, paths or operands from the browser or
// plan are executable. Reuse the owner's exact registration after checking
// both its revision and its membership in the fixed catalog.
func scheduledReadOnly(text string) bool {
	switch text {
	case "/usr/bin/uptime", "/usr/bin/uname -a", "/usr/bin/df -h", "/usr/bin/free -m":
		return true
	}
	return false
}
func (p TaskPlan) input(m *Manager, d domain.OnboardDevice) (*plan, string) {
	if !serviceAllowed(d) || len(p.Order) != 1 || p.Order[0] != d.ID {
		return nil, ""
	}
	switch p.Operation {
	case planCommand:
		c, ok := m.lookupCommand(d, p.Ref)
		if !ok || !scheduledReadOnly(c.Text) {
			return nil, ""
		}
		return &plan{device: d, owner: true, scheduled: true, action: domain.ActionCommandRun, command: c}, domain.ContentSHA256(c.binding(d))
	case planBackup:
		f, e := m.store.RegisteredFile(d.ID, p.Ref)
		if e != nil || !validFileRef(f.Ref) || f.DeviceID != d.ID {
			return nil, ""
		}
		b, _ := json.Marshal(f)
		return &plan{device: d, owner: true, scheduled: true, action: domain.ActionFileRead, file: f}, domain.ContentSHA256(string(b))
	}
	return nil, ""
}

func (p *TaskPlan) authorizeInput(m *Manager, r TaskRequest) error {
	if len(p.Order) != 1 || p.Parallel != 1 {
		return ErrInvalidInput
	}
	d, err := m.store.Device(p.Order[0])
	if err != nil || r.Confirm != d.Code+" "+p.Ref {
		return ErrInvalidInput
	}
	input, pin := p.input(m, d)
	if input == nil || p.Operation == planCommand && (r.Registration != input.command.Revision || r.Exact != input.command.Text) {
		return ErrPolicyChanged
	}
	p.Pin = pin
	return nil
}

func (p TaskPlan) currentInputLocked(m *Manager, ctx context.Context) (*plan, error) {
	if m.stop || ctx.Err() != nil || m.tasks.closing || !m.store.AuditWritable() {
		return nil, ErrPolicyChanged
	}
	d, e := m.store.Device(p.Order[0])
	s, f := m.store.Inspection(p.Order[0])
	if e != nil || f != nil || !p.matches(m, d, s) || m.planHeldLocked(s, nil) {
		return nil, ErrPolicyChanged
	}
	out, pin := p.input(m, d)
	if out == nil || pin != p.Pin {
		return nil, ErrPolicyChanged
	}
	out.policy = m.policyVersion()
	return out, nil
}

func (p TaskPlan) associated() []byte {
	b, _ := json.Marshal([]string{p.ID, p.Order[0], p.Bindings[p.Order[0]], p.Ref, p.Pin, p.Latest})
	return b
}

func (m *Manager) planCipher(ctx context.Context, id string, create bool) (cipher.AEAD, error) {
	// Called with the device lane reserved. Separate the snapshot key from
	// the SFTP version store with a purpose-specific derivation.
	master, e := m.backupKey(ctx, id, create)
	if e != nil {
		return nil, e
	}
	defer clear(master)
	key, e := hkdf.Key(sha256.New, master, nil, "HomeTower local configuration snapshot v1", 32)
	if e != nil {
		return nil, e
	}
	defer clear(key)
	block, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func (m *Manager) runInput(parent context.Context, p TaskPlan, job string) (domain.ResultCode, error) {
	ctx, cancel := context.WithTimeout(parent, 24*time.Second)
	defer cancel()
	m.mu.Lock()
	input, err := p.currentInputLocked(m, ctx)
	if err != nil {
		m.mu.Unlock()
		return domain.ResultDeniedPolicyChanged, err
	}
	lane := m.laneLocked(input.device)
	select {
	case lane.token <- struct{}{}:
	default:
		m.mu.Unlock()
		return domain.ResultDeniedPolicyChanged, ErrPolicyChanged
	}
	defer func() { <-lane.token }()
	input = m.startLocked(ctx, input)
	input.running.inspectID = input.device.ID
	result := m.dispatchLocked(domain.CallResult{Action: input.action, RequestID: job, Client: "operator"}, input.device.Code, input, time.Now(), m.clock())
	if !result.AuditWritten {
		return domain.ResultAuditUnavailable, ErrAuditUnavailable
	}
	if !result.OK {
		return result.ResultCode, ErrPolicyChanged
	}
	if p.Operation == planCommand {
		return "", nil
	}
	content, ok := result.Data["content"].(string)
	if !ok || len(content) > domain.MaxRegisteredFileBytes {
		return domain.ResultError, ErrInvalidInput
	}
	box, e := m.planCipher(ctx, input.device.ID, p.Latest == "")
	if e != nil {
		return domain.ResultDeniedKeyring, e
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, e := p.currentInputLocked(m, ctx); e != nil {
		return domain.ResultDeniedPolicyChanged, e
	}
	next := slices.Clone(m.tasks.plans)
	for i, row := range next {
		if row.ID == p.ID && row.Revision == p.Revision {
			row.Revision = m.newID()
			row.Latest = m.clock().UTC().Format(time.RFC3339Nano)
			row.Sealed = box.Seal(nil, nil, []byte(content), row.associated())
			next[i] = row
			return "", m.savePlansLocked(next)
		}
	}
	return domain.ResultDeniedPolicyChanged, ErrPolicyChanged
}

// ReadTaskSnapshot decrypts only the latest local owner copy. Never open a
// remote connection, never approve a restore, and never include it in GET.
func (m *Manager) ReadTaskSnapshot(ctx context.Context, id, revision string) ([]byte, error) {
	m.mu.Lock()
	if m.loadPlansLocked() != nil {
		m.mu.Unlock()
		return nil, ErrInvalidInput
	}
	find := func() (TaskPlan, domain.OnboardDevice, bool) {
		if !m.stop && ctx.Err() == nil && m.store.AuditWritable() {
			for _, p := range m.tasks.plans {
				if p.ID == id && p.Revision == revision && p.Operation == planBackup && len(p.Sealed) > 0 {
					d, e := m.store.Device(p.Order[0])
					if e == nil && p.Bindings[d.ID] == deviceScope(d) {
						if x, pin := p.input(m, d); x != nil && pin == p.Pin {
							return p, d, true
						}
					}
				}
			}
		}
		return TaskPlan{}, domain.OnboardDevice{}, false
	}
	p, d, ok := find()
	if !ok {
		m.mu.Unlock()
		return nil, ErrPolicyChanged
	}
	lane := m.laneLocked(d)
	select {
	case lane.token <- struct{}{}:
	default:
		m.mu.Unlock()
		return nil, ErrPolicyChanged
	}
	defer func() { <-lane.token }()
	m.mu.Unlock()
	box, e := m.planCipher(ctx, d.ID, false)
	if e != nil {
		return nil, e
	}
	plain, e := box.Open(nil, nil, p.Sealed, p.associated())
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, _, ok := find(); !ok || e != nil {
		clear(plain)
		_ = m.taskAudit(id, "snapshot_download", "operator", domain.ResultError)
		return nil, ErrPolicyChanged
	}
	if m.taskAudit(id, "snapshot_download", "operator", domain.ResultOK) != nil {
		clear(plain)
		return nil, ErrAuditUnavailable
	}
	return plain, nil
}

// Confirm clock, policy, enrollment and exact registration again after key
// access. Scheduled inputs never share the agent grant or approval path.
func (m *Manager) inputCurrentLocked(p *plan) bool {
	if !p.scheduled {
		return true
	}
	t, _ := p.ctx.Value(taskContextKey{}).(inspectionTaskContext)
	if t.plan == nil || !t.plan.special() {
		return false
	}
	live, e := t.plan.currentInputLocked(m, p.ctx)
	return e == nil && live.policy == p.policy && live.action == p.action && live.command == p.command && live.file.Ref == p.file.Ref && live.file.Path == p.file.Path
}
