// Package control is the M2 local inspection gate.
//
// It is the only place where an agent client credential may turn into a call
// against a managed device, and it enforces, in this order:
//
//   - the emergency stop blocks every new call;
//   - a call is refused before anything runs when the audit record cannot be
//     written (fail closed);
//   - the credential is not revoked, the grant exists, is not revoked and
//     covers the action;
//   - the device is still managed;
//   - the requested mount point or service identifier is on the preset
//     whitelist of the device, checked before any approval is opened and
//     before any connection is made;
//   - service_health is covered by a one-time approval that is consumed
//     atomically, so a replay can never run twice.
//
// Revocation and the emergency stop stay available when the audit sink is
// broken; they report the audit failure instead of failing themselves.
package control

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/lba0zi/hometower/internal/adbclient"
	"github.com/lba0zi/hometower/internal/audit"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/policy"
	"github.com/lba0zi/hometower/internal/sshclient"
	"github.com/lba0zi/hometower/internal/sshkey"
	"github.com/lba0zi/hometower/internal/store"
	"golang.org/x/crypto/ssh"
)

// DefaultApprovalTTL is how long a pending approval stays valid.
const DefaultApprovalTTL = 10 * time.Minute

// Errors returned by this package.
var (
	ErrUnknownClient      = errors.New("control: unknown client credential")
	ErrClientRevoked      = errors.New("control: the client credential was revoked")
	ErrDeviceNotFound     = errors.New("control: device not found")
	ErrClientNotFound     = errors.New("control: client not found")
	ErrGrantNotFound      = errors.New("control: grant not found")
	ErrInvalidInput       = errors.New("control: invalid input")
	ErrApprovalNotFound   = errors.New("control: approval not found")
	ErrNotAnAgentApproval = errors.New("control: this approval does not belong to an agent client")
	ErrEmergencyStopState = errors.New("control: the emergency stop is already in that state")
	ErrNoCredential       = errors.New("control: no credential is stored for this device")
	// ErrEmergencyStopEngaged means an approval was offered while the
	// emergency stop was engaged, so no call could run anyway.
	ErrEmergencyStopEngaged = errors.New("control: the emergency stop is engaged, so no approval may be granted")
	// ErrPolicyChanged means the approval was created under a policy that is
	// no longer in force.
	ErrPolicyChanged = errors.New("control: the approval was created under a policy that is no longer in force")
)

// Config configures a Manager.
type Config struct {
	Store    *store.Store
	Keyring  keyring.Store
	Executor *executor.Executor
	Now      func() time.Time
	NewID    func() string
	// ApprovalTTL overrides the lifetime of a pending approval.
	ApprovalTTL time.Duration
}

// ActionResult reports what an operator action did, including whether the
// audit record could be written.
type ActionResult struct {
	PolicyVersion   string `json:"policyVersion"`
	VoidedApprovals int    `json:"voidedApprovals"`
	CutCalls        int    `json:"cutCalls"`
	AuditWritten    bool   `json:"auditWritten"`
	AuditError      string `json:"auditError,omitempty"`
}

type activeExec struct {
	id     string
	cancel context.CancelFunc
	conn   io.Closer
}

// Manager is the inspection gate. It is safe for concurrent use.
type Manager struct {
	mu      sync.Mutex
	store   *store.Store
	keyring keyring.Store
	exec    *executor.Executor
	now     func() time.Time
	newID   func() string
	ttl     time.Duration
	stop    bool
	active  map[string]*activeExec
}

// New builds a manager and performs the restart recovery: every approval
// left over from a previous process is canceled, so a restart can never
// execute an approval that was granted before it.
func New(cfg Config) (*Manager, error) {
	if cfg.Store == nil {
		return nil, errors.New("control: a ledger is required")
	}
	if cfg.Keyring == nil {
		return nil, errors.New("control: a keyring is required")
	}
	if cfg.Executor == nil {
		cfg.Executor = executor.New(executor.Options{})
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	newID := cfg.NewID
	if newID == nil {
		newID = randomID
	}
	ttl := cfg.ApprovalTTL
	if ttl <= 0 {
		ttl = DefaultApprovalTTL
	}
	m := &Manager{
		store:   cfg.Store,
		keyring: cfg.Keyring,
		exec:    cfg.Executor,
		now:     now,
		newID:   newID,
		ttl:     ttl,
		active:  map[string]*activeExec{},
	}
	voided, err := m.store.CancelOpenApprovals("", "", m.clock())
	if err != nil {
		return nil, fmt.Errorf("control: the leftover approvals could not be canceled, refusing to start: %w", err)
	}
	if voided > 0 {
		// The audit write may fail on a broken ledger; the recovery itself
		// already happened, so the manager still starts.
		_ = m.record(domain.AuditEvent{
			ClientCode:    "operator",
			Action:        "approval_recovery",
			Decision:      domain.AuditDecisionBlocked,
			ResultCode:    domain.ResultOK,
			PolicyVersion: m.policyVersion(),
			Note:          fmt.Sprintf("%d approval(s) left over from a previous process were canceled; a new approval is required", voided),
		})
	}
	return m, nil
}

func randomID() string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("fallback-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}

func (m *Manager) clock() time.Time { return m.now().UTC() }

func (m *Manager) policyVersion() string {
	version, err := m.store.PolicyVersion()
	if err != nil {
		return "m2-local-unknown"
	}
	return version
}

// PolicyVersion returns the local policy version in force.
func (m *Manager) PolicyVersion() string { return m.policyVersion() }

// AuditWritable reports whether an audit record can be written right now.
func (m *Manager) AuditWritable() bool { return m.store.AuditWritable() }

// EmergencyStopActive reports whether the emergency stop is engaged.
func (m *Manager) EmergencyStopActive() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stop
}

// record writes one redacted audit event.
func (m *Manager) record(event domain.AuditEvent) error {
	if event.Time.IsZero() {
		event.Time = m.clock()
	}
	if event.ID == "" {
		event.ID = "aud-" + m.newID()
	}
	if event.PolicyVersion == "" {
		event.PolicyVersion = m.policyVersion()
	}
	return m.store.AppendAudit(event)
}

func (m *Manager) recordAction(action string, deviceCode, clientCode string, decision domain.AuditDecision, result domain.ResultCode, note string) error {
	return m.record(domain.AuditEvent{
		ClientCode: clientCode,
		DeviceCode: deviceCode,
		Action:     action,
		Decision:   decision,
		ResultCode: result,
		Note:       note,
	})
}

// result fills the audit fields of an operator action result.
func (m *Manager) actionResult(voided, cut int, auditErr error) ActionResult {
	out := ActionResult{
		PolicyVersion:   m.policyVersion(),
		VoidedApprovals: voided,
		CutCalls:        cut,
		AuditWritten:    auditErr == nil,
	}
	if auditErr != nil {
		out.AuditError = "the audit record could not be written"
	}
	return out
}

// --------------------------------------------------------------------------
// operator side
// --------------------------------------------------------------------------

// CreateClient issues a new client credential.
//
// The plaintext token is returned exactly once, here. It is never stored,
// never logged and never audited: only its SHA-256 hash is persisted.
func (m *Manager) CreateClient(displayName string) (domain.Client, string, ActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := policy.ValidDisplayName(displayName); err != nil {
		return domain.Client{}, "", ActionResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	token, err := policy.NewToken()
	if err != nil {
		return domain.Client{}, "", ActionResult{}, err
	}
	id := "cli-" + m.newID()
	code := "client-" + id[len(id)-6:]
	client := domain.Client{
		ID:          id,
		Code:        code,
		DisplayName: strings.TrimSpace(displayName),
		TokenHash:   policy.HashToken(token),
		CreatedAt:   m.clock(),
	}
	if err := m.store.SaveClient(client); err != nil {
		return domain.Client{}, "", ActionResult{}, err
	}
	auditErr := m.recordAction("client_create", "", client.Code, domain.AuditDecisionAutoAllowed, domain.ResultOK,
		"a client credential was created; the token is shown once and only its hash is stored")
	return client, token, m.actionResult(0, 0, auditErr), nil
}

// Clients returns every client credential, without any token material.
func (m *Manager) Clients() ([]domain.Client, error) { return m.store.Clients() }

// Client returns one client credential.
func (m *Manager) Client(id string) (domain.Client, error) {
	client, err := m.store.Client(id)
	if errors.Is(err, store.ErrNotFound) {
		return domain.Client{}, fmt.Errorf("%w: %s", ErrClientNotFound, id)
	}
	return client, err
}

// RevokeClient revokes a client credential.
//
// It stays available while the emergency stop is engaged and while the audit
// sink is broken; the audit failure is reported in the result.
func (m *Manager) RevokeClient(id string) (domain.Client, ActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	client, err := m.store.Client(id)
	if errors.Is(err, store.ErrNotFound) {
		return domain.Client{}, ActionResult{}, fmt.Errorf("%w: %s", ErrClientNotFound, id)
	}
	if err != nil {
		return domain.Client{}, ActionResult{}, err
	}
	now := m.clock()
	if !client.Revoked {
		client.Revoked = true
		client.RevokedAt = now
		if err := m.store.SaveClient(client); err != nil {
			return client, ActionResult{}, err
		}
	}
	version, err := m.store.BumpPolicyVersion()
	if err != nil {
		return client, ActionResult{}, err
	}
	voided, err := m.store.CancelOpenApprovals("", client.ID, now)
	if err != nil {
		return client, ActionResult{}, err
	}
	auditErr := m.recordAction("client_revoke", "", client.Code, domain.AuditDecisionBlocked, domain.ResultOK,
		fmt.Sprintf("the client credential was revoked under policy %s; %d approval(s) were voided", version, voided))
	result := m.actionResult(voided, 0, auditErr)
	result.PolicyVersion = version
	return client, result, nil
}

// SetGrant replaces the action list of one (client, device) authorization.
func (m *Manager) SetGrant(clientID, deviceID string, actions []domain.Action) (domain.AgentGrant, ActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	client, err := m.store.Client(clientID)
	if errors.Is(err, store.ErrNotFound) {
		return domain.AgentGrant{}, ActionResult{}, fmt.Errorf("%w: %s", ErrClientNotFound, clientID)
	}
	if err != nil {
		return domain.AgentGrant{}, ActionResult{}, err
	}
	device, err := m.store.Device(deviceID)
	if errors.Is(err, store.ErrNotFound) {
		return domain.AgentGrant{}, ActionResult{}, fmt.Errorf("%w: %s", ErrDeviceNotFound, deviceID)
	}
	if err != nil {
		return domain.AgentGrant{}, ActionResult{}, err
	}
	clean := make([]domain.Action, 0, len(actions))
	seen := map[domain.Action]bool{}
	for _, action := range actions {
		if !action.Known() {
			return domain.AgentGrant{}, ActionResult{}, fmt.Errorf("%w: unknown action %q", ErrInvalidInput, action)
		}
		if seen[action] {
			continue
		}
		seen[action] = true
		clean = append(clean, action)
	}
	now := m.clock()
	version, err := m.store.BumpPolicyVersion()
	if err != nil {
		return domain.AgentGrant{}, ActionResult{}, err
	}
	grant := domain.AgentGrant{
		ClientID:      clientID,
		DeviceID:      deviceID,
		Actions:       clean,
		PolicyVersion: version,
		UpdatedAt:     now,
	}
	if err := m.store.SaveGrant(grant); err != nil {
		return domain.AgentGrant{}, ActionResult{}, err
	}
	voided, err := m.store.CancelOpenApprovals(deviceID, clientID, now)
	if err != nil {
		return grant, ActionResult{}, err
	}
	auditErr := m.recordAction("grant_set", device.Code, client.Code, domain.AuditDecisionAutoAllowed, domain.ResultOK,
		fmt.Sprintf("the grant was replaced under policy %s; %d approval(s) were voided", version, voided))
	result := m.actionResult(voided, 0, auditErr)
	result.PolicyVersion = version
	return grant, result, nil
}

// RevokeGrant revokes one (client, device) authorization.
func (m *Manager) RevokeGrant(clientID, deviceID string) (domain.AgentGrant, ActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	grant, err := m.store.Grant(clientID, deviceID)
	if errors.Is(err, store.ErrNotFound) {
		return domain.AgentGrant{}, ActionResult{}, fmt.Errorf("%w: %s %s", ErrGrantNotFound, clientID, deviceID)
	}
	if err != nil {
		return domain.AgentGrant{}, ActionResult{}, err
	}
	now := m.clock()
	version, err := m.store.BumpPolicyVersion()
	if err != nil {
		return grant, ActionResult{}, err
	}
	grant.Revoked = true
	grant.PolicyVersion = version
	grant.UpdatedAt = now
	if err := m.store.SaveGrant(grant); err != nil {
		return grant, ActionResult{}, err
	}
	voided, err := m.store.CancelOpenApprovals(deviceID, clientID, now)
	if err != nil {
		return grant, ActionResult{}, err
	}
	deviceCode := ""
	if device, err := m.store.Device(deviceID); err == nil {
		deviceCode = device.Code
	}
	clientCode := ""
	if client, err := m.store.Client(clientID); err == nil {
		clientCode = client.Code
	}
	auditErr := m.recordAction("grant_revoke", deviceCode, clientCode, domain.AuditDecisionBlocked, domain.ResultOK,
		fmt.Sprintf("the grant was revoked under policy %s; %d approval(s) were voided", version, voided))
	result := m.actionResult(voided, 0, auditErr)
	result.PolicyVersion = version
	return grant, result, nil
}

// Grants returns every authorization record.
func (m *Manager) Grants() ([]domain.AgentGrant, error) { return m.store.Grants() }

// SetDevicePolicy replaces the preset whitelist of one device.
func (m *Manager) SetDevicePolicy(deviceID string, mounts, services []string) (domain.DevicePolicy, ActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	device, err := m.store.Device(deviceID)
	if errors.Is(err, store.ErrNotFound) {
		return domain.DevicePolicy{}, ActionResult{}, fmt.Errorf("%w: %s", ErrDeviceNotFound, deviceID)
	}
	if err != nil {
		return domain.DevicePolicy{}, ActionResult{}, err
	}
	// The mount rule belongs to the operating system of the device: a
	// Windows device is whitelisted by drive letter, everything else by
	// absolute path. The entries are stored in canonical form, so a later
	// call can never match a whitelist by accident.
	normalizedMounts, err := policy.NormalizeMountsFor(policyFamily(device), mounts)
	if err != nil {
		return domain.DevicePolicy{}, ActionResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if err := policy.ValidateServices(services); err != nil {
		return domain.DevicePolicy{}, ActionResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	now := m.clock()
	version, err := m.store.BumpPolicyVersion()
	if err != nil {
		return domain.DevicePolicy{}, ActionResult{}, err
	}
	devicePolicy := domain.DevicePolicy{
		DeviceID:        deviceID,
		AllowedMounts:   dedupe(normalizedMounts),
		AllowedServices: dedupe(services),
		UpdatedAt:       now,
	}
	if err := m.store.SaveDevicePolicy(devicePolicy); err != nil {
		return domain.DevicePolicy{}, ActionResult{}, err
	}
	voided, err := m.store.CancelOpenApprovals(deviceID, "", now)
	if err != nil {
		return devicePolicy, ActionResult{}, err
	}
	auditErr := m.recordAction("device_policy_set", device.Code, "operator", domain.AuditDecisionAutoAllowed, domain.ResultOK,
		fmt.Sprintf("the preset whitelist was replaced under policy %s (%d mount(s), %d service(s)); %d approval(s) were voided",
			version, len(devicePolicy.AllowedMounts), len(devicePolicy.AllowedServices), voided))
	result := m.actionResult(voided, 0, auditErr)
	result.PolicyVersion = version
	return devicePolicy, result, nil
}

// policyFamily returns the operating system family whose mount rule applies
// to a device. A record written before the family existed is a Linux device.
func policyFamily(device domain.OnboardDevice) domain.OSFamily {
	if device.OSFamily == "" {
		return domain.OSFamilyLinux
	}
	return device.OSFamily
}

func dedupe(values []string) []string {
	out := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" || seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	return out
}

// DevicePolicies returns every preset whitelist.
func (m *Manager) DevicePolicies() ([]domain.DevicePolicy, error) { return m.store.DevicePolicies() }

// DevicePolicy returns the preset whitelist of one device. A device without
// a configured whitelist yields an empty policy, not an error.
func (m *Manager) DevicePolicy(deviceID string) (domain.DevicePolicy, error) {
	devicePolicy, err := m.store.DevicePolicy(deviceID)
	if errors.Is(err, store.ErrNotFound) {
		return domain.DevicePolicy{DeviceID: deviceID, AllowedMounts: []string{}, AllowedServices: []string{}}, nil
	}
	return devicePolicy, err
}

// NoteDeviceChange bumps the policy version and voids every open approval of
// a device. It is called after a device was revoked or its endpoint changed,
// so an approval can never outlive the authorization it was granted under.
func (m *Manager) NoteDeviceChange(deviceID string) (ActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.clock()
	version, err := m.store.BumpPolicyVersion()
	if err != nil {
		return ActionResult{}, err
	}
	voided, err := m.store.CancelOpenApprovals(deviceID, "", now)
	if err != nil {
		return ActionResult{}, err
	}
	deviceCode := ""
	if device, err := m.store.Device(deviceID); err == nil {
		deviceCode = device.Code
	}
	auditErr := m.recordAction("device_policy_change", deviceCode, "operator", domain.AuditDecisionBlocked, domain.ResultOK,
		fmt.Sprintf("the device changed under policy %s; %d approval(s) were voided", version, voided))
	result := m.actionResult(voided, 0, auditErr)
	result.PolicyVersion = version
	return result, nil
}

// Approvals returns the whole approval ledger.
func (m *Manager) Approvals() ([]domain.Approval, error) { return m.store.Approvals() }

// Approval returns one approval record.
func (m *Manager) Approval(requestID string) (domain.Approval, error) {
	approval, err := m.store.ApprovalByID(requestID)
	if errors.Is(err, store.ErrNotFound) {
		return domain.Approval{}, fmt.Errorf("%w: %s", ErrApprovalNotFound, requestID)
	}
	return approval, err
}

// IsAgentApproval reports whether an approval belongs to an agent client.
func (m *Manager) IsAgentApproval(requestID string) bool {
	approval, err := m.store.ApprovalByID(requestID)
	if err != nil {
		return false
	}
	_, err = m.store.Client(string(approval.Client))
	return err == nil
}

// Approve records an operator approval of an agent request.
func (m *Manager) Approve(requestID string) (domain.Approval, error) {
	return m.decide(requestID, true)
}

// Deny records an operator denial of an agent request.
func (m *Manager) Deny(requestID string) (domain.Approval, error) { return m.decide(requestID, false) }

func (m *Manager) decide(requestID string, approve bool) (domain.Approval, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	approval, err := m.store.ApprovalByID(requestID)
	if errors.Is(err, store.ErrNotFound) {
		return domain.Approval{}, fmt.Errorf("%w: %s", ErrApprovalNotFound, requestID)
	}
	if err != nil {
		return domain.Approval{}, err
	}
	client, err := m.store.Client(string(approval.Client))
	if errors.Is(err, store.ErrNotFound) {
		return approval, ErrNotAnAgentApproval
	}
	if err != nil {
		return approval, err
	}
	now := m.clock()
	deviceCode := ""
	if device, deviceErr := m.store.Device(approval.DeviceID); deviceErr == nil {
		deviceCode = device.Code
	}
	// An approval may only be granted while the gate itself would still be
	// willing to run the call: no emergency stop, no revoked credential and
	// the policy the request was created under must still be in force.
	// Denying stays available in every one of those states.
	if approve {
		if refusal := m.approveRefusalLocked(client, approval); refusal != nil {
			_ = m.recordAction("approval_decide", deviceCode, client.Code, domain.AuditDecisionDenied, domain.ResultError,
				"the approval was refused: "+refusal.Error())
			return approval, refusal
		}
	}
	if approve {
		err = approval.Approve(now)
	} else {
		err = approval.Deny(now)
	}
	if err != nil {
		_ = m.recordAction("approval_decide", deviceCode, client.Code, domain.AuditDecisionDenied, domain.ResultError,
			"the decision was refused: the approval is not pending, expired or canceled")
		return approval, err
	}
	if err := m.store.SaveApproval(approval); err != nil {
		return domain.Approval{}, err
	}
	decision := domain.AuditDecisionApproved
	note := "the operator approved the one-time request"
	if !approve {
		decision = domain.AuditDecisionDenied
		note = "the operator denied the one-time request"
	}
	_ = m.recordAction("approval_decide", deviceCode, client.Code, decision, domain.ResultOK, note)
	return approval, nil
}

// approveRefusalLocked returns why an approval may not be granted right now,
// or nil when it may. The caller holds the lock.
func (m *Manager) approveRefusalLocked(client domain.Client, approval domain.Approval) error {
	switch {
	case m.stop:
		return fmt.Errorf("%w: %s", ErrEmergencyStopEngaged, approval.RequestID)
	case client.Revoked:
		return fmt.Errorf("%w: %s", ErrClientRevoked, client.ID)
	case approval.PolicyVersion != m.policyVersion():
		return fmt.Errorf("%w: the request was created under %s, %s is in force",
			ErrPolicyChanged, approval.PolicyVersion, m.policyVersion())
	}
	return nil
}

// EngageEmergencyStop blocks every new call, voids every open approval and
// cuts every running controlled connection.
//
// It stays available when the audit sink is broken and reports that failure
// in the result.
func (m *Manager) EngageEmergencyStop() (ActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stop {
		return ActionResult{}, ErrEmergencyStopState
	}
	m.stop = true
	now := m.clock()
	cut := 0
	for _, running := range m.active {
		running.cancel()
		if running.conn != nil {
			_ = running.conn.Close()
		}
		cut++
	}
	voided, err := m.store.CancelOpenApprovals("", "", now)
	if err != nil {
		return ActionResult{}, err
	}
	auditErr := m.recordAction("emergency_stop", "", "operator", domain.AuditDecisionBlocked, domain.ResultOK,
		fmt.Sprintf("emergency stop engaged: %d approval(s) were voided and %d running call(s) were cut", voided, cut))
	return m.actionResult(voided, cut, auditErr), nil
}

// ResetEmergencyStop releases the emergency stop. Approvals voided by the
// stop stay void.
func (m *Manager) ResetEmergencyStop() (ActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.stop {
		return ActionResult{}, ErrEmergencyStopState
	}
	m.stop = false
	auditErr := m.recordAction("emergency_stop_reset", "", "operator", domain.AuditDecisionAutoAllowed, domain.ResultOK,
		"emergency stop released; the approvals voided by the stop stay void")
	return m.actionResult(0, 0, auditErr), nil
}

// AuditEvents returns the redacted audit trail.
func (m *Manager) AuditEvents(limit int) ([]domain.AuditEvent, error) {
	return m.store.AuditEvents(limit)
}

// Authenticate resolves a presented client token.
//
// Only the token hash decides who the caller is. A name a client reports
// about itself never takes part.
func (m *Manager) Authenticate(token string) (domain.Client, error) {
	if strings.TrimSpace(token) == "" {
		return domain.Client{}, ErrUnknownClient
	}
	client, err := m.store.ClientByTokenHash(policy.HashToken(token))
	if errors.Is(err, store.ErrNotFound) {
		return domain.Client{}, ErrUnknownClient
	}
	if err != nil {
		return domain.Client{}, err
	}
	if client.Revoked {
		return client, ErrClientRevoked
	}
	return client, nil
}

// --------------------------------------------------------------------------
// agent side
// --------------------------------------------------------------------------

type plan struct {
	client       domain.Client
	device       domain.OnboardDevice
	devicePolicy domain.DevicePolicy
	action       domain.Action
	mount        string
	service      string
	requestID    string
	running      *activeExec
	ctx          context.Context
}

// Call evaluates one tool call for an authenticated client.
func (m *Manager) Call(ctx context.Context, client domain.Client, action domain.Action, args map[string]any) domain.CallResult {
	started := time.Now()
	m.mu.Lock()
	now := m.clock()
	res, deviceCode, next := m.gateLocked(ctx, client, action, args, now)
	m.mu.Unlock()

	if next != nil {
		res = m.execute(next, res)
	}
	res.AuditWritten = m.recordCall(res, deviceCode, started) == nil
	return res
}

func (m *Manager) recordCall(res domain.CallResult, deviceCode string, started time.Time) error {
	clientCode := ""
	if client, err := m.store.Client(string(res.Client)); err == nil {
		clientCode = client.Code
	}
	err := m.record(domain.AuditEvent{
		Time:          m.clock(),
		ClientCode:    clientCode,
		DeviceCode:    deviceCode,
		Action:        string(res.Action),
		Decision:      res.Decision,
		ResultCode:    res.ResultCode,
		RequestID:     res.RequestID,
		PolicyVersion: m.policyVersion(),
		DurationMS:    time.Since(started).Milliseconds(),
		Note:          res.Message,
	})
	return err
}

func (m *Manager) gateLocked(ctx context.Context, client domain.Client, action domain.Action, args map[string]any, now time.Time) (domain.CallResult, string, *plan) {
	res := domain.CallResult{
		Action:     action,
		Client:     domain.ClientID(client.ID),
		ResultCode: domain.ResultError,
		Decision:   domain.AuditDecisionFailed,
	}
	deviceCode := ""
	deny := func(code domain.ResultCode, decision domain.AuditDecision, message string) (domain.CallResult, string, *plan) {
		res.ResultCode = code
		res.Decision = decision
		res.Message = message
		return res, deviceCode, nil
	}

	if m.stop {
		return deny(domain.ResultBlockedEmergencyStop, domain.AuditDecisionBlocked,
			"emergency stop is engaged: no new call may run")
	}
	if !m.store.AuditWritable() {
		return deny(domain.ResultAuditUnavailable, domain.AuditDecisionBlocked,
			"the audit record could not be written, so the call was refused before anything ran on the managed device")
	}
	if !action.Known() {
		return deny(domain.ResultUnknownTool, domain.AuditDecisionDenied, "unknown tool")
	}
	normalized, err := domain.NormalizeArgs(action, args)
	if err != nil {
		return deny(domain.ResultInvalidArgs, domain.AuditDecisionDenied, err.Error())
	}
	fresh, err := m.store.Client(client.ID)
	if errors.Is(err, store.ErrNotFound) {
		return deny(domain.ResultDeniedUnknownClient, domain.AuditDecisionDenied, "unknown client credential")
	}
	if err != nil {
		return deny(domain.ResultError, domain.AuditDecisionFailed, "the client credential could not be read")
	}
	if fresh.Revoked {
		return deny(domain.ResultDeniedClientRevoked, domain.AuditDecisionDenied, "the client credential was revoked")
	}

	if action == domain.ActionDevicesList {
		devices, err := m.visibleDevicesLocked(fresh)
		if err != nil {
			return deny(domain.ResultError, domain.AuditDecisionFailed, "the device ledger could not be read")
		}
		res.OK = true
		res.ResultCode = domain.ResultOK
		res.Decision = domain.AuditDecisionAutoAllowed
		res.Data = map[string]any{"devices": devices}
		return res, deviceCode, nil
	}

	deviceID := stringArg(args, "device_id")
	grant, err := m.store.Grant(fresh.ID, deviceID)
	if errors.Is(err, store.ErrNotFound) {
		return deny(domain.ResultDeniedNotAuthorized, domain.AuditDecisionDenied,
			"the client holds no grant for this device")
	}
	if err != nil {
		return deny(domain.ResultError, domain.AuditDecisionFailed, "the grant could not be read")
	}
	if grant.Revoked {
		return deny(domain.ResultDeniedGrantRevoked, domain.AuditDecisionDenied,
			"the grant for this device was revoked")
	}
	if !grant.Allows(action) {
		return deny(domain.ResultDeniedNotAuthorized, domain.AuditDecisionDenied,
			"the grant for this device does not cover this action")
	}
	device, err := m.store.Device(deviceID)
	if errors.Is(err, store.ErrNotFound) {
		return deny(domain.ResultDeniedDeviceUnknown, domain.AuditDecisionDenied, "unknown device")
	}
	if err != nil {
		return deny(domain.ResultError, domain.AuditDecisionFailed, "the device could not be read")
	}
	deviceCode = device.Code
	if !device.Adoption.Executable() {
		return deny(domain.ResultDeniedDeviceNotManaged, domain.AuditDecisionDenied,
			"the device is not in the managed state")
	}
	devicePolicy, err := m.devicePolicyLocked(deviceID)
	if err != nil {
		return deny(domain.ResultError, domain.AuditDecisionFailed, "the preset whitelist could not be read")
	}

	switch action {
	case domain.ActionDeviceProfile:
		res.OK = true
		res.ResultCode = domain.ResultOK
		res.Decision = domain.AuditDecisionAutoAllowed
		res.Data = map[string]any{"device": m.profileLocked(device, grant, devicePolicy)}
		return res, deviceCode, nil
	case domain.ActionDiskUsage:
		mount := stringArg(args, "mount")
		if mount != "" {
			normalized, err := policy.NormalizeMountFor(policyFamily(device), mount)
			if err != nil {
				return deny(domain.ResultDeniedMountNotAllowed, domain.AuditDecisionDenied,
					"the mount point is not a valid mount of this device")
			}
			mount = normalized
			if !devicePolicy.AllowsMount(mount) {
				return deny(domain.ResultDeniedMountNotAllowed, domain.AuditDecisionDenied,
					"the mount point is not on the preset whitelist of the device")
			}
		} else if len(devicePolicy.AllowedMounts) == 0 {
			return deny(domain.ResultDeniedMountNotAllowed, domain.AuditDecisionDenied,
				"no mount point is on the preset whitelist of the device")
		}
		return res, deviceCode, m.startLocked(ctx, &plan{
			client: fresh, device: device, devicePolicy: devicePolicy,
			action: action, mount: mount,
		})
	case domain.ActionServiceHealth:
		service := stringArg(args, "service")
		if err := policy.ValidService(service); err != nil {
			return deny(domain.ResultDeniedServiceNotAllowed, domain.AuditDecisionDenied,
				"the service identifier is not a valid unit name")
		}
		if !devicePolicy.AllowsService(service) {
			return deny(domain.ResultDeniedServiceNotAllowed, domain.AuditDecisionDenied,
				"the service is not on the preset whitelist of the device, so no approval was opened and no connection was made")
		}
		approval, code := m.approvalGateLocked(fresh, device, action, normalized, now)
		res.RequestID = approval.RequestID
		res.Approval = approval
		switch code {
		case domain.ResultOK:
			res.Message = "one-time approval consumed"
		case domain.ResultApprovalPending:
			return deny(domain.ResultApprovalPending, domain.AuditDecisionApprovalPending,
				"waiting for a one-time operator approval")
		case domain.ResultDeniedApprovalReplay:
			return deny(domain.ResultDeniedApprovalReplay, domain.AuditDecisionBlocked,
				"this one-time approval was already used")
		case domain.ResultDeniedApprovalDenied:
			return deny(domain.ResultDeniedApprovalDenied, domain.AuditDecisionDenied,
				"the operator denied this request")
		case domain.ResultDeniedApprovalExpired:
			return deny(domain.ResultDeniedApprovalExpired, domain.AuditDecisionDenied,
				"the approval request expired")
		case domain.ResultDeniedPolicyChanged:
			return deny(domain.ResultDeniedPolicyChanged, domain.AuditDecisionBlocked,
				"the approval was created under a policy that is no longer in force")
		default:
			return deny(code, domain.AuditDecisionFailed, "the approval could not be evaluated")
		}
		next := m.startLocked(ctx, &plan{
			client: fresh, device: device, devicePolicy: devicePolicy,
			action: action, service: service, requestID: approval.RequestID,
		})
		return res, deviceCode, next
	}
	return deny(domain.ResultUnknownTool, domain.AuditDecisionDenied, "unknown tool")
}

func (m *Manager) devicePolicyLocked(deviceID string) (domain.DevicePolicy, error) {
	devicePolicy, err := m.store.DevicePolicy(deviceID)
	if errors.Is(err, store.ErrNotFound) {
		return domain.DevicePolicy{DeviceID: deviceID, AllowedMounts: []string{}, AllowedServices: []string{}}, nil
	}
	return devicePolicy, err
}

// startLocked registers a running call before the lock is released, so the
// emergency stop can always find and cut it.
func (m *Manager) startLocked(ctx context.Context, next *plan) *plan {
	running := &activeExec{id: "run-" + m.newID()}
	next.ctx, running.cancel = context.WithCancel(ctx)
	next.running = running
	m.active[running.id] = running
	return next
}

func (m *Manager) visibleDevicesLocked(client domain.Client) ([]map[string]any, error) {
	grants, err := m.store.Grants()
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, grant := range grants {
		if grant.ClientID != client.ID || grant.Revoked || len(grant.Actions) == 0 {
			continue
		}
		device, err := m.store.Device(grant.DeviceID)
		if err != nil {
			continue
		}
		// A grant alone is not enough: a device whose takeover was revoked,
		// or that was never taken over at all, must disappear from the list
		// even when the grant record was never revoked on its own.
		if !device.Adoption.Executable() {
			continue
		}
		out = append(out, map[string]any{
			"deviceId":     device.ID,
			"code":         device.Code,
			"alias":        device.Alias,
			"platform":     safePlatform(device.Platform),
			"adoption":     device.Adoption,
			"reachability": device.Reachability,
			"actions":      grant.Actions,
		})
	}
	return out, nil
}

func (m *Manager) profileLocked(device domain.OnboardDevice, grant domain.AgentGrant, devicePolicy domain.DevicePolicy) map[string]any {
	return map[string]any{
		"deviceId":            device.ID,
		"code":                device.Code,
		"alias":               device.Alias,
		"platform":            safePlatform(device.Platform),
		"adoption":            device.Adoption,
		"reachability":        device.Reachability,
		"actions":             grant.Actions,
		"allowedMountCount":   len(devicePolicy.AllowedMounts),
		"allowedServiceCount": len(devicePolicy.AllowedServices),
		"readOnly":            true,
		"limits": map[string]any{
			"maxOutputBytes": executor.DefaultMaxOutput,
			"timeoutSeconds": int(m.exec.Timeout().Seconds()),
		},
	}
}

func safePlatform(value string) string {
	cleaned := strings.TrimSpace(value)
	if len(cleaned) > 80 {
		cleaned = cleaned[:80]
	}
	return audit.SanitizeText(cleaned)
}

// approvalGateLocked evaluates the one-time approval of one call.
func (m *Manager) approvalGateLocked(client domain.Client, device domain.OnboardDevice, action domain.Action, normalized string, now time.Time) (*domain.Approval, domain.ResultCode) {
	approvals, err := m.store.Approvals()
	if err != nil {
		return &domain.Approval{}, domain.ResultError
	}
	version := m.policyVersion()
	var newest *domain.Approval
	for index := len(approvals) - 1; index >= 0; index-- {
		candidate := approvals[index]
		if candidate.Canceled() {
			continue
		}
		if candidate.Matches(domain.ClientID(client.ID), device.ID, action, normalized) {
			found := candidate
			newest = &found
			break
		}
	}
	if newest == nil {
		created := m.newApprovalLocked(client, device, action, normalized, version, now)
		return created, domain.ResultApprovalPending
	}
	if newest.PolicyVersion != version {
		// The policy changed after the request was opened: the old record is
		// voided so it can never be approved or consumed, and a fresh request
		// under the current policy is opened instead.
		_ = newest.Cancel(now)
		_ = m.store.SaveApproval(*newest)
		created := m.newApprovalLocked(client, device, action, normalized, version, now)
		return created, domain.ResultApprovalPending
	}
	switch {
	case newest.Consumed():
		return newest, domain.ResultDeniedApprovalReplay
	case newest.Expired(now):
		return newest, domain.ResultDeniedApprovalExpired
	case newest.Decision == domain.DecisionPending:
		return newest, domain.ResultApprovalPending
	case newest.Decision == domain.DecisionDenied:
		return newest, domain.ResultDeniedApprovalDenied
	case newest.Decision == domain.DecisionApproved:
		consumed, err := m.store.ConsumeApproval(newest.RequestID, version, now)
		if err != nil {
			return newest, domain.ResultError
		}
		if !consumed {
			return newest, domain.ResultDeniedApprovalReplay
		}
		newest.ConsumedAt = now
		return newest, domain.ResultOK
	default:
		return newest, domain.ResultError
	}
}

func (m *Manager) newApprovalLocked(client domain.Client, device domain.OnboardDevice, action domain.Action, normalized, version string, now time.Time) *domain.Approval {
	approval := domain.Approval{
		RequestID:      "req-" + m.newID(),
		Client:         domain.ClientID(client.ID),
		DeviceID:       device.ID,
		Action:         action,
		NormalizedArgs: normalized,
		PolicyVersion:  version,
		CreatedAt:      now,
		ExpiresAt:      now.Add(m.ttl),
		SingleUse:      true,
		Decision:       domain.DecisionPending,
	}
	if err := m.store.SaveApproval(approval); err != nil {
		return &approval
	}
	_ = m.recordAction("approval_request", device.Code, client.Code, domain.AuditDecisionApprovalPending,
		domain.ResultApprovalPending, "a one-time approval request was recorded")
	return &approval
}

func (m *Manager) execute(next *plan, res domain.CallResult) domain.CallResult {
	defer m.finish(next)

	protocol := deviceProtocol(next.device)
	target := executor.Target{
		Address:  next.device.Address,
		Port:     next.device.Port,
		Username: next.device.Username,
		// The OS family of the device decides which fixed read-only command
		// runs; an unset family is a Linux device.
		OSFamily: next.device.OSFamily,
		Protocol: protocol,
	}
	if isADBProtocol(protocol) {
		identity, err := m.adbIdentity(next.ctx, next.device)
		if err != nil {
			return m.failExec(res, err, "the device credential could not be read from the secure keyring")
		}
		target.ADBIdentity = identity
		target.ADBExpected = adbclient.HostKey{
			Algorithm:   next.device.HostKeyAlgorithm,
			Fingerprint: next.device.HostKeyFingerprint,
		}
	} else {
		signer, err := m.signer(next.ctx, next.device)
		if err != nil {
			return m.failExec(res, err, "the device credential could not be read from the secure keyring")
		}
		target.Expected = sshclient.HostKey{Algorithm: next.device.HostKeyAlgorithm, Fingerprint: next.device.HostKeyFingerprint}
		target.Signer = signer
	}
	hooks := executor.Hooks{OnConn: func(conn io.Closer) { m.attach(next.running, conn) }}

	switch next.action {
	case domain.ActionDiskUsage:
		volumes, err := m.exec.DiskUsage(next.ctx, target, hooks)
		if err != nil {
			return m.failExec(res, err, "the fixed disk usage command failed")
		}
		family := policyFamily(next.device)
		filtered := make([]domain.Volume, 0, len(volumes))
		for _, volume := range volumes {
			// The label comes from the managed device, so it is normalized
			// with the rule of that device before it is compared with the
			// whitelist. A label that is not a valid mount is dropped.
			mount, err := policy.NormalizeMountFor(family, volume.Mount)
			if err != nil {
				continue
			}
			if !next.devicePolicy.AllowsMount(mount) {
				continue
			}
			if next.mount != "" && mount != next.mount {
				continue
			}
			volume.Mount = mount
			filtered = append(filtered, volume)
		}
		if len(filtered) == 0 {
			res.ResultCode = domain.ResultNotFound
			res.Decision = domain.AuditDecisionAutoAllowed
			res.Message = "no whitelisted volume matched the request"
			return res
		}
		res.OK = true
		res.ResultCode = domain.ResultOK
		res.Decision = domain.AuditDecisionAutoAllowed
		res.Data = map[string]any{"deviceId": next.device.ID, "code": next.device.Code, "volumes": filtered}
		return res
	case domain.ActionServiceHealth:
		service, err := m.exec.ServiceHealth(next.ctx, target, next.service, hooks)
		if err != nil {
			return m.failExec(res, err, "the fixed service status command failed")
		}
		res.OK = true
		res.ResultCode = domain.ResultOK
		res.Decision = domain.AuditDecisionApproved
		res.Data = map[string]any{"deviceId": next.device.ID, "code": next.device.Code, "service": service}
		return res
	}
	return res
}

func (m *Manager) failExec(res domain.CallResult, err error, note string) domain.CallResult {
	// Both an emergency stop and a plain timeout or cancellation leave the
	// remote outcome unknown, so both stay status_unknown. Only the reason
	// differs, and the reason must never claim an emergency stop that was
	// never engaged.
	if m.EmergencyStopActive() {
		res.ResultCode = domain.ResultStatusUnknown
		res.Decision = domain.AuditDecisionInterrupted
		res.Message = "the call was cut off by the emergency stop; whether the managed device finished is unknown"
		return res
	}
	if errors.Is(err, executor.ErrInterrupted) {
		res.ResultCode = domain.ResultStatusUnknown
		res.Decision = domain.AuditDecisionInterrupted
		res.Message = "the call was cut off by a timeout or a cancellation, not by the emergency stop; whether the managed device finished is unknown"
		return res
	}
	var mismatch *sshclient.MismatchError
	if errors.As(err, &mismatch) {
		res.ResultCode = domain.ResultDeniedHostKeyMismatch
		res.Decision = domain.AuditDecisionBlocked
		res.Message = "the remote presented a different host key; the connection was aborted and the binding was kept"
		return res
	}
	var adbMismatch *adbclient.MismatchError
	if errors.As(err, &adbMismatch) || errors.Is(err, adbclient.ErrHostKeyMismatch) {
		res.ResultCode = domain.ResultDeniedHostKeyMismatch
		res.Decision = domain.AuditDecisionBlocked
		res.Message = "the remote presented a different host key; the connection was aborted and the binding was kept"
		return res
	}
	if errors.Is(err, keyring.ErrKeyringLocked) || errors.Is(err, keyring.ErrKeyringUnavailable) {
		res.ResultCode = domain.ResultDeniedKeyring
		res.Decision = domain.AuditDecisionBlocked
		res.Message = "no usable secure keyring, so no device credential can be read"
		return res
	}
	if errors.Is(err, executor.ErrUnparsableOutput) {
		res.ResultCode = domain.ResultError
		res.Decision = domain.AuditDecisionFailed
		res.Message = "the remote output could not be parsed"
		return res
	}
	res.ResultCode = domain.ResultError
	res.Decision = domain.AuditDecisionFailed
	res.Message = note
	return res
}

// attach records the connection of a running call and closes it at once when
// the emergency stop was engaged in the meantime.
func (m *Manager) attach(running *activeExec, conn io.Closer) {
	m.mu.Lock()
	running.conn = conn
	stop := m.stop
	m.mu.Unlock()
	if stop {
		_ = conn.Close()
	}
}

func (m *Manager) finish(next *plan) {
	m.mu.Lock()
	delete(m.active, next.running.id)
	m.mu.Unlock()
	if next.running.cancel != nil {
		next.running.cancel()
	}
}

func (m *Manager) signer(ctx context.Context, device domain.OnboardDevice) (ssh.Signer, error) {
	status := m.keyring.Status()
	switch {
	case !status.Available:
		return nil, keyring.ErrKeyringUnavailable
	case status.Locked:
		return nil, keyring.ErrKeyringLocked
	}
	if device.KeyRef == "" {
		return nil, ErrNoCredential
	}
	secret, err := m.keyring.Get(ctx, device.KeyRef)
	if err != nil {
		return nil, err
	}
	return sshkey.ParsePrivate(secret)
}

// deviceProtocol returns the transport of a device, defaulting to ssh.
func deviceProtocol(device domain.OnboardDevice) domain.DeviceProtocol {
	if device.Protocol == "" {
		return domain.ProtocolSSH
	}
	return device.Protocol
}

func isADBProtocol(protocol domain.DeviceProtocol) bool {
	return protocol == domain.ProtocolADBTLS || protocol == domain.ProtocolADBTCP
}

// adbIdentity reads the isolated per-device ADB key from the secure keyring.
func (m *Manager) adbIdentity(ctx context.Context, device domain.OnboardDevice) (*adbclient.Identity, error) {
	status := m.keyring.Status()
	switch {
	case !status.Available:
		return nil, keyring.ErrKeyringUnavailable
	case status.Locked:
		return nil, keyring.ErrKeyringLocked
	}
	if device.KeyRef == "" {
		return nil, ErrNoCredential
	}
	secret, err := m.keyring.Get(ctx, device.KeyRef)
	if err != nil {
		return nil, err
	}
	identity, err := adbclient.ParseIdentity(device.ID, secret)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoCredential, err)
	}
	return identity, nil
}

func stringArg(args map[string]any, key string) string {
	raw, ok := args[key]
	if !ok {
		return ""
	}
	text, ok := raw.(string)
	if !ok {
		return ""
	}
	return text
}
