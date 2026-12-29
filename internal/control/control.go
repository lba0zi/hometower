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
//   - read access may require a one-time approval that is consumed
//     atomically, so a replay can never run twice.
//
// Revocation and the emergency stop stay available when the audit sink is
// broken; they report the audit failure instead of failing themselves.
package control

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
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
	// ProposalTTL overrides the lifetime of a pending onboarding proposal.
	ProposalTTL time.Duration
}

// ActionResult reports what an operator action did, including whether the
// audit record could be written.
type ActionResult struct {
	CredentialCleanupPending bool   `json:"credentialCleanupPending,omitempty"`
	PolicyVersion            string `json:"policyVersion"`
	VoidedApprovals          int    `json:"voidedApprovals"`
	CutCalls                 int    `json:"cutCalls"`
	CanceledProposals        int    `json:"canceledProposals,omitempty"`
	AuditWritten             bool   `json:"auditWritten"`
	AuditError               string `json:"auditError,omitempty"`
}

type activeExec struct {
	id        string
	cancel    context.CancelFunc
	conn      io.Closer
	inspectID string
	activity  Activity
}

// Manager is the inspection gate. It is safe for concurrent use.
type Manager struct {
	tasks          taskQueue
	opQueue        operationQueue
	accessInbox    map[string]*AccessPetition
	fileInbox      map[string]*fileProposal
	commandReviews map[string]commandReview
	defaultMCP     sync.Mutex // Serialize copy requests without blocking the stop coordinator on keyring I/O.
	mu             sync.Mutex
	store          *store.Store
	keyring        keyring.Store
	exec           *executor.Executor
	now            func() time.Time
	newID          func() string
	ttl            time.Duration
	propTTL        time.Duration
	stop           bool
	stopFlag       atomic.Bool
	cleanupPending bool
	active         map[string]*activeExec
	operations     map[string]context.CancelFunc
	leadRefs       map[string]leadRefRecord
	inspections    map[string]*inspectionLane
	rounds         map[string]bool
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
	proposalTTL := cfg.ProposalTTL
	if proposalTTL <= 0 {
		proposalTTL = domain.ProposalTTL
	}
	m := &Manager{
		store:       cfg.Store,
		keyring:     cfg.Keyring,
		exec:        cfg.Executor,
		now:         now,
		newID:       newID,
		ttl:         ttl,
		propTTL:     proposalTTL,
		active:      map[string]*activeExec{},
		operations:  map[string]context.CancelFunc{},
		leadRefs:    map[string]leadRefRecord{},
		inspections: make(map[string]*inspectionLane),
		rounds:      make(map[string]bool),
	}
	voided, canceledList, err := m.store.CancelOpenApprovalsAndProposals("", "", m.clock())
	if err != nil {
		return nil, fmt.Errorf("control: the leftover approvals and onboarding proposals could not be canceled, refusing to start: %w", err)
	}
	if err := m.recoverChanges(); err != nil {
		return nil, err
	}
	cfg.Store.SetEmergencyStopCoordinator(m.EmergencyStopActive, m.RegisterOperation)
	if voided > 0 || len(canceledList) > 0 {
		// The audit write may fail on a broken ledger; the recovery itself
		// already happened, so the manager still starts.
		_ = m.record(domain.AuditEvent{
			ClientCode:    "operator",
			Action:        "approval_recovery",
			Decision:      domain.AuditDecisionBlocked,
			ResultCode:    domain.ResultOK,
			PolicyVersion: m.policyVersion(),
			Note:          fmt.Sprintf("%d approval(s) and %d onboarding proposal(s) left over from a previous process were canceled; a new approval is required", voided, len(canceledList)),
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

// EmergencyStopActive reports whether the emergency stop is engaged. It is
// lock free on purpose: onboarding transactions call it while holding the
// ledger lock, so it must never wait on the control mutex.
func (m *Manager) EmergencyStopActive() bool {
	return m.stopFlag.Load()
}

// RegisterOperation registers a cancellable in-flight onboarding/takeover
// operation with the emergency stop coordinator. It refuses to register while
// the stop is engaged, and EngageEmergencyStop cancels every registered
// operation immediately. The caller must call done when the operation ends.
func (m *Manager) RegisterOperation(parent context.Context) (context.Context, func(), error) {
	m.mu.Lock()
	if m.stop {
		m.mu.Unlock()
		return nil, nil, ErrEmergencyStopEngaged
	}
	ctx, cancel := context.WithCancel(parent)
	id := "op-" + m.newID()
	if m.operations == nil {
		m.operations = map[string]context.CancelFunc{}
	}
	m.operations[id] = cancel
	m.mu.Unlock()
	var once sync.Once
	done := func() {
		once.Do(func() {
			m.mu.Lock()
			delete(m.operations, id)
			m.mu.Unlock()
			cancel()
		})
	}
	return ctx, done, nil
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
// never logged and never audited: only its SHA-256 hash is persisted. Both
// onboarding co-pilot capabilities stay off unless the operator opts in.
func (m *Manager) CreateClient(displayName string) (domain.Client, string, ActionResult, error) {
	return m.CreateClientWithCapabilities(displayName, false, false)
}

// CreateClientWithCapabilities issues a new client credential with explicit
// opt-in onboarding co-pilot permissions.
func (m *Manager) CreateClientWithCapabilities(displayName string, allowDiscoveryRead, allowOnboardingRequest bool) (domain.Client, string, ActionResult, error) {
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
		ID:                     id,
		Code:                   code,
		DisplayName:            strings.TrimSpace(displayName),
		TokenHash:              policy.HashToken(token),
		CreatedAt:              m.clock(),
		AllowDiscoveryRead:     allowDiscoveryRead,
		AllowOnboardingRequest: allowOnboardingRequest,
	}
	if err := m.store.SaveClient(client); err != nil {
		return domain.Client{}, "", ActionResult{}, err
	}
	auditErr := m.recordAction("client_create", "", client.Code, domain.AuditDecisionAutoAllowed, domain.ResultOK,
		fmt.Sprintf("a client credential was created; the token is shown once and only its hash is stored; discovery_read=%t onboarding_request=%t",
			allowDiscoveryRead, allowOnboardingRequest))
	return client, token, m.actionResult(0, 0, auditErr), nil
}

// UpdateClientCapabilities toggles the opt-in onboarding co-pilot permissions
// of one client. Disabling onboarding requests immediately cancels every
// pending proposal of that client.
func (m *Manager) UpdateClientCapabilities(id string, allowDiscoveryRead, allowOnboardingRequest *bool) (domain.Client, ActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	client, err := m.store.Client(id)
	if errors.Is(err, store.ErrNotFound) {
		return domain.Client{}, ActionResult{}, fmt.Errorf("%w: %s", ErrClientNotFound, id)
	}
	if err != nil {
		return domain.Client{}, ActionResult{}, err
	}
	if client.Revoked {
		return client, ActionResult{}, fmt.Errorf("%w: %s", ErrClientRevoked, id)
	}
	previousOnboarding := client.AllowOnboardingRequest
	previousDiscovery := client.AllowDiscoveryRead
	if allowDiscoveryRead != nil {
		client.AllowDiscoveryRead = *allowDiscoveryRead
	}
	if allowOnboardingRequest != nil {
		client.AllowOnboardingRequest = *allowOnboardingRequest
	}
	if previousDiscovery && !client.AllowDiscoveryRead {
		m.dropLeadRefsForClientLocked(client.ID)
	}
	now := m.clock()
	cancelPending := previousOnboarding && !client.AllowOnboardingRequest
	canceledList, err := m.store.SaveClientAndCancelProposals(client, cancelPending, now)
	if err != nil {
		return client, ActionResult{}, err
	}
	proposalAuditErr := m.auditCanceledProposals(canceledList, now,
		"the client is no longer allowed to request onboarding")
	capabilityAuditErr := m.recordAction("client_capabilities", "", client.Code, domain.AuditDecisionAutoAllowed, domain.ResultOK,
		fmt.Sprintf("operator updated onboarding co-pilot permissions: discovery_read=%t onboarding_request=%t",
			client.AllowDiscoveryRead, client.AllowOnboardingRequest))
	auditErr := proposalAuditErr
	if auditErr == nil {
		auditErr = capabilityAuditErr
	}
	result := m.actionResult(0, 0, auditErr)
	result.CanceledProposals = len(canceledList)
	return client, result, nil
}

// SetClientCapabilities sets both opt-in onboarding co-pilot permissions.
func (m *Manager) SetClientCapabilities(id string, allowDiscoveryRead, allowOnboardingRequest bool) (domain.Client, ActionResult, error) {
	return m.UpdateClientCapabilities(id, &allowDiscoveryRead, &allowOnboardingRequest)
}

// auditCanceledProposals records one audit event per canceled onboarding
// proposal. Cancellation itself is already committed; an audit failure is
// returned separately and never conflated with a cancellation error.
func (m *Manager) auditCanceledProposals(canceled []domain.OnboardingProposal, now time.Time, reason string) error {
	var auditErr error
	for _, proposal := range canceled {
		eventErr := m.record(domain.AuditEvent{
			Time:          now,
			ClientCode:    m.clientCodeFor(proposal.ClientID),
			Action:        "onboarding_proposal_cancel",
			Decision:      domain.AuditDecisionBlocked,
			ResultCode:    domain.ResultOK,
			PolicyVersion: m.policyVersion(),
			Note:          fmt.Sprintf("pending onboarding proposal %s was canceled: %s", proposal.ID, reason),
		})
		if eventErr != nil && auditErr == nil {
			auditErr = eventErr
		}
	}
	return auditErr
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
	client, result, err := m.revokeClient(id)
	if err == nil {
		// Deny access durably first. The system keyring may be locked or slow.
		result.CredentialCleanupPending = m.deleteMCPSecret(client.ID) != nil
	}
	return client, result, err
}

func (m *Manager) revokeClient(id string) (domain.Client, ActionResult, error) {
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
	}
	m.dropLeadRefsForClientLocked(client.ID)
	version, voided, canceledList, err := m.store.RevokeClientAndCancel(client, now)
	if err != nil {
		return client, ActionResult{}, err
	}
	proposalAuditErr := m.auditCanceledProposals(canceledList, now,
		"the requesting client credential was revoked")
	auditErr := m.recordAction("client_revoke", "", client.Code, domain.AuditDecisionBlocked, domain.ResultOK,
		fmt.Sprintf("the client credential was revoked under policy %s; %d approval(s) were voided and %d onboarding proposal(s) were canceled",
			version, voided, len(canceledList)))
	if auditErr == nil {
		auditErr = proposalAuditErr
	}
	result := m.actionResult(voided, 0, auditErr)
	result.PolicyVersion = version
	result.CanceledProposals = len(canceledList)
	return client, result, nil
}

// SetGrant replaces the action list of one (client, device) authorization.
func (m *Manager) SetGrant(clientID, deviceID string, actions []domain.Action) (domain.AgentGrant, ActionResult, error) {
	return m.SetGrantAccess(clientID, deviceID, actions, nil)
}

func (m *Manager) SetGrantAccess(clientID, deviceID string, actions []domain.Action, settings *AccessSettings) (domain.AgentGrant, ActionResult, error) {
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
		if (action.OperationProposal() || action == domain.ActionCommandRun) && !serviceAllowed(device) {
			return domain.AgentGrant{}, ActionResult{}, ErrInvalidInput
		}
		if (action.Diagnostic() || action == domain.ActionSystemHealth) && !healthCapable(device) {
			return domain.AgentGrant{}, ActionResult{}, fmt.Errorf("%w: system health requires Linux over SSH", ErrInvalidInput)
		}
		if !action.Grantable() {
			return domain.AgentGrant{}, ActionResult{}, fmt.Errorf("%w: unknown action", ErrInvalidInput)
		}
		if seen[action] {
			continue
		}
		seen[action] = true
		clean = append(clean, action)
	}
	if len(clean) == 0 {
		return domain.AgentGrant{}, ActionResult{}, fmt.Errorf("%w: select at least one action, or revoke the grant to remove access", ErrInvalidInput)
	}
	now := m.clock()
	grant := domain.AgentGrant{ClientID: clientID, DeviceID: deviceID, Actions: clean, UpdatedAt: now}
	grant.AccessRules, err = m.grantRulesLocked(grant, settings)
	if err != nil {
		return domain.AgentGrant{}, ActionResult{}, err
	}
	event := domain.AuditEvent{
		ID: "aud-" + m.newID(), Time: now, Action: "grant_set", DeviceCode: device.Code, ClientCode: client.Code,
		Decision: domain.AuditDecisionAutoAllowed, ResultCode: domain.ResultOK,
	}
	version, voided, err := m.store.ReplaceGrant(grant, event)
	if err != nil {
		return domain.AgentGrant{}, ActionResult{}, err
	}
	grant.PolicyVersion = version
	return grant, ActionResult{PolicyVersion: version, VoidedApprovals: voided, AuditWritten: true}, nil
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
	grant.RevokedAt = now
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
	m.dropInspectionsLocked(deviceID)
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
	m.dropInspectionsLocked(deviceID)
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
			if auditErr := m.recordAction("approval_decide", deviceCode, client.Code, domain.AuditDecisionDenied, domain.ResultError,
				"the approval was refused: "+refusal.Error()); auditErr != nil {
				return approval, fmt.Errorf("%w: the audit record could not be written: %v", refusal, auditErr)
			}
			return approval, refusal
		}
	}
	if approve {
		err = approval.Approve(now)
	} else {
		err = approval.Deny(now)
	}
	if err != nil {
		if auditErr := m.recordAction("approval_decide", deviceCode, client.Code, domain.AuditDecisionDenied, domain.ResultError,
			"the decision was refused: the approval is not pending, expired or canceled"); auditErr != nil {
			return approval, fmt.Errorf("%w: the audit record could not be written: %v", err, auditErr)
		}
		return approval, err
	}
	decision := domain.AuditDecisionApproved
	note := "the operator approved the one-time request"
	if !approve {
		decision = domain.AuditDecisionDenied
		note = "the operator denied the one-time request"
	}
	event := domain.AuditEvent{
		ID:            "aud-" + m.newID(),
		Time:          now,
		ClientCode:    client.Code,
		DeviceCode:    deviceCode,
		Action:        "approval_decide",
		Decision:      decision,
		ResultCode:    domain.ResultOK,
		RequestID:     approval.RequestID,
		PolicyVersion: m.policyVersion(),
		Note:          note,
	}
	if err := m.store.SaveApprovalWithAudit(approval, event); err != nil {
		return domain.Approval{}, err
	}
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
	case approval.Action == domain.ActionCommandRun && !m.describeCommand(&approval):
		return ErrPolicyChanged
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
	if m.tasks.cancel != nil {
		m.tasks.cancel()
	}
	m.commandReviews = nil
	m.tasks.receipts = nil
	m.opQueue = operationQueue{}
	m.accessInbox = nil
	m.fileInbox = nil
	m.stopFlag.Store(true)
	m.clearInspectionsLocked()
	_ = m.cancelPendingChanges()
	now := m.clock()
	cut := 0
	for _, running := range m.active {
		if running.cancel != nil {
			running.cancel()
		}
		if running.conn != nil {
			_ = running.conn.Close()
		}
		cut++
	}
	for _, cancel := range m.operations {
		cancel()
	}
	planPauseErr := m.pauseAllPlansLocked()
	// Cancel open approvals and open onboarding proposals in one atomic
	// SQLite transaction. If either write fails, the stop stays engaged and
	// cleanup stays pending, so ResetEmergencyStop cannot clear the stop
	// before the cleanup really completed.
	voided, canceledList, err := m.store.CancelOpenApprovalsAndProposals("", "", now)
	if err != nil {
		m.cleanupPending = true
		return ActionResult{PolicyVersion: m.policyVersion(), CutCalls: cut, AuditWritten: false,
			AuditError: "the emergency stop cleanup could not be completed"}, fmt.Errorf("control: the emergency stop cleanup could not be completed: %w", err)
	}
	m.cleanupPending = false
	proposalAuditErr := m.auditCanceledProposals(canceledList, now, "the emergency stop was engaged")
	auditErr := m.recordAction("emergency_stop", "", "operator", domain.AuditDecisionBlocked, domain.ResultOK,
		fmt.Sprintf("emergency stop engaged: %d approval(s) were voided, %d onboarding proposal(s) were canceled and %d running call(s) were cut",
			voided, len(canceledList), cut))
	if auditErr == nil {
		auditErr = proposalAuditErr
	}
	result := m.actionResult(voided, cut, auditErr)
	result.CanceledProposals = len(canceledList)
	if planPauseErr != nil {
		return result, fmt.Errorf("control: emergency stop active but schedule suspension was not persisted: %w", planPauseErr)
	}
	return result, nil
}

// ResetEmergencyStop releases the emergency stop. Approvals voided by the
// stop stay void. If a previous emergency-stop cleanup failed, the reset
// retries that cleanup atomically and refuses to clear the stop while the
// cleanup still fails.
func (m *Manager) ResetEmergencyStop() (ActionResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.stop {
		return ActionResult{}, ErrEmergencyStopState
	}
	now := m.clock()
	// Pending file approvals must never revive after releasing a stop.
	if err := m.cancelPendingChanges(); err != nil {
		return ActionResult{}, err
	}
	if m.cleanupPending {
		voided, canceledList, err := m.store.CancelOpenApprovalsAndProposals("", "", now)
		if err != nil {
			return ActionResult{PolicyVersion: m.policyVersion(), AuditWritten: false,
				AuditError: "the emergency stop cleanup is still pending"}, fmt.Errorf("control: the emergency stop cleanup is still pending: %w", err)
		}
		m.cleanupPending = false
		proposalAuditErr := m.auditCanceledProposals(canceledList, now,
			"the emergency stop cleanup was completed on reset")
		m.stop = false
		m.stopFlag.Store(false)
		auditErr := m.recordAction("emergency_stop_reset", "", "operator", domain.AuditDecisionAutoAllowed, domain.ResultOK,
			fmt.Sprintf("emergency stop released after the pending cleanup completed: %d approval(s) were voided and %d onboarding proposal(s) were canceled; the approvals voided by the stop stay void",
				voided, len(canceledList)))
		if auditErr == nil {
			auditErr = proposalAuditErr
		}
		result := m.actionResult(voided, 0, auditErr)
		result.CanceledProposals = len(canceledList)
		return result, nil
	}
	m.stop = false
	m.stopFlag.Store(false)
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
	if client.Paused {
		return client, ErrClientPaused
	}
	return client, nil
}

// --------------------------------------------------------------------------
// agent side
// --------------------------------------------------------------------------

type plan struct {
	countedVersion          string
	directoryID             string
	power                   bool
	command                 RegisteredCommand
	sshStatus               domain.Reachability
	content, policy         string
	owner, fresh, scheduled bool
	revision                string
	cacheLimit              time.Duration
	lane                    *inspectionLane
	signerID                string
	client                  domain.Client
	device                  domain.OnboardDevice
	devicePolicy            domain.DevicePolicy
	action                  domain.Action
	mount                   string
	includeRoot             bool
	service                 string
	file                    domain.RegisteredFile

	running *activeExec
	ctx     context.Context
}

// Call evaluates one tool call for an authenticated client.
func (m *Manager) Call(ctx context.Context, client domain.Client, action domain.Action, args map[string]any) (out domain.CallResult) {
	defer func() { out = decorateCallResult(action, out) }()
	started := time.Now()
	m.mu.Lock()
	now := m.clock()
	res, deviceCode, next := m.gateLocked(ctx, client, action, args, now)
	return m.dispatchLocked(res, deviceCode, next, started, now)
}

// dispatchLocked takes ownership of m.mu. Both owner and Agent inspections
// require a durable start event, including requests served from memory.
func (m *Manager) dispatchLocked(res domain.CallResult, deviceCode string, next *plan, started, now time.Time) domain.CallResult {
	startID := ""
	if next != nil {
		// Write a durable start record directly into audit_events before the
		// remote command is dispatched. A failure here fails closed: the tool
		// is never executed.
		clientCode := next.client.Code
		if next.owner {
			clientCode = "operator"
		}
		start := domain.AuditEvent{
			ID:            "aud-" + m.newID(),
			Time:          now,
			ClientCode:    clientCode,
			DeviceCode:    deviceCode,
			Action:        auditActionFor(res.Action),
			Decision:      domain.AuditDecisionAutoAllowed,
			ResultCode:    "",
			RequestID:     res.RequestID,
			PolicyVersion: m.policyVersion(),
			Note:          "call started: the gate allowed the fixed read-only command to run",
		}
		if next.action == domain.ActionCommandRun {
			start.Note = "approved command " + next.command.ID
			start.Decision = domain.AuditDecisionApproved
		}
		if next.scheduled {
			start.Note = "scheduled inspection started"
		}
		if err := m.record(start); err != nil {
			delete(m.active, next.running.id)
			if next.running.cancel != nil {
				next.running.cancel()
			}
			res.OK = false
			res.ResultCode = domain.ResultAuditUnavailable
			res.Decision = domain.AuditDecisionBlocked
			res.Message = "the audit start record could not be written, so the call was refused before anything ran on the managed device"
			res.AuditWritten = false
			m.mu.Unlock()
			return res
		}
		startID = start.ID
	} else {
		res.AuditWritten = m.recordCall(res, deviceCode, started) == nil && res.ResultCode != domain.ResultAuditUnavailable
		// A repeated request shares the original petition. Roll back only
		// a newly created petition if its first audit write failed.
		if res.Action == domain.ActionRequestAccess && res.OK {
			if p := m.accessInbox[res.RequestID]; p != nil && !p.audited {
				if res.AuditWritten {
					p.audited = true
				} else {
					delete(m.accessInbox, res.RequestID)
					res.RequestID = ""
				}
			}
		}
		if !res.AuditWritten && res.OK {
			if res.Action.FileProposal() {
				delete(m.fileInbox, res.RequestID)
			}
			if res.Action == domain.ActionTaskCreate && m.tasks.cancel != nil {
				m.tasks.cancel()
			}
			res.OK = false
			res.Data = nil
			res.ResultCode = domain.ResultAuditUnavailable
			if res.Action.OperationProposal() {
				delete(m.opQueue.items, res.RequestID)
			}
			res.Message = "audit write failed"
			res.Decision = domain.AuditDecisionBlocked
		}
	}
	m.mu.Unlock()

	if next != nil {
		defer m.finish(next)
		if next.lane != nil {
			return m.runInspection(next, res, startID, started)
		}
		res = m.execute(next, res)
		if res.OK && res.Approval != nil {
			res.Decision = domain.AuditDecisionApproved
		}
		finalErr := m.finalizeCall(startID, res, deviceCode, started)
		res.AuditWritten = finalErr == nil
		if finalErr != nil {
			if res.Message == "" {
				res.Message = "the call completed but the final audit record could not be written"
			} else {
				res.Message += "; the final audit record could not be written"
			}
		}
		return res
	}

	return res
}

func auditActionFor(action domain.Action) string {
	if action.KnownLocal() {
		return string(action)
	}
	return string(domain.ActionUnknownTool)
}

func (m *Manager) finalizeCall(startID string, res domain.CallResult, deviceCode string, started time.Time) error {
	clientCode := ""
	if res.Client == "operator" {
		clientCode = "operator"
	}
	if client, err := m.store.Client(string(res.Client)); err == nil {
		clientCode = client.Code
	}
	return m.store.FinalizeAudit(domain.AuditEvent{
		ID:            startID,
		Time:          m.clock(),
		ClientCode:    clientCode,
		DeviceCode:    deviceCode,
		Action:        auditActionFor(res.Action),
		Decision:      res.Decision,
		ResultCode:    res.ResultCode,
		RequestID:     res.RequestID,
		PolicyVersion: m.policyVersion(),
		DurationMS:    time.Since(started).Milliseconds(),
		Note:          res.Message,
	})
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
		Action:        auditActionFor(res.Action),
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
	normalizedAction := action
	if !action.KnownLocal() {
		normalizedAction = domain.ActionUnknownTool
	}
	res := domain.CallResult{
		Action:     normalizedAction,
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
		if action.KnownOnboarding() {
			return deny(domain.ResultDeniedEmergencyStop, domain.AuditDecisionBlocked,
				"emergency stop is engaged: no onboarding co-pilot call may run")
		}
		return deny(domain.ResultBlockedEmergencyStop, domain.AuditDecisionBlocked,
			"emergency stop is engaged: no new call may run")
	}
	if action != domain.ActionTaskCancel && !m.store.AuditWritable() {
		return deny(domain.ResultAuditUnavailable, domain.AuditDecisionBlocked,
			"the audit record could not be written, so the call was refused before anything ran on the managed device")
	}
	if !action.KnownLocal() {
		return deny(domain.ResultUnknownTool, domain.AuditDecisionDenied, "unknown tool")
	}
	// Local read tools accept an optional explicit single-use selector.
	// Keep it out of normalized arguments and leave demo contracts unchanged.
	explicitRequestID := ""
	if _, present := args["approval_request_id"]; present && (action.ConfigurableRead() || action == domain.ActionCommandRun) {
		explicitRequestID = strings.TrimSpace(stringArg(args, "approval_request_id"))
		if explicitRequestID == "" {
			return deny(domain.ResultInvalidArgs, domain.AuditDecisionDenied, "an explicit approval id cannot be empty")
		}
		args = maps.Clone(args)
		delete(args, "approval_request_id")
	}
	force := false
	if raw, present := args["fresh"]; present && action.Inspection() {
		var ok bool
		force, ok = raw.(bool)
		if !ok {
			return deny(domain.ResultInvalidArgs, domain.AuditDecisionDenied, "fresh must be a boolean")
		}
		args = maps.Clone(args)
		delete(args, "fresh")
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
	if fresh.Paused {
		return deny(domain.ResultDeniedClientPaused, domain.AuditDecisionDenied, "the client credential is paused")
	}
	if action.KnownOnboarding() {
		return m.onboardingCallLocked(fresh, action, args, now, res)
	}
	if action == domain.ActionRequestAccess || action == domain.ActionAccessStatus {
		return m.petitionLocked(fresh, action, args, res, now)
	}
	if action == domain.ActionChangeStatus && strings.HasPrefix(stringArg(args, "request_id"), "sftp-") {
		return m.fileStatusLocked(fresh, stringArg(args, "request_id"), res)
	}
	if action == domain.ActionChangeStatus {
		c, err := m.store.ChangeRequest(stringArg(args, "request_id"))
		if err != nil || c.ClientID != fresh.ID {
			return deny(domain.ResultChangeNotFound, domain.AuditDecisionDenied, "No matching change.")
		}
		m.refreshChange(&c)
		res.OK = true
		res.ResultCode = domain.ResultOK
		res.Decision = domain.AuditDecisionAutoAllowed
		res.RequestID = c.RequestID
		res.Data = changeData(c)
		return res, c.DeviceCode, nil
	}
	if action == domain.ActionTaskCreate || action == domain.ActionTaskStatus || action == domain.ActionTaskCancel {
		return m.agentTaskLocked(fresh, action, args, res, now)
	}
	if action == domain.ActionApprovalStatus && strings.HasPrefix(stringArg(args, "request_id"), "ops-") {
		return m.operationStatusLocked(fresh, stringArg(args, "request_id"), res)
	}
	if action == domain.ActionApprovalStatus {
		a, err := m.store.ApprovalByID(stringArg(args, "request_id"))
		if err != nil || string(a.Client) != fresh.ID {
			return deny(domain.ResultDeniedNotAuthorized, domain.AuditDecisionDenied, "No matching approval.")
		}
		state := string(a.Decision)
		switch {
		case a.Consumed():
			state = "consumed"
		case a.Canceled() || a.Decision == domain.DecisionDenied:
		case a.Expired(now):
			state = "expired"
		case a.PolicyVersion != m.policyVersion():
			state = "invalidated"
		}
		res.OK = true
		res.Decision = domain.AuditDecisionAutoAllowed
		res.ResultCode = domain.ResultOK
		res.Data = map[string]any{"requestId": a.RequestID, "status": state, "expiresAt": a.ExpiresAt.Format(time.RFC3339)}
		return res, a.DeviceCode, nil
	}
	if action == domain.ActionCapabilities || action == domain.ActionCommandList {
		preview, err := m.previewLocked(fresh)
		if err != nil {
			return deny(domain.ResultError, domain.AuditDecisionFailed, "Cannot load permissions.")
		}
		devices, _ := preview["devices"].([]map[string]any)
		for _, d := range devices {
			if d["deviceId"] != stringArg(args, "device_id") {
				continue
			}
			if action == domain.ActionCommandList {
				ops, _ := d["operations"].([]map[string]any)
				for _, op := range ops {
					if op["action"] == string(domain.ActionCommandRun) && op["available"] == true {
						res.Data = map[string]any{"commands": op["commands"]}
					}
				}
				if res.Data == nil {
					break
				}
			} else {
				res.Data = map[string]any{"devices": []map[string]any{d}}
			}
			res.OK = true
			res.ResultCode = domain.ResultOK
			res.Decision = domain.AuditDecisionAutoAllowed
			return res, d["code"].(string), nil
		}
		return deny(domain.ResultDeniedNotAuthorized, domain.AuditDecisionDenied, "No matching permission.")
	}
	if action == domain.ActionConnectionCheck {
		data, err := m.connectionCheckLocked(fresh)
		if err != nil {
			return deny(domain.ResultError, domain.AuditDecisionFailed, "the connection self-check could not be built")
		}
		res.OK = true
		res.ResultCode = domain.ResultOK
		res.Decision = domain.AuditDecisionAutoAllowed
		res.Message = "connection self-check passed; visible devices and allowed operations are previewed"
		res.Data = data
		return res, deviceCode, nil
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
	if device.Paused {
		return deny(domain.ResultDeniedDevicePaused, domain.AuditDecisionDenied,
			"access to this device is paused by the operator")
	}
	if !device.Adoption.Executable() {
		return deny(domain.ResultDeniedDeviceNotManaged, domain.AuditDecisionDenied,
			"the device is not in the managed state")
	}
	devicePolicy, err := m.devicePolicyLocked(deviceID)
	if err != nil {
		return deny(domain.ResultError, domain.AuditDecisionFailed, "the preset whitelist could not be read")
	}

	if action.FileProposal() {
		return m.proposeFileLocked(fresh, device, grant, action, args, res)
	}
	if action.OperationProposal() {
		return m.proposeOperationLocked(fresh, device, devicePolicy, args, res)
	}
	next := &plan{client: fresh, device: device, devicePolicy: devicePolicy, action: action, fresh: force}
	switch action {
	case domain.ActionCommandRun:
		cmd, ok := m.lookupCommand(device, stringArg(args, "command_id"))
		if !ok {
			return deny(domain.ResultNotFound, domain.AuditDecisionDenied, "command not registered")
		}
		next.command, next.policy = cmd, m.policyVersion()
		normalized = cmd.binding(device)
	case domain.ActionDirectory:
		rule, ok := grant.Rule(action, "")
		if !ok || !serviceAllowed(device) || rule.RootID == "" {
			return deny(domain.ResultDeniedNotAuthorized, domain.AuditDecisionDenied, "directory access denied")
		}
		if _, ok := m.fileRoot(device, rule.RootID); !ok {
			return deny(domain.ResultDeniedNotAuthorized, domain.AuditDecisionDenied, "directory access denied")
		}
		next.directoryID, next.fresh = rule.RootID, true
	case domain.ActionHardware, domain.ActionProcesses, domain.ActionLogs:
		if !healthCapable(device) {
			return deny(domain.ResultDeniedHealthUnsupported, domain.AuditDecisionDenied, "Linux SSH required")
		}
		next.fresh = true
	case domain.ActionHistory, domain.ActionNetwork, domain.ActionAlerts, domain.ActionServices, domain.ActionDeviceProfile:
		// A ledger-only read still observes the configured approval mode.
	case domain.ActionSystemHealth:
		if !healthCapable(device) {
			return deny(domain.ResultDeniedHealthUnsupported, domain.AuditDecisionDenied, "system health requires Linux over SSH")
		}
		// System health must not expose disk metrics across a stricter disk rule.
		diskMode := grant.ReadMode(domain.ActionDiskUsage, "", now)
		next.includeRoot = (diskMode == domain.AccessPermanent || diskMode == domain.AccessTimed) && devicePolicy.AllowsMount("/")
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
		next.mount = mount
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
		next.service = service
	case domain.ActionFileRead, domain.ActionFileDownload, domain.ActionConfigUpdate:
		ref := strings.TrimSpace(stringArg(args, "file_ref"))
		if !validFileRef(ref) {
			return deny(domain.ResultDeniedFileNotAllowed, domain.AuditDecisionDenied,
				"file_ref must be an opaque registered file reference, not a path")
		}
		if !fileCapable(device) {
			return deny(domain.ResultDeniedFileUnsupported, domain.AuditDecisionDenied,
				"registered file reads are only available for Linux SSH devices")
		}
		file, err := m.store.RegisteredFile(deviceID, ref)
		if errors.Is(err, store.ErrNotFound) {
			return deny(domain.ResultDeniedFileNotAllowed, domain.AuditDecisionDenied,
				"the file reference is not registered for this device")
		}
		if err != nil {
			return deny(domain.ResultError, domain.AuditDecisionFailed, "the registered file could not be read from the ledger")
		}
		content, _ := args["content"].(string)
		if action == domain.ActionConfigUpdate && !pilotFile(file) {
			return deny(domain.ResultDeniedChangeNotAllowed, domain.AuditDecisionDenied, "This file is read-only.")
		}
		next.file, next.content, next.policy = file, content, m.policyVersion()
		if action == domain.ActionConfigUpdate {
			// The separate preview/commit flow always requires local approval.
			return res, deviceCode, m.startLocked(ctx, next)
		}
	default:
		return deny(domain.ResultUnknownTool, domain.AuditDecisionDenied, "unknown tool")
	}
	mode := grant.ReadMode(action, next.service, now)
	if action == domain.ActionCommandRun {
		mode = domain.AccessAsk
	}
	if mode == domain.AccessDeny {
		return deny(domain.ResultDeniedNotAuthorized, domain.AuditDecisionDenied, "this read permission is denied or expired")
	}
	// An explicit id must never fall back to automatic authorization.
	if mode == domain.AccessAsk || explicitRequestID != "" {
		approval, code, approvalErr := m.approvalGateLocked(fresh, device, action, normalized, explicitRequestID, now)
		if approvalErr != nil {
			if errors.Is(approvalErr, store.ErrAuditWrite) {
				return deny(domain.ResultAuditUnavailable, domain.AuditDecisionBlocked,
					"the one-time approval request could not be recorded because its audit record could not be written")
			}
			return deny(domain.ResultError, domain.AuditDecisionFailed,
				"the one-time approval request could not be durably recorded with its audit event")
		}
		if code != domain.ResultNotFound {
			res.RequestID = approval.RequestID
			res.Approval = approval
		}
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
		case domain.ResultNotFound:
			return deny(domain.ResultNotFound, domain.AuditDecisionDenied,
				"no matching approval request exists")
		default:
			return deny(code, domain.AuditDecisionFailed, "the approval could not be evaluated")
		}
	}
	// A read consumes a slot on admission, including cache hits. A disconnect
	// or an execution error cannot make a used slot available again.
	if mode == domain.AccessLimited {
		if grant.PolicyVersion == "" || !m.store.ConsumeRead(grant, action, next.service) {
			return deny(domain.ResultDeniedPolicyChanged, domain.AuditDecisionBlocked, "Read allowance changed. Refresh permissions.")
		}
		next.countedVersion = grant.PolicyVersion
	}
	if action.Insight() {
		data, err := m.insightsLocked(device, devicePolicy, action)
		if err != nil {
			return deny(domain.ResultError, domain.AuditDecisionFailed, "Could not read local inspection records.")
		}
		res.OK = true
		res.Data = data
		res.ResultCode = domain.ResultOK
		res.Decision = domain.AuditDecisionAutoAllowed
		if res.Approval != nil {
			res.Decision = domain.AuditDecisionApproved
		}
		return res, deviceCode, nil
	}
	if action == domain.ActionDeviceProfile {
		res.OK = true
		res.ResultCode = domain.ResultOK
		res.Decision = domain.AuditDecisionAutoAllowed
		if res.Approval != nil {
			res.Decision = domain.AuditDecisionApproved
		}
		res.Data = map[string]any{"device": m.profileLocked(device, m.effectiveGrant(device, grant, devicePolicy, now), devicePolicy)}
		return res, deviceCode, nil
	}
	return res, deviceCode, m.startLocked(ctx, next)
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
	running := &activeExec{
		id: "run-" + m.newID(),
		activity: Activity{
			DeviceID: next.device.ID, ClientID: next.client.ID,
			Action: next.action, Scheduled: next.scheduled,
		},
	}
	if (next.action.Diagnostic() || next.action.Inspection()) && deviceProtocol(next.device) == domain.ProtocolSSH {
		running.inspectID = next.device.ID
		next.policy = m.policyVersion()
		next.lane = m.laneLocked(next.device)
	}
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
		policy, err := m.devicePolicyLocked(device.ID)
		if err != nil {
			return nil, err
		}
		grant = m.effectiveGrant(device, grant, policy, m.clock())
		if len(grant.Actions) == 0 {
			continue
		}
		out = append(out, map[string]any{
			"deviceId":     device.ID,
			"code":         device.Code,
			"alias":        safeAgentAlias(device.Alias, device.Code),
			"label":        safeAgentAlias(device.Alias, device.Code),
			"platform":     safePlatform(device.Platform),
			"adoption":     device.Adoption,
			"reachability": m.agentReachabilityLocked(device),
			"paused":       device.Paused,
			"actions":      actionsOrEmpty(grant.Actions),
		})
	}
	return out, nil
}

// safeAgentAlias projects a device alias at the agent boundary. Free-form
// operator aliases are kept strictly inside the local Web Console, so every
// agent-facing view uses the pseudonymous device code as both alias and label.
func safeAgentAlias(_, code string) string {
	return code
}

func (m *Manager) profileLocked(device domain.OnboardDevice, grant domain.AgentGrant, devicePolicy domain.DevicePolicy) map[string]any {
	profile := map[string]any{
		"deviceId":            device.ID,
		"code":                device.Code,
		"alias":               safeAgentAlias(device.Alias, device.Code),
		"label":               safeAgentAlias(device.Alias, device.Code),
		"platform":            safePlatform(device.Platform),
		"adoption":            device.Adoption,
		"reachability":        m.agentReachabilityLocked(device),
		"paused":              device.Paused,
		"actions":             actionsOrEmpty(grant.Actions),
		"allowedMountCount":   len(devicePolicy.AllowedMounts),
		"allowedServiceCount": len(devicePolicy.AllowedServices),
		"readOnly":            true,
		"limits": map[string]any{
			"maxOutputBytes": executor.DefaultMaxOutput,
			"timeoutSeconds": int(m.exec.Timeout().Seconds()),
		},
	}
	if grant.Allows(domain.ActionFileRead) || grant.Allows(domain.ActionFileDownload) || grant.Allows(domain.ActionConfigUpdate) {
		files := make([]map[string]any, 0, 2)
		if fileCapable(device) {
			if registered, err := m.store.RegisteredFiles(device.ID); err == nil {
				for _, file := range registered {
					if !grant.Allows(domain.ActionFileRead) && !grant.Allows(domain.ActionFileDownload) && !pilotFile(file) {
						continue
					}
					files = append(files, map[string]any{
						"fileRef": file.Ref, "canPropose": grant.Allows(domain.ActionConfigUpdate) && pilotFile(file),
						"label": audit.SanitizeText(file.Label),
					})
				}
			}
		}
		profile["files"] = files
	}
	return profile
}

// safeFilesystemClass maps a raw remote filesystem column to a closed,
// agent-safe category. Raw device paths, UNC shares and user@host strings are
// never returned.
func safeFilesystemClass(raw string) string {
	lower := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case lower == "":
		return "local-disk"
	case strings.HasPrefix(lower, "//"), strings.HasPrefix(lower, "\\\\"),
		strings.Contains(lower, ":/"), strings.Contains(lower, "@"),
		strings.HasPrefix(lower, "nfs"), strings.HasPrefix(lower, "cifs"),
		strings.HasPrefix(lower, "smb"), strings.HasPrefix(lower, "afp"):
		return "network-share"
	}
	switch lower {
	case "tmpfs", "devtmpfs", "proc", "sysfs", "overlay", "none", "efivarfs",
		"cgroup", "cgroup2", "mqueue", "devpts", "securityfs", "debugfs",
		"tracefs", "pstore", "bpf", "autofs", "shm", "ramfs", "fusectl",
		"configfs", "hugetlbfs", "binfmt_misc", "nsfs", "rpc_pipefs",
		"selinuxfs", "devfs":
		return "virtual-fs"
	}
	if strings.HasPrefix(lower, "/dev/") || strings.HasPrefix(lower, "block") ||
		strings.HasPrefix(lower, "uuid=") || strings.HasPrefix(lower, "partuuid=") {
		return "block-device"
	}
	return "local-disk"
}

// standardMountProjection keeps only exact closed standard system roots and
// bare Windows drive roots intact. Every custom subpath is refused here and
// mapped to an opaque handle by projectMountHandles.
func standardMountProjection(mount string) (string, bool) {
	trimmed := strings.TrimSpace(mount)
	switch trimmed {
	case "/", "/var", "/boot", "/usr", "/opt", "/data", "/srv", "/mnt",
		"/etc", "/home", "/storage", "/sdcard":
		return trimmed, true
	}
	if len(trimmed) == 2 && trimmed[1] == ':' {
		drive := trimmed[0]
		if drive >= 'a' && drive <= 'z' {
			drive -= 'a' - 'A'
		}
		if drive >= 'A' && drive <= 'Z' {
			return string(drive) + ":", true
		}
	}
	if len(trimmed) == 3 && trimmed[1] == ':' && (trimmed[2] == '\\' || trimmed[2] == '/') {
		drive := trimmed[0]
		if drive >= 'a' && drive <= 'z' {
			drive -= 'a' - 'A'
		}
		if drive >= 'A' && drive <= 'Z' {
			return string(drive) + ":", true
		}
	}
	if isOpaqueMountHandle(trimmed) {
		return trimmed, true
	}
	return "", false
}

func isOpaqueMountHandle(value string) bool {
	const prefix = "custom-mount-"
	if !strings.HasPrefix(value, prefix) || len(value) == len(prefix) {
		return false
	}
	for _, r := range value[len(prefix):] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// projectMountHandles maps every custom mount subpath to a deterministic
// opaque custom-mount-N handle sorted by the original path, so personal names
// inside mount paths never cross the agent boundary.
func projectMountHandles(rawMounts []string) []string {
	out := make([]string, len(rawMounts))
	unique := map[string]bool{}
	for _, raw := range rawMounts {
		if _, ok := standardMountProjection(raw); ok {
			continue
		}
		unique[strings.TrimSpace(raw)] = true
	}
	ordered := make([]string, 0, len(unique))
	for value := range unique {
		ordered = append(ordered, value)
	}
	sort.Strings(ordered)
	assigned := make(map[string]string, len(ordered))
	for index, value := range ordered {
		assigned[value] = fmt.Sprintf("custom-mount-%d", index+1)
	}
	for index, raw := range rawMounts {
		if standard, ok := standardMountProjection(raw); ok {
			out[index] = standard
		} else {
			out[index] = assigned[strings.TrimSpace(raw)]
		}
	}
	return out
}

// safeMountProjection returns the standard root verbatim, an existing opaque
// handle unchanged, and otherwise a deterministic opaque handle.
func safeMountProjection(mount string) string {
	if standard, ok := standardMountProjection(mount); ok {
		return standard
	}
	return "custom-mount-1"
}

func actionsOrEmpty(actions []domain.Action) []domain.Action {
	if actions == nil {
		return []domain.Action{}
	}
	return actions
}

func safeServiceState(state string) string {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "active", "inactive", "failed", "activating", "deactivating", "reloading":
		return strings.ToLower(strings.TrimSpace(state))
	default:
		return "unknown"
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
//
// When the caller supplies an explicit approval_request_id, only that exact
// approval is considered and any terminal (consumed, expired, denied or
// canceled) record stays rejected. A normal request without an explicit id
// reuses an active approval for the same binding and otherwise opens a fresh
// pending request when every prior matching approval is terminal.
func (m *Manager) approvalGateLocked(client domain.Client, device domain.OnboardDevice, action domain.Action, normalized, explicitRequestID string, now time.Time) (*domain.Approval, domain.ResultCode, error) {
	approvals, err := m.store.Approvals()
	if err != nil {
		return &domain.Approval{}, domain.ResultError, err
	}
	version := m.policyVersion()
	clientID := domain.ClientID(client.ID)

	if explicitRequestID != "" {
		var target *domain.Approval
		for index := len(approvals) - 1; index >= 0; index-- {
			if approvals[index].RequestID == explicitRequestID {
				found := approvals[index]
				target = &found
				break
			}
		}
		if target == nil || !target.Matches(clientID, device.ID, action, normalized) {
			return &domain.Approval{}, domain.ResultNotFound, nil
		}
		if target.PolicyVersion != version {
			return target, domain.ResultDeniedPolicyChanged, nil
		}
		switch {
		case target.Canceled():
			return target, domain.ResultDeniedApprovalDenied, nil
		case target.Consumed():
			return target, domain.ResultDeniedApprovalReplay, nil
		case target.Expired(now):
			return target, domain.ResultDeniedApprovalExpired, nil
		case target.Decision == domain.DecisionPending:
			return target, domain.ResultApprovalPending, nil
		case target.Decision == domain.DecisionDenied:
			return target, domain.ResultDeniedApprovalDenied, nil
		case target.Decision == domain.DecisionApproved:
			consumed, consumeErr := m.store.ConsumeApproval(target.RequestID, version, now)
			if consumeErr != nil {
				return target, domain.ResultError, consumeErr
			}
			if !consumed {
				return target, domain.ResultDeniedApprovalReplay, nil
			}
			target.ConsumedAt = now
			return target, domain.ResultOK, nil
		default:
			return target, domain.ResultError, nil
		}
	}

	var stale *domain.Approval
	for index := len(approvals) - 1; index >= 0; index-- {
		candidate := approvals[index]
		if candidate.Canceled() || !candidate.Matches(clientID, device.ID, action, normalized) {
			continue
		}
		if candidate.PolicyVersion != version {
			if stale == nil && !candidate.Consumed() && !candidate.Expired(now) &&
				(candidate.Decision == domain.DecisionPending || candidate.Decision == domain.DecisionApproved) {
				copied := candidate
				stale = &copied
			}
			continue
		}
		switch {
		case candidate.Consumed(), candidate.Expired(now):
			continue
		case candidate.Decision == domain.DecisionDenied:
			continue
		case candidate.Decision == domain.DecisionPending:
			copied := candidate
			return &copied, domain.ResultApprovalPending, nil
		case candidate.Decision == domain.DecisionApproved:
			if action == domain.ActionCommandRun {
				return &candidate, domain.ResultApprovalPending, nil
			}
			consumed, consumeErr := m.store.ConsumeApproval(candidate.RequestID, version, now)
			if consumeErr != nil {
				return &candidate, domain.ResultError, consumeErr
			}
			if consumed {
				candidate.ConsumedAt = now
				return &candidate, domain.ResultOK, nil
			}
			continue
		}
	}
	if stale != nil {
		// The policy changed after the request was opened: the old record is
		// voided so it can never be approved or consumed, and a fresh request
		// under the current policy is opened instead.
		if stale.Cancel(now) == nil {
			if saveErr := m.store.SaveApproval(*stale); saveErr != nil {
				return &domain.Approval{}, domain.ResultError, saveErr
			}
		}
	}
	created, err := m.newApprovalLocked(client, device, action, normalized, version, now)
	if err != nil {
		return &domain.Approval{}, domain.ResultError, err
	}
	return created, domain.ResultApprovalPending, nil
}

func (m *Manager) newApprovalLocked(client domain.Client, device domain.OnboardDevice, action domain.Action, normalized, version string, now time.Time) (*domain.Approval, error) {
	approval := domain.Approval{
		RequestID:      "req-" + m.newID(),
		Client:         domain.ClientID(client.ID),
		DeviceID:       device.ID,
		DeviceCode:     device.Code,
		Action:         action,
		NormalizedArgs: normalized,
		PolicyVersion:  version,
		CreatedAt:      now,
		ExpiresAt:      now.Add(m.ttl),
		SingleUse:      true,
		Decision:       domain.DecisionPending,
	}
	event := domain.AuditEvent{
		ID:            "aud-" + m.newID(),
		Time:          now,
		ClientCode:    client.Code,
		DeviceCode:    device.Code,
		Action:        "approval_request",
		RequestID:     approval.RequestID,
		Decision:      domain.AuditDecisionApprovalPending,
		ResultCode:    domain.ResultApprovalPending,
		PolicyVersion: version,
		Note:          "a one-time approval request was recorded",
	}
	if err := m.store.SaveApprovalWithAudit(approval, event); err != nil {
		return nil, err
	}
	return &approval, nil
}

func (m *Manager) execute(next *plan, res domain.CallResult) domain.CallResult {
	protocol := deviceProtocol(next.device)
	target := executor.Target{
		Address:    next.device.Address,
		Port:       next.device.Port,
		Username:   next.device.Username,
		SSHProfile: next.device.SSHProfile,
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
	if next.scheduled && next.action == domain.ActionFileRead {
		m.mu.Lock()
		current := m.inputCurrentLocked(next)
		m.mu.Unlock()
		if !current {
			return inspectionRefused(res)
		}
	}
	if next.action == domain.ActionCommandRun {
		return m.executeCommand(next, target, res)
	}
	hooks := executor.Hooks{OnConn: func(conn io.Closer) { m.attach(next.running, conn) }}
	if next.lane != nil {
		target.SSHStatus = &next.sshStatus
		next.signerID = sshclient.Fingerprint(target.Signer.PublicKey())
		m.mu.Lock()
		if !m.currentLocked(next, res.Approval != nil) {
			m.mu.Unlock()
			return inspectionRefused(res)
		}
		if res.Approval == nil {
			hooks.Inspections = &next.lane.pool
			if !next.fresh {
				if hit, ok := next.cached(m.clock()); ok {
					m.mu.Unlock()
					res.OK, res.ResultCode, res.Decision = true, domain.ResultOK, domain.AuditDecisionAutoAllowed
					res.Data, res.SampledAtUnixMS, res.Cached = hit.data, hit.at.UnixMilli(), true
					return res
				}
			}
		}
		m.mu.Unlock()
	}

	if next.action.Diagnostic() {
		return m.diagnose(next, target, hooks, res)
	}
	switch next.action {
	case domain.ActionSystemHealth:
		health, err := m.exec.SystemHealth(next.ctx, target, hooks, next.includeRoot)
		if err != nil {
			return m.failExec(res, err, "the fixed system health probe failed or returned incomplete data")
		}
		res.OK = true
		res.ResultCode = domain.ResultOK
		res.Decision = domain.AuditDecisionAutoAllowed
		res.Data = map[string]any{"deviceId": next.device.ID, "code": next.device.Code, "health": health}
		return res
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
		rawMounts := make([]string, len(filtered))
		for index, volume := range filtered {
			rawMounts[index] = volume.Mount
		}
		mountHandles := projectMountHandles(rawMounts)
		if next.owner {
			// Keep custom identifiers stable when a volume is offline.
			handles := projectMountHandles(next.devicePolicy.AllowedMounts)
			byMount := map[string]string{}
			for i, mount := range next.devicePolicy.AllowedMounts {
				byMount[mount] = handles[i]
			}
			for i, mount := range rawMounts {
				mountHandles[i] = byMount[mount]
			}
		}
		projectedVolumes := make([]map[string]any, 0, len(filtered))
		for index, volume := range filtered {
			projectedVolumes = append(projectedVolumes, map[string]any{
				"mount":       mountHandles[index],
				"filesystem":  safeFilesystemClass(volume.Filesystem),
				"totalBytes":  volume.TotalBytes,
				"usedBytes":   volume.UsedBytes,
				"usedPercent": volume.UsedPercent,
			})
		}
		res.OK = true
		res.ResultCode = domain.ResultOK
		res.Decision = domain.AuditDecisionAutoAllowed
		res.Data = map[string]any{"deviceId": next.device.ID, "code": next.device.Code, "volumes": projectedVolumes}
		return res
	case domain.ActionServiceHealth:
		service, err := m.exec.ServiceHealth(next.ctx, target, next.service, hooks)
		if err != nil {
			return m.failExec(res, err, "the fixed service status command failed")
		}
		res.OK = true
		res.ResultCode = domain.ResultOK
		res.Decision = domain.AuditDecisionAutoAllowed
		state := safeServiceState(service.State)
		res.Data = map[string]any{
			"deviceId": next.device.ID,
			"code":     next.device.Code,
			"service": map[string]any{
				"name":    audit.SanitizeText(service.Name),
				"state":   state,
				"enabled": service.Enabled,
				"healthy": state == "active",
			},
		}
		return res
	case domain.ActionFileRead, domain.ActionFileDownload, domain.ActionConfigUpdate:
		snapshot, err := m.exec.ReadRegisteredFile(next.ctx, target, next.file.Path, domain.MaxRegisteredFileBytes, hooks)
		if err != nil {
			return m.failExec(res, err, "the registered file read failed")
		}
		if next.action == domain.ActionConfigUpdate {
			c, err := m.stage(next, snapshot, "")
			if err != nil {
				res.ResultCode = domain.ResultDeniedChangeNotAllowed
				res.Decision = domain.AuditDecisionDenied
				res.Message = "Check the file, permissions and pending requests in the local console."
				return res
			}
			res.OK = true
			res.ResultCode = domain.ResultOK
			res.Decision = domain.AuditDecisionApprovalPending
			res.RequestID = c.RequestID
			res.Data = changeData(c)
			res.Outcome = domain.OutcomePendingApproval
			res.Message = "Await local approval. Use change_status without resubmitting."
			return res
		}
		data := map[string]any{
			"deviceId":  next.device.ID,
			"code":      next.device.Code,
			"fileRef":   next.file.Ref,
			"label":     audit.SanitizeText(next.file.Label),
			"sha256":    snapshot.SHA256,
			"sizeBytes": snapshot.Size,
			"encoding":  "utf-8",
			"content":   string(snapshot.Content),
		}
		if next.action == domain.ActionFileDownload {
			data["delivery"] = "download"
			data["contentBase64"] = base64.StdEncoding.EncodeToString(snapshot.Content)
		} else {
			data["delivery"] = "inline"
		}
		res.OK = true
		res.ResultCode = domain.ResultOK
		res.Decision = domain.AuditDecisionAutoAllowed
		res.Message = "one locally registered text file was read over the pinned connection; content is not written to the audit trail"
		res.Data = data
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
	switch {
	case errors.Is(err, sshclient.ErrFileTooLarge):
		res.ResultCode = domain.ResultFileTooLarge
		res.Decision = domain.AuditDecisionFailed
		res.Message = "the registered file exceeds the small text file limit"
		return res
	case errors.Is(err, sshclient.ErrFileInvalidText):
		res.ResultCode = domain.ResultFileInvalidContent
		res.Decision = domain.AuditDecisionFailed
		res.Message = "the registered file is not ordinary UTF-8 text"
		return res
	case errors.Is(err, sshclient.ErrFileSymlink), errors.Is(err, sshclient.ErrFileNotRegular):
		res.ResultCode = domain.ResultDeniedSymlink
		res.Decision = domain.AuditDecisionBlocked
		res.Message = "the registered path is a symlink or not a regular file; the read was refused"
		return res
	case errors.Is(err, sshclient.ErrFileNotFound), errors.Is(err, sshclient.ErrFileUnreadable):
		res.ResultCode = domain.ResultFileNotFound
		res.Decision = domain.AuditDecisionFailed
		res.Message = "the registered file is missing or unreadable on the device"
		return res
	case errors.Is(err, executor.ErrFileUnsupported):
		res.ResultCode = domain.ResultDeniedFileUnsupported
		res.Decision = domain.AuditDecisionBlocked
		res.Message = "registered file reads are only available for Linux SSH devices"
		return res
	}
	res.ResultCode = domain.ResultError
	res.Decision = domain.AuditDecisionFailed
	res.Message = note
	return res
}

// Activity is the local console's view of one executing control operation.
// Never project arguments, connection details, file names or results here.
type Activity struct {
	DeviceID  string        `json:"deviceId"`
	ClientID  string        `json:"clientId,omitempty"`
	Action    domain.Action `json:"action"`
	Scheduled bool          `json:"scheduled,omitempty"`
}

// CurrentActivity only observes the in-memory executor registry. A queued
// request, a cache hit and an idle pooled connection have no attached call.
func (m *Manager) CurrentActivity() []Activity {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Activity, 0, len(m.active))
	if !m.stop {
		for _, running := range m.active {
			if running.conn != nil {
				out = append(out, running.activity)
			}
		}
	}
	return out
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
