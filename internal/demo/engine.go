// Package demo implements the in-memory demo engine.
//
// The engine is the only place where demo authorization decisions are made.
// It owns synthetic devices, preset client grants, one-time approvals and the
// redacted audit trail. It never opens a socket, never reads a file outside
// its embedded fixture and never touches ~/.ssh: a demo instance cannot
// trigger a real network connection by construction.
package demo

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/lba0zi/hometower/internal/audit"
	"github.com/lba0zi/hometower/internal/domain"
)

// PolicyVersion identifies the demo policy that created an approval.
const PolicyVersion = "m0-demo-1"

// DefaultApprovalTTL is how long a pending demo approval stays valid.
const DefaultApprovalTTL = 10 * time.Minute

// Engine errors.
var (
	ErrInvalidFixture     = errors.New("invalid demo fixture")
	ErrDeviceNotFound     = errors.New("demo device not found")
	ErrGrantNotFound      = errors.New("demo grant not found")
	ErrApprovalNotFound   = errors.New("demo approval not found")
	ErrUnsupportedAction  = errors.New("action does not use the approval queue")
	ErrNotAuthorized      = errors.New("client is not authorized for this device and action")
	ErrUnknownClient      = errors.New("unknown demo client identity")
	ErrEmergencyStopState = errors.New("emergency stop is already in that state")
)

// CallResult is the outcome of one tool call.
//
// It is an alias of the shared wire type, so the demo engine and the M2 local
// inspection mode speak exactly the same contract through the MCP adapter.
type CallResult = domain.CallResult

// ClientInfo describes a preset demo client identity.
type ClientInfo struct {
	ID    domain.ClientID `json:"id"`
	Label string          `json:"label"`
}

// Clients returns the preset demo client identities.
func Clients() []ClientInfo {
	return []ClientInfo{
		{ID: domain.ClientA, Label: "Demo client A"},
		{ID: domain.ClientB, Label: "Demo client B"},
	}
}

// Engine is a concurrency safe, fully in-memory demo environment.
type Engine struct {
	mu        sync.Mutex
	devices   map[string]*domain.Device
	order     []string
	grants    map[domain.ClientID]map[string]*domain.Grant
	approvals []*domain.Approval
	audit     *audit.Recorder
	stop      bool
	now       func() time.Time
	seq       int
	// policyVersion is the policy currently in force. An approval created
	// under a different version can never authorize a call.
	policyVersion string
}

// NewEngine builds an engine from the embedded demo fixture.
func NewEngine() (*Engine, error) { return NewEngineFromJSON(EmbeddedFixture()) }

// NewEngineFromJSON builds an engine from fixture bytes.
func NewEngineFromJSON(data []byte) (*Engine, error) {
	parsed, err := parseFixture(data)
	if err != nil {
		return nil, err
	}
	e := &Engine{
		devices:       map[string]*domain.Device{},
		grants:        map[domain.ClientID]map[string]*domain.Grant{},
		audit:         audit.New(audit.DefaultLimit),
		now:           time.Now,
		policyVersion: PolicyVersion,
	}
	now := e.now().UTC()
	for _, device := range parsed.Devices {
		clone := device.Clone()
		if clone.LastSeen.IsZero() {
			if clone.Reachability == domain.ReachabilityOnline {
				clone.LastSeen = now
			} else {
				clone.LastSeen = now.Add(-72 * time.Hour)
			}
		}
		e.devices[clone.ID] = &clone
		e.order = append(e.order, clone.ID)
	}
	for _, grant := range parsed.Grants {
		client := domain.ClientID(grant.Client)
		if e.grants[client] == nil {
			e.grants[client] = map[string]*domain.Grant{}
		}
		actions := make([]domain.Action, 0, len(grant.Actions))
		for _, action := range grant.Actions {
			actions = append(actions, domain.Action(action))
		}
		e.grants[client][grant.DeviceID] = &domain.Grant{
			Client:   client,
			DeviceID: grant.DeviceID,
			Actions:  actions,
		}
	}
	return e, nil
}

// SetClock overrides the engine clock. It exists for tests.
func (e *Engine) SetClock(now func() time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if now != nil {
		e.now = now
	}
}

// PolicyVersion returns the demo policy version currently in force.
func (e *Engine) PolicyVersion() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.policyVersionLocked()
}

func (e *Engine) policyVersionLocked() string {
	if e.policyVersion == "" {
		return PolicyVersion
	}
	return e.policyVersion
}

// SetPolicyVersion changes the policy version in force. It exists so a test can
// prove that an approval created under an older policy is never reused.
func (e *Engine) SetPolicyVersion(version string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if version != "" {
		e.policyVersion = version
	}
}

// Devices returns every demo device, authorized or not.
func (e *Engine) Devices() []domain.Device {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]domain.Device, 0, len(e.order))
	for _, id := range e.order {
		out = append(out, e.devices[id].Clone())
	}
	return out
}

// Grants returns every client grant.
func (e *Engine) Grants() []domain.Grant {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := []domain.Grant{}
	for _, client := range domain.KnownClients() {
		for _, id := range e.order {
			if grant, ok := e.grants[client][id]; ok {
				out = append(out, grant.Clone())
			}
		}
	}
	return out
}

// Approvals returns every approval request, oldest first.
func (e *Engine) Approvals() []domain.Approval {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]domain.Approval, 0, len(e.approvals))
	for _, approval := range e.approvals {
		out = append(out, approval.Clone())
	}
	return out
}

// AuditEvents returns the redacted audit trail.
func (e *Engine) AuditEvents() []domain.AuditEvent { return e.audit.Events() }

// EmergencyStopActive reports whether emergency stop is engaged.
func (e *Engine) EmergencyStopActive() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.stop
}

// VisibleDevices returns the devices a client may see through devices_list.
// Devices without an active grant are invisible, so an unauthorized client
// cannot even learn that they exist.
func (e *Engine) VisibleDevices(client domain.ClientID) []map[string]any {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.visibleDevicesLocked(client)
}

func (e *Engine) visibleDevicesLocked(client domain.ClientID) []map[string]any {
	out := []map[string]any{}
	for _, id := range e.order {
		grant, ok := e.grants[client][id]
		if !ok || grant.Revoked {
			continue
		}
		device := e.devices[id]
		out = append(out, map[string]any{
			"deviceId":     device.ID,
			"code":         device.Code,
			"hostname":     device.Hostname,
			"platform":     device.Platform,
			"adoption":     device.Adoption,
			"reachability": device.Reachability,
			"actions":      grant.Actions,
		})
	}
	return out
}

// Call evaluates one tool call for one client identity.
func (e *Engine) Call(client domain.ClientID, action domain.Action, args map[string]any) CallResult {
	started := time.Now()
	e.mu.Lock()
	// The audit time and the policy version are read from the engine clock
	// and state while the lock is held, so a recorded event can never carry
	// a time or a policy the engine did not use for the decision.
	now := e.now().UTC()
	policy := e.policyVersionLocked()
	res, deviceCode := e.evaluateLocked(client, action, args)
	e.mu.Unlock()

	e.audit.Record(domain.AuditEvent{
		Time:          now,
		ClientCode:    client.Code(),
		DeviceCode:    deviceCode,
		Action:        string(action),
		Decision:      res.Decision,
		ResultCode:    res.ResultCode,
		RequestID:     res.RequestID,
		PolicyVersion: policy,
		DurationMS:    time.Since(started).Milliseconds(),
		Note:          res.Message,
	})
	return res
}

func (e *Engine) evaluateLocked(client domain.ClientID, action domain.Action, args map[string]any) (CallResult, string) {
	now := e.now().UTC()
	res := CallResult{
		Action:     action,
		Client:     client,
		ResultCode: domain.ResultError,
		Decision:   domain.AuditDecisionFailed,
	}
	deviceCode := ""

	deny := func(code domain.ResultCode, decision domain.AuditDecision, message string) (CallResult, string) {
		res.ResultCode = code
		res.Decision = decision
		res.Message = message
		return res, deviceCode
	}

	if e.stop {
		return deny(domain.ResultBlockedEmergencyStop, domain.AuditDecisionBlocked,
			"emergency stop is engaged: no new call may run")
	}
	if !client.Known() {
		return deny(domain.ResultDeniedUnknownClient, domain.AuditDecisionDenied, "unknown client identity")
	}
	if !action.Known() {
		return deny(domain.ResultUnknownTool, domain.AuditDecisionDenied, "unknown tool")
	}
	normalized, err := domain.NormalizeArgs(action, args)
	if err != nil {
		return deny(domain.ResultInvalidArgs, domain.AuditDecisionDenied, err.Error())
	}

	if action == domain.ActionDevicesList {
		res.OK = true
		res.ResultCode = domain.ResultOK
		res.Decision = domain.AuditDecisionAutoAllowed
		res.Data = map[string]any{"devices": e.visibleDevicesLocked(client)}
		return res, deviceCode
	}

	deviceID := stringArg(args, "device_id")
	grant, ok := e.grants[client][deviceID]
	if !ok {
		return deny(domain.ResultDeniedNotAuthorized, domain.AuditDecisionDenied,
			"client holds no grant for this device")
	}
	if grant.Revoked {
		return deny(domain.ResultDeniedGrantRevoked, domain.AuditDecisionDenied,
			"the grant for this device was revoked")
	}
	if !grant.Allows(action) {
		return deny(domain.ResultDeniedNotAuthorized, domain.AuditDecisionDenied,
			"the grant for this device does not cover this action")
	}
	device, ok := e.devices[deviceID]
	if !ok {
		return deny(domain.ResultDeniedDeviceUnknown, domain.AuditDecisionDenied, "unknown device")
	}
	deviceCode = device.Code
	if !device.Adoption.Executable() {
		return deny(domain.ResultDeniedDeviceNotManaged, domain.AuditDecisionDenied,
			"device is not in the managed state")
	}
	if device.Reachability != domain.ReachabilityOnline {
		return deny(domain.ResultDeniedDeviceOffline, domain.AuditDecisionDenied,
			"device is not reachable")
	}

	if action.RequiresApproval() {
		approval, code := e.approvalGateLocked(client, deviceID, action, normalized, now)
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
		default:
			return deny(code, domain.AuditDecisionFailed, "approval could not be evaluated")
		}
	}

	data, code := e.executeLocked(device, action, args)
	if code != domain.ResultOK {
		return deny(code, decisionForCode(code, action), "the requested object was not found on the demo device")
	}
	res.OK = true
	res.ResultCode = domain.ResultOK
	res.Decision = domain.AuditDecisionAutoAllowed
	if action.RequiresApproval() {
		res.Decision = domain.AuditDecisionApproved
	}
	res.Data = data
	return res, deviceCode
}

func decisionForCode(code domain.ResultCode, action domain.Action) domain.AuditDecision {
	if code == domain.ResultNotFound {
		if action.RequiresApproval() {
			return domain.AuditDecisionApproved
		}
		return domain.AuditDecisionAutoAllowed
	}
	return domain.AuditDecisionFailed
}

func (e *Engine) approvalGateLocked(client domain.ClientID, deviceID string, action domain.Action, normalized string, now time.Time) (*domain.Approval, domain.ResultCode) {
	approval := e.newestApprovalLocked(client, deviceID, action, normalized)
	if approval == nil {
		approval = e.appendApprovalLocked(client, deviceID, action, normalized, now)
		return approval, domain.ResultApprovalPending
	}
	if approval.PolicyVersion != e.policyVersionLocked() {
		// The policy changed after the request was opened. The old record is
		// voided so it can never be approved or consumed, and a fresh request
		// under the current policy is opened instead.
		_ = approval.Cancel(now)
		approval = e.appendApprovalLocked(client, deviceID, action, normalized, now)
		return approval, domain.ResultApprovalPending
	}
	switch {
	case approval.Consumed():
		return approval, domain.ResultDeniedApprovalReplay
	case approval.Expired(now):
		return approval, domain.ResultDeniedApprovalExpired
	case approval.Decision == domain.DecisionPending:
		return approval, domain.ResultApprovalPending
	case approval.Decision == domain.DecisionDenied:
		return approval, domain.ResultDeniedApprovalDenied
	case approval.Decision == domain.DecisionApproved:
		if err := approval.Consume(now); err != nil {
			return approval, domain.ResultDeniedApprovalReplay
		}
		return approval, domain.ResultOK
	default:
		return approval, domain.ResultError
	}
}

func (e *Engine) newestApprovalLocked(client domain.ClientID, deviceID string, action domain.Action, normalized string) *domain.Approval {
	for i := len(e.approvals) - 1; i >= 0; i-- {
		// A canceled record is terminal: it can never authorize a call, and
		// it must not hide an older record either, so it is skipped.
		if e.approvals[i].Canceled() {
			continue
		}
		if e.approvals[i].Matches(client, deviceID, action, normalized) {
			return e.approvals[i]
		}
	}
	return nil
}

func (e *Engine) appendApprovalLocked(client domain.ClientID, deviceID string, action domain.Action, normalized string, now time.Time) *domain.Approval {
	e.seq++
	deviceCode := ""
	if device, ok := e.devices[deviceID]; ok {
		deviceCode = device.Code
	}
	approval := &domain.Approval{
		RequestID:      fmt.Sprintf("apr-%06d", e.seq),
		Client:         client,
		DeviceID:       deviceID,
		DeviceCode:     deviceCode,
		Action:         action,
		NormalizedArgs: normalized,
		PolicyVersion:  e.policyVersionLocked(),
		CreatedAt:      now,
		ExpiresAt:      now.Add(DefaultApprovalTTL),
		SingleUse:      true,
		Decision:       domain.DecisionPending,
	}
	e.approvals = append(e.approvals, approval)
	return approval
}

func (e *Engine) executeLocked(device *domain.Device, action domain.Action, args map[string]any) (map[string]any, domain.ResultCode) {
	switch action {
	case domain.ActionDeviceProfile:
		return map[string]any{"device": map[string]any{
			"deviceId":     device.ID,
			"code":         device.Code,
			"hostname":     device.Hostname,
			"platform":     device.Platform,
			"adoption":     device.Adoption,
			"reachability": device.Reachability,
			"lastSeen":     device.LastSeen,
			"volumeCount":  len(device.Volumes),
			"serviceCount": len(device.Services),
		}}, domain.ResultOK
	case domain.ActionDiskUsage:
		mount := stringArg(args, "mount")
		volumes := []domain.Volume{}
		if mount != "" {
			volume, ok := device.VolumeByMount(mount)
			if !ok {
				return nil, domain.ResultNotFound
			}
			volumes = append(volumes, volume)
		} else {
			volumes = append(volumes, device.Volumes...)
		}
		return map[string]any{"deviceId": device.ID, "code": device.Code, "volumes": volumes}, domain.ResultOK
	case domain.ActionServiceHealth:
		name := stringArg(args, "service")
		service, ok := device.ServiceByName(name)
		if !ok {
			return nil, domain.ResultNotFound
		}
		return map[string]any{"deviceId": device.ID, "code": device.Code, "service": service}, domain.ResultOK
	default:
		return nil, domain.ResultUnknownTool
	}
}

// CreateApprovalRequest opens a pending demo approval, as an operator would
// from the console. If a usable request already exists it is returned instead
// of creating a duplicate.
func (e *Engine) CreateApprovalRequest(client domain.ClientID, deviceID string, action domain.Action, args map[string]any) (domain.Approval, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.now().UTC()
	if !client.Known() {
		return domain.Approval{}, ErrUnknownClient
	}
	if !action.Known() || !action.RequiresApproval() {
		return domain.Approval{}, ErrUnsupportedAction
	}
	device, ok := e.devices[deviceID]
	if !ok {
		return domain.Approval{}, ErrDeviceNotFound
	}
	grant, ok := e.grants[client][deviceID]
	if !ok || grant.Revoked || !grant.Allows(action) {
		return domain.Approval{}, ErrNotAuthorized
	}
	normalized, err := domain.NormalizeArgs(action, args)
	if err != nil {
		return domain.Approval{}, err
	}
	if existing := e.newestApprovalLocked(client, deviceID, action, normalized); existing != nil {
		if existing.Decision == domain.DecisionPending && !existing.Expired(now) {
			return existing.Clone(), nil
		}
		if existing.Usable(now) {
			return existing.Clone(), nil
		}
	}
	approval := e.appendApprovalLocked(client, deviceID, action, normalized, now)
	e.recordOperatorLocked("approval_request", domain.AuditDecisionApprovalPending, approval, device, "operator opened a demo approval request")
	return approval.Clone(), nil
}

// Approve approves a pending request.
func (e *Engine) Approve(requestID string) (domain.Approval, error) {
	return e.decide(requestID, true)
}

// Deny denies a pending request.
func (e *Engine) Deny(requestID string) (domain.Approval, error) {
	return e.decide(requestID, false)
}

func (e *Engine) decide(requestID string, approve bool) (domain.Approval, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.now().UTC()
	for _, approval := range e.approvals {
		if approval.RequestID != requestID {
			continue
		}
		var err error
		if approve {
			err = approval.Approve(now)
		} else {
			err = approval.Deny(now)
		}
		if err != nil {
			return approval.Clone(), err
		}
		decision := domain.AuditDecisionDenied
		note := "operator denied the request"
		if approve {
			decision = domain.AuditDecisionApproved
			note = "operator approved the request"
		}
		e.recordOperatorLocked("approval_decide", decision, approval, e.devices[approval.DeviceID], note)
		return approval.Clone(), nil
	}
	return domain.Approval{}, ErrApprovalNotFound
}

// cancelApprovalsLocked voids every approval selected by match that is still
// pending, or approved but not yet consumed. It returns how many records were
// voided. A canceled record can never be approved, denied, consumed or reused.
func (e *Engine) cancelApprovalsLocked(match func(*domain.Approval) bool, now time.Time, reason string) int {
	voided := 0
	for _, approval := range e.approvals {
		if !match(approval) {
			continue
		}
		if approval.Canceled() || approval.Consumed() {
			continue
		}
		if approval.Decision != domain.DecisionPending && approval.Decision != domain.DecisionApproved {
			continue
		}
		if err := approval.Cancel(now); err != nil {
			continue
		}
		voided++
		e.recordOperatorLocked("approval_cancel", domain.AuditDecisionBlocked, approval, e.devices[approval.DeviceID], reason)
	}
	return voided
}

// RevokeGrant revokes one client grant for one device. When the device is not
// reachable the revocation is recorded as "remote cleanup pending": the local
// grant is gone immediately, but HomeTower cannot confirm that the remote side
// was cleaned up yet.
//
// Revoking a grant also voids every pending and every not yet consumed approved
// request for that client and device: an approval must never outlive the
// authorization it was granted under.
func (e *Engine) RevokeGrant(client domain.ClientID, deviceID string) (domain.Grant, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if !client.Known() {
		return domain.Grant{}, ErrUnknownClient
	}
	grant, ok := e.grants[client][deviceID]
	if !ok {
		return domain.Grant{}, ErrGrantNotFound
	}
	now := e.now().UTC()
	voided := e.cancelApprovalsLocked(func(approval *domain.Approval) bool {
		return approval.Client == client && approval.DeviceID == deviceID
	}, now, "the grant was revoked, so the request was voided")
	if grant.Revoked {
		return grant.Clone(), nil
	}
	grant.Revoked = true
	grant.RevokedAt = now
	device := e.devices[deviceID]
	note := "operator revoked the client grant"
	if device != nil && device.Reachability != domain.ReachabilityOnline {
		grant.RemoteCleanupPending = true
		device.RemoteCleanupPending = true
		note = "operator revoked the client grant; remote cleanup pending because the device is unreachable"
	}
	if voided > 0 {
		note = fmt.Sprintf("%s; %d approval request(s) voided", note, voided)
	}
	if device != nil {
		e.recordOperatorLocked("grant_revoke", domain.AuditDecisionBlocked, &domain.Approval{
			Client:   client,
			DeviceID: deviceID,
			Action:   domain.ActionDevicesList,
		}, device, note)
	}
	return grant.Clone(), nil
}

// EngageEmergencyStop blocks every new call until it is reset.
//
// Engaging it also voids every pending and every not yet consumed approved
// request in the queue: releasing the stop must never make an approval that
// was granted before the stop usable again.
func (e *Engine) EngageEmergencyStop() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stop {
		return ErrEmergencyStopState
	}
	e.stop = true
	now := e.now().UTC()
	voided := e.cancelApprovalsLocked(func(*domain.Approval) bool { return true }, now,
		"emergency stop was engaged, so the request was voided")
	e.audit.Record(domain.AuditEvent{
		Time:          now,
		ClientCode:    "operator",
		Action:        "emergency_stop",
		Decision:      domain.AuditDecisionBlocked,
		ResultCode:    domain.ResultOK,
		PolicyVersion: e.policyVersionLocked(),
		Note:          fmt.Sprintf("operator engaged emergency stop; %d approval request(s) voided", voided),
	})
	return nil
}

// ResetEmergencyStop releases the emergency stop.
func (e *Engine) ResetEmergencyStop() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.stop {
		return ErrEmergencyStopState
	}
	e.stop = false
	e.audit.Record(domain.AuditEvent{
		Time:          e.now().UTC(),
		ClientCode:    "operator",
		Action:        "emergency_stop_reset",
		Decision:      domain.AuditDecisionAutoAllowed,
		ResultCode:    domain.ResultOK,
		PolicyVersion: e.policyVersionLocked(),
		Note:          "operator released emergency stop; approvals voided by the stop stay void",
	})
	return nil
}

func (e *Engine) recordOperatorLocked(action string, decision domain.AuditDecision, approval *domain.Approval, device *domain.Device, note string) {
	deviceCode := ""
	if device != nil {
		deviceCode = device.Code
	}
	e.audit.Record(domain.AuditEvent{
		Time:          e.now().UTC(),
		ClientCode:    approval.Client.Code(),
		DeviceCode:    deviceCode,
		Action:        action,
		Decision:      decision,
		ResultCode:    domain.ResultOK,
		RequestID:     approval.RequestID,
		PolicyVersion: e.policyVersionLocked(),
		Note:          note,
	})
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
