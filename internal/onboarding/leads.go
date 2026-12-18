package onboarding

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lba0zi/hometower/internal/discovery"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/store"
)

// voidApprovals cancels every pending and every not yet consumed approval of
// a device. It is called before any network work during a revocation.
func (m *Manager) voidApprovals(deviceID string) int {
	approvals, err := m.store.Approvals()
	if err != nil {
		return 0
	}
	now := m.clock()
	voided := 0
	for _, approval := range approvals {
		if approval.DeviceID != deviceID {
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
		if err := m.store.SaveApproval(approval); err == nil {
			voided++
		}
	}
	return voided
}

// Approvals returns the approval ledger of the local mode.
func (m *Manager) Approvals() ([]domain.Approval, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.store.Approvals()
}

// CreateApproval records a one-time approval request for a device.
func (m *Manager) CreateApproval(client domain.ClientID, deviceID string, action domain.Action, args map[string]any) (domain.Approval, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	device, err := m.load(deviceID)
	if err != nil {
		return domain.Approval{}, err
	}
	if device.Adoption != domain.AdoptionManaged {
		return domain.Approval{}, fmt.Errorf("%w: only a managed device can be the target of a request", ErrInvalidState)
	}
	if !client.Known() {
		m.audit("approval_request", &device, domain.AuditDecisionDenied, domain.ResultDeniedNotAuthorized,
			"the request was refused: the client identity is not known")
		return domain.Approval{}, fmt.Errorf("%w: the client identity is not known", ErrInvalidInput)
	}
	if !action.RequiresApproval() {
		m.audit("approval_request", &device, domain.AuditDecisionDenied, domain.ResultDeniedNotAuthorized,
			"the request was refused: this action never needs a one-time approval")
		return domain.Approval{}, fmt.Errorf("%w: this action does not need an approval", ErrInvalidInput)
	}
	normalized, err := domain.NormalizeArgs(action, args)
	if err != nil {
		return domain.Approval{}, err
	}
	now := m.clock()
	approval := domain.Approval{
		RequestID:      "req-" + m.newID(),
		Client:         client,
		DeviceID:       deviceID,
		Action:         action,
		NormalizedArgs: normalized,
		PolicyVersion:  PolicyVersion,
		CreatedAt:      now,
		ExpiresAt:      now.Add(10 * time.Minute),
		SingleUse:      true,
		Decision:       domain.DecisionPending,
	}
	if err := m.store.SaveApproval(approval); err != nil {
		return domain.Approval{}, err
	}
	m.audit("approval_request", &device, domain.AuditDecisionApprovalPending, domain.ResultApprovalPending,
		"a one-time approval request was recorded")
	return approval, nil
}

// Approve records an operator approval.
func (m *Manager) Approve(requestID string) (domain.Approval, error) {
	return m.decide(requestID, true)
}

// Deny records an operator denial.
func (m *Manager) Deny(requestID string) (domain.Approval, error) {
	return m.decide(requestID, false)
}

func (m *Manager) decide(requestID string, approve bool) (domain.Approval, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	approvals, err := m.store.Approvals()
	if err != nil {
		return domain.Approval{}, err
	}
	for _, approval := range approvals {
		if approval.RequestID != requestID {
			continue
		}
		now := m.clock()
		if approve {
			err = approval.Approve(now)
		} else {
			err = approval.Deny(now)
		}
		device, deviceErr := m.load(approval.DeviceID)
		if deviceErr != nil {
			device = domain.OnboardDevice{}
		}
		if err != nil {
			m.audit("approval_decide", &device, domain.AuditDecisionDenied, domain.ResultError,
				"the decision was refused: the approval is not pending, expired or canceled")
			return approval, err
		}
		if err := m.store.SaveApproval(approval); err != nil {
			return domain.Approval{}, err
		}
		decision := domain.AuditDecisionAutoAllowed
		note := "the operator approved the one-time request"
		if !approve {
			decision = domain.AuditDecisionDenied
			note = "the operator denied the one-time request"
		}
		m.audit("approval_decide", &device, decision, domain.ResultOK, note)
		return approval, nil
	}
	return domain.Approval{}, fmt.Errorf("%w: approval %s", ErrDeviceNotFound, requestID)
}

// DiscoveryEnabled reports whether optional local discovery is switched on.
func (m *Manager) DiscoveryEnabled() bool {
	return m.discovery != nil && m.discovery.Enabled()
}

// SetDiscovery switches optional local discovery on or off.
func (m *Manager) SetDiscovery(enabled bool) {
	if m.discovery != nil {
		m.discovery.SetEnabled(enabled)
	}
}

// Leads returns the stored discovery leads.
func (m *Manager) Leads() ([]domain.DiscoveryLead, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.store.Leads()
}

func leadID(lead discovery.Lead) string {
	sum := sha256.Sum256([]byte(lead.Source + "|" + lead.Hostname + "|" + lead.Address + "|" + fmt.Sprint(lead.Port)))
	return "lead-" + hex.EncodeToString(sum[:])[:12]
}

// platformForLead pre-selects the platform and transport of a discovery lead.
// An Android wireless debugging lead becomes android over adb-tls; every
// other lead keeps the SSH defaults.
func platformForLead(serviceType string) (string, string) {
	switch strings.ToLower(strings.TrimSpace(serviceType)) {
	case discovery.ADBTLSService, discovery.ADBTLSPairingService:
		return domain.OSFamilyAndroid.String(), domain.ProtocolADBTLS.String()
	default:
		return "", ""
	}
}

// Scan runs the optional discovery provider and stores the leads it returns.
//
// A lead never becomes a device and never triggers a connection: it is only a
// hint in pending_verify that an operator has to act on.
func (m *Manager) Scan(ctx context.Context) ([]domain.DiscoveryLead, error) {
	if m.discovery == nil {
		return nil, discovery.ErrNoProvider
	}
	raw, err := m.discovery.Scan(ctx)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	devices, err := m.store.Devices()
	if err != nil {
		return nil, err
	}
	known := make(map[string]bool, len(devices))
	for _, device := range devices {
		known[strings.ToLower(device.Address)+":"+fmt.Sprint(device.Port)] = true
	}
	stored, err := m.store.Leads()
	if err != nil {
		return nil, err
	}
	previous := make(map[string]domain.LeadState, len(stored))
	for _, lead := range stored {
		previous[lead.ID] = lead.State
	}

	now := m.clock()
	for _, item := range raw {
		if item.Address == "" {
			continue
		}
		id := leadID(item)
		if known[strings.ToLower(item.Address)+":"+fmt.Sprint(item.Port)] {
			continue
		}
		state := domain.LeadPending
		if existing, ok := previous[id]; ok && existing != domain.LeadPending {
			// An ignored or unsupported lead is never resurrected by a scan.
			state = existing
		}
		lead := domain.DiscoveryLead{
			ID:           id,
			Hostname:     item.Hostname,
			Address:      item.Address,
			Port:         item.Port,
			ServiceType:  item.ServiceType,
			Source:       item.Source,
			State:        state,
			DiscoveredAt: now,
		}
		if err := m.store.SaveLead(lead); err != nil {
			return nil, err
		}
	}
	return m.store.Leads()
}

func (m *Manager) setLeadState(id string, state domain.LeadState, note string) (domain.DiscoveryLead, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	lead, err := m.store.Lead(id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return domain.DiscoveryLead{}, fmt.Errorf("%w: lead %s", ErrDeviceNotFound, id)
		}
		return domain.DiscoveryLead{}, err
	}
	lead.State = state
	if note != "" {
		lead.Note = note
	}
	if err := m.store.SaveLead(lead); err != nil {
		return domain.DiscoveryLead{}, err
	}
	return lead, nil
}

// IgnoreLead hides a lead.
func (m *Manager) IgnoreLead(id string) (domain.DiscoveryLead, error) {
	return m.setLeadState(id, domain.LeadIgnored, "")
}

// MarkLeadUnsupported records that a lead cannot be supported.
func (m *Manager) MarkLeadUnsupported(id, note string) (domain.DiscoveryLead, error) {
	note = strings.TrimSpace(note)
	if note == "" {
		return domain.DiscoveryLead{}, fmt.Errorf("%w: a reason is required", ErrInvalidInput)
	}
	return m.setLeadState(id, domain.LeadUnsupported, note)
}

// AdoptLead turns a lead into a device in pending_verify.
func (m *Manager) AdoptLead(id, username string) (domain.OnboardDevice, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	lead, err := m.store.Lead(id)
	if err != nil {
		return domain.OnboardDevice{}, fmt.Errorf("%w: lead %s", ErrDeviceNotFound, id)
	}
	if lead.State == domain.LeadAdopted {
		return domain.OnboardDevice{}, fmt.Errorf("%w: the lead was already adopted", ErrInvalidState)
	}
	family, protocol := platformForLead(lead.ServiceType)
	device, err := m.addLocked(AddRequest{
		Alias:    lead.Hostname,
		Address:  lead.Address,
		Port:     lead.Port,
		Username: username,
		Source:   "discovery",
		OSFamily: family,
		Protocol: protocol,
	})
	if err != nil {
		return domain.OnboardDevice{}, err
	}
	lead.State = domain.LeadAdopted
	if err := m.store.SaveLead(lead); err != nil {
		return domain.OnboardDevice{}, err
	}
	m.audit("lead_adopt", &device, domain.AuditDecisionAutoAllowed, domain.ResultOK,
		"a discovery lead became a device in pending_verify; nothing was probed or trusted")
	return device, nil
}
