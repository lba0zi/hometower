package onboarding

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/lba0zi/hometower/internal/audit"
	"github.com/lba0zi/hometower/internal/discovery"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/store"
)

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
	event := m.auditEvent("approval_request", &device, domain.AuditDecisionApprovalPending, domain.ResultApprovalPending,
		"a one-time approval request was recorded")
	if err := m.store.SaveApprovalWithAudit(approval, event); err != nil {
		return domain.Approval{}, fmt.Errorf("onboarding: the one-time approval request could not be durably recorded: %w", err)
	}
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
		if auditErr := m.audit("approval_decide", &device, decision, domain.ResultOK, note); auditErr != nil {
			return approval, fmt.Errorf("onboarding: the decision was recorded but the audit record could not be written: %w", auditErr)
		}
		return approval, nil
	}
	return domain.Approval{}, fmt.Errorf("%w: approval %s", ErrDeviceNotFound, requestID)
}

// DiscoveryEnabled reports whether optional local discovery is switched on.
func (m *Manager) DiscoveryEnabled() bool {
	return m.discovery != nil && m.discovery.Enabled()
}

// DiscoveryActivity is a passive snapshot for the local console.
func (m *Manager) DiscoveryActivity() (scanning, failed bool) {
	if m.discovery == nil {
		return false, false
	}
	return m.discovery.Activity()
}

// SetDiscovery switches optional local discovery on or off.
func (m *Manager) SetDiscovery(enabled bool) error {
	if m.discovery != nil {
		m.mu.Lock()
		defer m.mu.Unlock()
		if enabled != m.discovery.Enabled() {
			m.watch.misses = nil
			m.watch.epoch++
		}
		if !enabled {
			m.discovery.SetEnabled(false)
		}
		if l, ok := m.discovery.Provider().(*discovery.LAN); enabled && ok && !l.Available() {
			return ErrInvalidState
		}
		if err := m.saveWatchLocked(enabled); err != nil {
			return err
		}
		if enabled {
			m.discovery.SetEnabled(true)
		}
	}
	return nil
}

// Leads returns the stored discovery leads.
func (m *Manager) Leads() ([]domain.DiscoveryLead, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.store.Leads()
}

func leadID(lead discovery.Lead) string {
	// Identity is deliberately conservative. Two observations that only share
	// a name or an IP address are different leads: a DHCP reuse or two devices
	// called "office printer" must never be merged automatically.
	parts := []string{
		strings.ToLower(strings.TrimSpace(lead.Address)),
		fmt.Sprint(lead.Port),
		strings.ToLower(strings.TrimSpace(lead.ServiceType)),
		strings.ToLower(strings.TrimSpace(lead.Hostname)),
		strings.ToLower(strings.TrimSpace(lead.DeviceName)),
		strings.ToLower(strings.TrimSpace(lead.Source)),
	}
	key := strings.Join(parts, "|")
	if strings.TrimSpace(lead.Address) == "" && strings.TrimSpace(lead.Hostname) == "" &&
		strings.TrimSpace(lead.DeviceName) == "" {
		key = strings.ToLower(lead.Source) + "|" + lead.ServiceType + "|" + fmt.Sprint(lead.Port)
	}
	sum := sha256.Sum256([]byte(key))
	return "lead-" + hex.EncodeToString(sum[:])[:12]
}

// platformForLead pre-selects the platform and transport of a discovery lead.
// Rich hints from the LAN provider win; the service type stays as the
// backward compatible fallback for older leads.
func platformForLead(lead discovery.Lead) (string, string) {
	switch lead.ProtocolHint {
	case domain.ProtocolADBTLS, domain.ProtocolADBTCP:
		family := lead.OSHint
		if family != domain.OSFamilyAndroid {
			family = domain.OSFamilyAndroid
		}
		return family.String(), lead.ProtocolHint.String()
	case domain.ProtocolSSH:
		family := lead.OSHint
		if family != domain.OSFamilyLinux && family != domain.OSFamilyMacOS && family != domain.OSFamilyWindows {
			family = ""
		}
		return family.String(), domain.ProtocolSSH.String()
	}
	switch strings.ToLower(strings.TrimSpace(lead.ServiceType)) {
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
	m.mu.Lock()
	epoch := m.watch.epoch
	m.mu.Unlock()
	raw, round, err := m.discovery.ScanRound(ctx)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if epoch != m.watch.epoch || !m.discovery.Enabled() {
		return nil, discovery.ErrDisabled
	}
	if round <= m.watch.round {
		return m.store.Leads()
	}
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
	previous := make(map[string]domain.DiscoveryLead, len(stored))
	for _, lead := range stored {
		previous[lead.ID] = lead
	}

	now := m.clock()
	observed := map[string]domain.DiscoveryLead{}
	seenAddresses := map[string]bool{}
	for _, item := range raw {
		if item.Address == "" {
			continue
		}
		seenAddresses[item.Address] = true
		id := leadID(item)
		if known[strings.ToLower(item.Address)+":"+fmt.Sprint(item.Port)] {
			continue
		}
		state := domain.LeadPending
		existing, existed := previous[id]
		if existed && existing.State != domain.LeadPending {
			// An ignored or unsupported lead is never resurrected by a scan.
			state = existing.State
		}
		randomized := item.RandomizedMAC || discovery.IsRandomizedMAC(item.MACPrefix)
		lead := domain.DiscoveryLead{
			ID:               id,
			DeviceName:       item.DeviceName,
			Hostname:         item.Hostname,
			Address:          item.Address,
			Port:             item.Port,
			ServiceType:      item.ServiceType,
			Source:           item.Source,
			Vendor:           item.Vendor,
			MACPrefix:        item.MACPrefix,
			DeviceKind:       item.DeviceKind,
			OSHint:           item.OSHint,
			ProtocolHint:     item.ProtocolHint,
			RandomizedMAC:    randomized,
			Services:         append([]string(nil), item.Services...),
			Sources:          append([]string(nil), item.Sources...),
			Evidence:         discovery.LeadEvidence(item),
			State:            state,
			DiscoveredAt:     now,
			LastDiscoveredAt: now,
		}
		if existed {
			// User naming, grouping, type corrections and notes survive every
			// refresh. Nothing in a scan may overwrite an operator decision.
			if !existing.DiscoveredAt.IsZero() {
				lead.DiscoveredAt = existing.DiscoveredAt
			}
			lead.Alias = existing.Alias
			lead.Group = existing.Group
			lead.KindOverride = existing.KindOverride
			lead.OSOverride = existing.OSOverride
			lead.Note = existing.Note
		}
		if lead.Alias == "" && existed && existing.Alias != "" {
			lead.Alias = existing.Alias
		}
		if lead.KindOverride != "" || lead.OSOverride != "" {
			lead.Evidence = append(lead.Evidence, "operator-correction")
		}
		if len(lead.Evidence) == 0 {
			lead.Evidence = []string{"source:" + strings.ToLower(strings.TrimSpace(item.Source))}
		}
		if lead.State == domain.LeadPending {
			observed[id] = lead
		}
		if err := m.store.SaveLead(lead); err != nil {
			return nil, err
		}
	}
	m.watch.round = round
	if ctx.Err() == nil {
		// Existing adopted records can provide a comparison for a changed
		// address, but never infer a device's connection status from a scan.
		m.watch.last = discovery.Summarize(raw, managedAddresses(devices), now)
		m.watch.observe(observed, previous, now, seenAddresses)
		if err := m.saveWatchLocked(true); err != nil {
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
	if lead.State == domain.LeadAdopted || state == domain.LeadPending && lead.State != domain.LeadIgnored {
		return domain.DiscoveryLead{}, ErrInvalidState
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

// RestoreLead returns an ignored lead to review without trusting it.
func (m *Manager) RestoreLead(id string) (domain.DiscoveryLead, error) {
	return m.setLeadState(id, domain.LeadPending, "")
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
	return m.AdoptLeadWithAlias(id, username, "")
}

// AdoptLeadWithAlias turns a lead into a device in pending_verify, using the
// optional operator edited alias when it is not empty.
func (m *Manager) AdoptLeadWithAlias(id, username, requestedAlias string) (domain.OnboardDevice, error) {
	return m.AdoptLeadWithSSH(id, username, requestedAlias, "", 0)
}

// AdoptLeadWithSSH accepts an explicit local choice, never a discovered path.
// Agent proposals continue to use the unprivileged, unmodified lead.
func (m *Manager) AdoptLeadWithSSH(id, username, requestedAlias, profile string, port int) (domain.OnboardDevice, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	lead, err := m.store.Lead(id)
	if err != nil {
		return domain.OnboardDevice{}, fmt.Errorf("%w: lead %s", ErrDeviceNotFound, id)
	}
	if lead.State == domain.LeadAdopted {
		return domain.OnboardDevice{}, fmt.Errorf("%w: the lead was already adopted", ErrInvalidState)
	}
	hint := discovery.Lead{
		ServiceType:  lead.ServiceType,
		OSHint:       lead.OSHint,
		ProtocolHint: lead.ProtocolHint,
	}
	family, protocol := platformForLead(hint)
	if lead.OSOverride != "" && protocol == domain.ProtocolSSH.String() {
		switch lead.OSOverride {
		case domain.OSFamilyLinux, domain.OSFamilyMacOS, domain.OSFamilyWindows:
			family = lead.OSOverride.String()
		}
	}
	alias := strings.TrimSpace(requestedAlias)
	if alias == "" {
		alias = strings.TrimSpace(lead.Alias)
	}
	if alias == "" {
		alias = safeLeadAlias(lead)
	}
	portForDevice := lead.Port
	if port != 0 {
		if (protocol != "" && protocol != string(domain.ProtocolSSH)) || port < 1 || port > 65535 {
			return domain.OnboardDevice{}, fmt.Errorf("%w: invalid SSH port override", ErrInvalidInput)
		}
		portForDevice = port
	}
	device, err := m.addLocked(AddRequest{
		SSHProfile: profile,
		Alias:      alias,
		Group:      lead.Group,
		Address:    lead.Address,
		Port:       portForDevice,
		Username:   username,
		Source:     "discovery",
		OSFamily:   family,
		Protocol:   protocol,
	})
	if err != nil {
		return domain.OnboardDevice{}, err
	}
	lead.State = domain.LeadAdopted
	if err := m.store.SaveLead(lead); err != nil {
		return domain.OnboardDevice{}, err
	}
	if auditErr := m.audit("lead_adopt", &device, domain.AuditDecisionAutoAllowed, domain.ResultOK,
		"a discovery lead became a device in pending_verify; nothing was probed or trusted"); auditErr != nil {
		return device, auditErr
	}
	return device, nil
}

// safeLeadAlias derives a device alias from a discovery lead when the operator
// did not provide one. It never copies a raw address or any personal text
// (a path, MAC, fingerprint or user@host) into the alias.
func safeLeadAlias(lead domain.DiscoveryLead) string {
	for _, candidate := range []string{lead.DeviceName, lead.Hostname} {
		cleaned := strings.TrimSpace(candidate)
		if cleaned == "" || net.ParseIP(cleaned) != nil {
			continue
		}
		if isFallbackLeadName(cleaned) {
			continue
		}
		if audit.SanitizeText(cleaned) != cleaned {
			continue
		}
		return cleaned
	}
	return "局域网设备"
}

// isFallbackLeadName reports whether a discovered name is a generated fallback
// name rather than a real device name.
func isFallbackLeadName(name string) bool {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || trimmed == "局域网设备" {
		return true
	}
	if strings.HasPrefix(trimmed, "局域网设备 (") {
		return true
	}
	if strings.HasSuffix(trimmed, " 设备") || strings.Contains(trimmed, " 设备 (") {
		return true
	}
	return false
}
