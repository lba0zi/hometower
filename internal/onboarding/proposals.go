package onboarding

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lba0zi/hometower/internal/discovery"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/store"
)

// Proposal errors.
var (
	ErrProposalNotFound   = errors.New("onboarding: onboarding proposal not found")
	ErrProposalNotPending = errors.New("onboarding: the onboarding proposal is not pending")
)

func (m *Manager) expireProposalsLocked() error {
	now := m.clock()
	_, err := m.store.ExpireProposalsWithAudit(now, func(proposal domain.OnboardingProposal) domain.AuditEvent {
		return m.auditEvent("onboarding_proposal_expire", nil, domain.AuditDecisionBlocked, domain.ResultOK,
			fmt.Sprintf("pending onboarding proposal %s expired after its 15 minute lifetime", proposal.ID))
	})
	return err
}

// Proposals returns every onboarding proposal and expires overdue pending
// records first.
func (m *Manager) Proposals() ([]domain.OnboardingProposal, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.expireProposalsLocked(); err != nil {
		return nil, err
	}
	return m.store.Proposals()
}

// PendingProposals returns the pending onboarding proposals.
func (m *Manager) PendingProposals() ([]domain.OnboardingProposal, error) {
	proposals, err := m.Proposals()
	if err != nil {
		return nil, err
	}
	pending := make([]domain.OnboardingProposal, 0, len(proposals))
	for _, proposal := range proposals {
		if proposal.Status == domain.ProposalPending {
			pending = append(pending, proposal)
		}
	}
	return pending, nil
}

// ApproveProposal confirms a pending proposal on the local console and
// registers the discovered device in pending_verify. The host key is still
// unverified and nothing connects to the device here.
func (m *Manager) ApproveProposal(id, aliasOverride, usernameOverride string) (domain.OnboardingProposal, domain.OnboardDevice, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := m.expireProposalsLocked(); err != nil {
		return domain.OnboardingProposal{}, domain.OnboardDevice{}, err
	}
	proposal, err := m.store.Proposal(id)
	if errors.Is(err, store.ErrNotFound) {
		return domain.OnboardingProposal{}, domain.OnboardDevice{}, fmt.Errorf("%w: %s", ErrProposalNotFound, id)
	}
	if err != nil {
		return domain.OnboardingProposal{}, domain.OnboardDevice{}, err
	}
	if proposal.Status != domain.ProposalPending {
		return proposal, domain.OnboardDevice{}, fmt.Errorf("%w: the proposal is %s", ErrProposalNotPending, proposal.Status)
	}
	now := m.clock()
	if proposal.Expired(now) {
		if err := m.expireProposalsLocked(); err != nil {
			return proposal, domain.OnboardDevice{}, err
		}
		current, loadErr := m.store.Proposal(id)
		if loadErr != nil {
			return proposal, domain.OnboardDevice{}, loadErr
		}
		return current, domain.OnboardDevice{}, fmt.Errorf("%w: the proposal is %s", ErrProposalNotPending, current.Status)
	}

	lead, err := m.store.Lead(proposal.LeadID)
	if errors.Is(err, store.ErrNotFound) {
		return proposal, domain.OnboardDevice{}, fmt.Errorf("%w: the discovery lead of this proposal no longer exists", ErrDeviceNotFound)
	}
	if err != nil {
		return proposal, domain.OnboardDevice{}, err
	}
	if lead.OSHint == "" {
		lead.OSHint = proposal.OSHint
	}
	if lead.ProtocolHint == "" {
		lead.ProtocolHint = proposal.ProtocolHint
	}
	username := strings.TrimSpace(usernameOverride)
	if username == "" {
		username = strings.TrimSpace(proposal.SuggestedUsername)
	}
	if username == "" {
		return proposal, domain.OnboardDevice{}, fmt.Errorf("%w: a dedicated non-administrator username is required", ErrInvalidInput)
	}
	if domain.IsPrivilegedUsername(username) {
		return proposal, domain.OnboardDevice{}, fmt.Errorf("%w: privileged usernames such as root, administrator, admin and system are refused; use a dedicated non-administrator account", ErrInvalidInput)
	}
	alias := strings.TrimSpace(aliasOverride)
	if alias == "" {
		alias = strings.TrimSpace(proposal.SuggestedAlias)
	}
	if alias == "" {
		alias = strings.TrimSpace(lead.DeviceName)
	}
	if alias == "" {
		alias = strings.TrimSpace(lead.Hostname)
	}
	if alias == "" {
		alias = "device"
	}
	hint := discovery.Lead{
		ServiceType:  lead.ServiceType,
		OSHint:       lead.OSHint,
		ProtocolHint: lead.ProtocolHint,
	}
	family, protocol := platformForLead(hint)
	device, err := m.buildDevice(AddRequest{
		Alias:    alias,
		Group:    lead.Group,
		Address:  lead.Address,
		Port:     lead.Port,
		Username: username,
		Source:   "discovery",
		OSFamily: family,
		Protocol: protocol,
	})
	if err != nil {
		return proposal, domain.OnboardDevice{}, err
	}
	lead.State = domain.LeadAdopted
	event := m.auditEvent("onboarding_proposal_approve", &device, domain.AuditDecisionAutoAllowed, domain.ResultOK,
		fmt.Sprintf("operator approved onboarding proposal %s and registered a device in pending_verify; the host key is not verified yet", proposal.ID))
	updated, approveErr := m.store.ApproveProposalAtomic(store.ApproveProposalInput{
		ProposalID: proposal.ID,
		Now:        now,
		Device:     device,
		Lead:       lead,
		Guard: func() error {
			if m.emergencyStopActive() {
				return ErrEmergencyStopEngaged
			}
			return nil
		},
		Audit: event,
	})
	if approveErr != nil {
		switch {
		case errors.Is(approveErr, store.ErrProposalNotPending):
			if updated.ID == "" {
				updated = proposal
			}
			return updated, domain.OnboardDevice{}, fmt.Errorf("%w: the proposal is %s", ErrProposalNotPending, updated.Status)
		case errors.Is(approveErr, store.ErrClientInactive):
			if updated.ID == "" {
				updated = proposal
			}
			if auditErr := m.audit("onboarding_proposal_cancel", nil, domain.AuditDecisionBlocked, domain.ResultOK,
				fmt.Sprintf("pending onboarding proposal %s was canceled: the requesting client credential is no longer active or allowed to request onboarding", proposal.ID)); auditErr != nil {
				return updated, domain.OnboardDevice{}, fmt.Errorf("%w: the requesting client credential is no longer active or is no longer allowed to request onboarding (the audit record could not be written: %v)", ErrInvalidState, auditErr)
			}
			return updated, domain.OnboardDevice{}, fmt.Errorf("%w: the requesting client credential is no longer active or is no longer allowed to request onboarding", ErrInvalidState)
		case errors.Is(approveErr, store.ErrNotFound):
			return proposal, domain.OnboardDevice{}, fmt.Errorf("%w: the discovery lead of this proposal no longer exists", ErrDeviceNotFound)
		case errors.Is(approveErr, ErrEmergencyStopEngaged):
			return proposal, domain.OnboardDevice{}, ErrEmergencyStopEngaged
		default:
			return proposal, domain.OnboardDevice{}, approveErr
		}
	}
	return updated, device, nil
}

// RejectProposal rejects a pending onboarding proposal and audits the
// decision without any sensitive value.
func (m *Manager) RejectProposal(id string) (domain.OnboardingProposal, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := m.expireProposalsLocked(); err != nil {
		return domain.OnboardingProposal{}, err
	}
	proposal, err := m.store.Proposal(id)
	if errors.Is(err, store.ErrNotFound) {
		return domain.OnboardingProposal{}, fmt.Errorf("%w: %s", ErrProposalNotFound, id)
	}
	if err != nil {
		return domain.OnboardingProposal{}, err
	}
	if proposal.Status != domain.ProposalPending {
		return proposal, fmt.Errorf("%w: the proposal is %s", ErrProposalNotPending, proposal.Status)
	}
	now := m.clock()
	if proposal.Expired(now) {
		if err := m.expireProposalsLocked(); err != nil {
			return proposal, err
		}
		current, loadErr := m.store.Proposal(id)
		if loadErr != nil {
			return proposal, loadErr
		}
		return current, fmt.Errorf("%w: the proposal is %s", ErrProposalNotPending, current.Status)
	}
	rejected, err := m.store.RejectProposalWithAudit(id, now, func(current domain.OnboardingProposal) domain.AuditEvent {
		return m.auditEvent("onboarding_proposal_reject", nil, domain.AuditDecisionDenied, domain.ResultOK,
			fmt.Sprintf("operator rejected onboarding proposal %s", current.ID))
	})
	if errors.Is(err, store.ErrProposalNotPending) {
		if current, loadErr := m.store.Proposal(id); loadErr == nil && current.Status != "" {
			return current, fmt.Errorf("%w: the proposal is %s", ErrProposalNotPending, current.Status)
		}
		return proposal, fmt.Errorf("%w: the proposal is %s", ErrProposalNotPending, proposal.Status)
	}
	if errors.Is(err, store.ErrNotFound) {
		return domain.OnboardingProposal{}, fmt.Errorf("%w: %s", ErrProposalNotFound, id)
	}
	if err != nil {
		return proposal, err
	}
	return rejected, nil
}

// expireProposalsForTest exposes the same expiry step with an explicit time
// for tests that drive the store clock.
func (m *Manager) expireProposalsForTest(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, _ = m.store.ExpireProposalsWithAudit(now, func(proposal domain.OnboardingProposal) domain.AuditEvent {
		return m.auditEvent("onboarding_proposal_expire", nil, domain.AuditDecisionBlocked, domain.ResultOK,
			fmt.Sprintf("pending onboarding proposal %s expired after its 15 minute lifetime", proposal.ID))
	})
}
