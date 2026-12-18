package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
)

const proposalColumns = `id, client_id, client_name, lead_id, lead_ref, device_name, vendor,
	device_kind, os_hint, protocol_hint, port, suggested_alias, suggested_username, note,
	status, device_id, created_at, expires_at, decided_at`

// SaveProposal inserts or replaces one onboarding proposal.
func (s *Store) SaveProposal(proposal domain.OnboardingProposal) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store: the ledger is closed")
	}
	if strings.TrimSpace(proposal.ID) == "" {
		return errors.New("store: a proposal needs an id")
	}
	_, err := s.db.Exec(`INSERT INTO onboarding_proposals (
			id, client_id, client_name, lead_id, lead_ref, device_name, vendor,
			device_kind, os_hint, protocol_hint, port, suggested_alias, suggested_username, note,
			status, device_id, created_at, expires_at, decided_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			client_id = excluded.client_id, client_name = excluded.client_name,
			lead_id = excluded.lead_id, lead_ref = excluded.lead_ref,
			device_name = excluded.device_name, vendor = excluded.vendor,
			device_kind = excluded.device_kind, os_hint = excluded.os_hint,
			protocol_hint = excluded.protocol_hint, port = excluded.port,
			suggested_alias = excluded.suggested_alias,
			suggested_username = excluded.suggested_username,
			note = excluded.note, status = excluded.status, device_id = excluded.device_id,
			created_at = excluded.created_at, expires_at = excluded.expires_at,
			decided_at = excluded.decided_at`,
		proposal.ID, proposal.ClientID, proposal.ClientName, proposal.LeadID, proposal.LeadRef,
		proposal.DeviceName, proposal.Vendor, proposal.DeviceKind, string(proposal.OSHint),
		string(proposal.ProtocolHint), proposal.Port, proposal.SuggestedAlias,
		proposal.SuggestedUsername, proposal.Note, string(proposal.Status), proposal.DeviceID,
		formatTime(proposal.CreatedAt), formatTime(proposal.ExpiresAt), formatTime(proposal.DecidedAt))
	if err != nil {
		return fmt.Errorf("store: save proposal: %w", err)
	}
	return nil
}

// Proposal returns one onboarding proposal by id.
func (s *Store) Proposal(id string) (domain.OnboardingProposal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row := s.db.QueryRow("SELECT "+proposalColumns+" FROM onboarding_proposals WHERE id = ?", id)
	proposal, err := scanProposal(row)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.OnboardingProposal{}, ErrNotFound
	}
	if err != nil {
		return domain.OnboardingProposal{}, fmt.Errorf("store: read proposal: %w", err)
	}
	return proposal, nil
}

// Proposals returns every onboarding proposal, newest first.
func (s *Store) Proposals() ([]domain.OnboardingProposal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.proposalsLocked()
}

func (s *Store) proposalsLocked() ([]domain.OnboardingProposal, error) {
	rows, err := s.db.Query("SELECT " + proposalColumns + " FROM onboarding_proposals ORDER BY created_at DESC, id")
	if err != nil {
		return nil, fmt.Errorf("store: list proposals: %w", err)
	}
	defer rows.Close()
	proposals := make([]domain.OnboardingProposal, 0, 8)
	for rows.Next() {
		proposal, err := scanProposal(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan proposal: %w", err)
		}
		proposals = append(proposals, proposal)
	}
	return proposals, rows.Err()
}

func scanProposal(row scanner) (domain.OnboardingProposal, error) {
	var (
		proposal                     domain.OnboardingProposal
		osHint, protocolHint, status string
		createdAt, expiresAt         string
		decidedAt                    string
	)
	if err := row.Scan(&proposal.ID, &proposal.ClientID, &proposal.ClientName,
		&proposal.LeadID, &proposal.LeadRef, &proposal.DeviceName, &proposal.Vendor,
		&proposal.DeviceKind, &osHint, &protocolHint, &proposal.Port,
		&proposal.SuggestedAlias, &proposal.SuggestedUsername, &proposal.Note,
		&status, &proposal.DeviceID, &createdAt, &expiresAt, &decidedAt); err != nil {
		return domain.OnboardingProposal{}, err
	}
	proposal.OSHint = domain.OSFamily(osHint)
	proposal.ProtocolHint = domain.DeviceProtocol(protocolHint)
	proposal.Status = domain.ProposalStatus(status)
	proposal.CreatedAt = parseTime(createdAt)
	proposal.ExpiresAt = parseTime(expiresAt)
	proposal.DecidedAt = parseTime(decidedAt)
	return proposal, nil
}

func defaultProposalExpireAudit(proposal domain.OnboardingProposal, now time.Time) domain.AuditEvent {
	return domain.AuditEvent{
		ID:            "aud-expire-" + proposal.ID,
		Time:          now,
		ClientCode:    "",
		Action:        "onboarding_proposal_expire",
		Decision:      domain.AuditDecisionBlocked,
		ResultCode:    domain.ResultOK,
		PolicyVersion: "",
		Note:          fmt.Sprintf("pending onboarding proposal %s expired after its 15 minute lifetime", proposal.ID),
	}
}

// ExpireProposals moves every pending proposal whose expiry has passed to
// expired and records the audit event in the same SQLite transaction.
func (s *Store) ExpireProposals(now time.Time) ([]domain.OnboardingProposal, error) {
	return s.ExpireProposalsWithAudit(now, nil)
}

// ExpireProposalsWithAudit moves every overdue pending proposal to expired
// with a conditional UPDATE and inserts the corresponding audit event in one
// SQLite transaction. A failed update or audit write rolls the whole batch
// back rather than silently dropping an error.
func (s *Store) ExpireProposalsWithAudit(now time.Time, buildAudit func(domain.OnboardingProposal) domain.AuditEvent) ([]domain.OnboardingProposal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, errors.New("store: the ledger is closed")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("store: begin the proposal expiry transaction: %w", err)
	}
	rollback := func(retErr error) ([]domain.OnboardingProposal, error) {
		_ = tx.Rollback()
		return nil, retErr
	}
	rows, err := tx.Query("SELECT "+proposalColumns+" FROM onboarding_proposals WHERE status = ? ORDER BY created_at, id", string(domain.ProposalPending))
	if err != nil {
		return rollback(fmt.Errorf("store: list pending proposals: %w", err))
	}
	proposals := make([]domain.OnboardingProposal, 0, 4)
	for rows.Next() {
		proposal, scanErr := scanProposal(rows)
		if scanErr != nil {
			_ = rows.Close()
			return rollback(fmt.Errorf("store: scan proposal: %w", scanErr))
		}
		proposals = append(proposals, proposal)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return rollback(err)
	}
	_ = rows.Close()
	expired := make([]domain.OnboardingProposal, 0, 4)
	for _, proposal := range proposals {
		if !proposal.Expired(now) {
			continue
		}
		result, err := tx.Exec(`UPDATE onboarding_proposals SET status = ?, decided_at = ?
			WHERE id = ? AND status = ?`,
			string(domain.ProposalExpired), formatTime(now), proposal.ID, string(domain.ProposalPending))
		if err != nil {
			return rollback(fmt.Errorf("store: expire proposal: %w", err))
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return rollback(fmt.Errorf("store: expire proposal: %w", err))
		}
		if affected != 1 {
			continue
		}
		proposal.Status = domain.ProposalExpired
		proposal.DecidedAt = now
		event := defaultProposalExpireAudit(proposal, now)
		if buildAudit != nil {
			event = buildAudit(proposal)
		}
		if err := insertAuditExec(tx, event); err != nil {
			return rollback(err)
		}
		expired = append(expired, proposal)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("store: commit the proposal expiry transaction: %w", err)
	}
	return expired, nil
}

// RejectProposalWithAudit conditionally moves one still-pending proposal to
// rejected and inserts its audit event in the same SQLite transaction. A
// proposal that was canceled or decided concurrently is never overwritten.
func (s *Store) RejectProposalWithAudit(id string, now time.Time, buildAudit func(domain.OnboardingProposal) domain.AuditEvent) (domain.OnboardingProposal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return domain.OnboardingProposal{}, errors.New("store: the ledger is closed")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return domain.OnboardingProposal{}, fmt.Errorf("store: begin the proposal rejection transaction: %w", err)
	}
	rollback := func(retErr error) (domain.OnboardingProposal, error) {
		_ = tx.Rollback()
		return domain.OnboardingProposal{}, retErr
	}
	row := tx.QueryRow("SELECT "+proposalColumns+" FROM onboarding_proposals WHERE id = ?", id)
	proposal, err := scanProposal(row)
	if errors.Is(err, sql.ErrNoRows) {
		return rollback(ErrNotFound)
	}
	if err != nil {
		return rollback(fmt.Errorf("store: read proposal: %w", err))
	}
	if proposal.Status != domain.ProposalPending {
		return rollback(ErrProposalNotPending)
	}
	if proposal.Expired(now) {
		return rollback(ErrProposalNotPending)
	}
	result, err := tx.Exec(`UPDATE onboarding_proposals SET status = ?, decided_at = ?
		WHERE id = ? AND status = ?`,
		string(domain.ProposalRejected), formatTime(now), id, string(domain.ProposalPending))
	if err != nil {
		return rollback(fmt.Errorf("store: reject proposal: %w", err))
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return rollback(fmt.Errorf("store: reject proposal: %w", err))
	}
	if affected != 1 {
		return rollback(ErrProposalNotPending)
	}
	proposal.Status = domain.ProposalRejected
	proposal.DecidedAt = now
	event := domain.AuditEvent{
		ID:            "aud-reject-" + proposal.ID,
		Time:          now,
		Action:        "onboarding_proposal_reject",
		Decision:      domain.AuditDecisionDenied,
		ResultCode:    domain.ResultOK,
		PolicyVersion: "",
		Note:          fmt.Sprintf("operator rejected onboarding proposal %s", proposal.ID),
	}
	if buildAudit != nil {
		event = buildAudit(proposal)
	}
	if err := insertAuditExec(tx, event); err != nil {
		return rollback(err)
	}
	if err := tx.Commit(); err != nil {
		return domain.OnboardingProposal{}, fmt.Errorf("store: commit the proposal rejection transaction: %w", err)
	}
	return proposal, nil
}

// CancelPendingProposals cancels every pending proposal, or every pending
// proposal of one client when clientID is not empty, and returns the records
// that changed.
func (s *Store) CancelPendingProposals(clientID string, now time.Time) ([]domain.OnboardingProposal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, errors.New("store: the ledger is closed")
	}
	proposals, err := s.proposalsLocked()
	if err != nil {
		return nil, err
	}
	canceled := make([]domain.OnboardingProposal, 0, 4)
	for _, proposal := range proposals {
		if proposal.Status != domain.ProposalPending {
			continue
		}
		if strings.TrimSpace(clientID) != "" && proposal.ClientID != clientID {
			continue
		}
		proposal.Status = domain.ProposalCanceled
		proposal.DecidedAt = now
		if err := s.saveProposalLocked(proposal); err != nil {
			return canceled, err
		}
		canceled = append(canceled, proposal)
	}
	return canceled, nil
}

// saveProposalLocked updates a proposal row. The caller holds the lock.
func (s *Store) saveProposalLocked(proposal domain.OnboardingProposal) error {
	_, err := s.db.Exec(`UPDATE onboarding_proposals
		SET status = ?, device_id = ?, decided_at = ?
		WHERE id = ?`,
		string(proposal.Status), proposal.DeviceID, formatTime(proposal.DecidedAt), proposal.ID)
	if err != nil {
		return fmt.Errorf("store: update proposal: %w", err)
	}
	return nil
}

// PendingProposalForLead returns the newest pending proposal for a lead.
func (s *Store) PendingProposalForLead(leadID string) (domain.OnboardingProposal, bool, error) {
	proposals, err := s.Proposals()
	if err != nil {
		return domain.OnboardingProposal{}, false, err
	}
	for _, proposal := range proposals {
		if proposal.LeadID == leadID && proposal.Status == domain.ProposalPending {
			return proposal, true, nil
		}
	}
	return domain.OnboardingProposal{}, false, nil
}
