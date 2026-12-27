package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lba0zi/hometower/internal/audit"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/policy"
)

// ErrProposalNotPending means a proposal decision lost the race: the proposal
// is no longer pending or has already expired.
var ErrProposalNotPending = errors.New("store: the onboarding proposal is not pending")

// ErrClientInactive means the requesting client vanished, was revoked or is no
// longer allowed to request onboarding.
var ErrClientInactive = errors.New("store: the requesting client is not allowed to request onboarding")

// ErrAuditWrite marks a failure to write the audit record of a transactional
// operation, so callers can report the audit failure distinctly.
var ErrAuditWrite = errors.New("store: the audit record could not be written")

type sqlExecer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

const auditInsertSQL = `INSERT INTO audit_events
	(id, time, client_code, device_code, action, decision, result_code, request_id, policy_version, duration_ms, note)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(id) DO NOTHING`

func insertAuditExec(execer sqlExecer, event domain.AuditEvent) error {
	_, err := execer.Exec(auditInsertSQL,
		event.ID, formatTime(event.Time),
		audit.SanitizeText(event.ClientCode), audit.SanitizeText(event.DeviceCode),
		audit.SanitizeText(event.Action), string(event.Decision), string(event.ResultCode),
		audit.SanitizeText(event.RequestID), audit.SanitizeText(event.PolicyVersion),
		event.DurationMS, audit.SanitizeText(event.Note))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAuditWrite, fmt.Errorf("store: append audit event: %w", err))
	}
	return nil
}

func saveApprovalExec(execer sqlExecer, approval domain.Approval) error {
	_, err := execer.Exec(`INSERT INTO approvals
		(request_id, client, device_id, action, normalized_args, policy_version,
		 created_at, expires_at, single_use, decision, decided_at, consumed_at, canceled_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(request_id) DO UPDATE SET
			decision = excluded.decision, decided_at = excluded.decided_at,
			consumed_at = excluded.consumed_at, canceled_at = excluded.canceled_at`,
		approval.RequestID, string(approval.Client), approval.DeviceID, string(approval.Action),
		approval.NormalizedArgs, approval.PolicyVersion,
		formatTime(approval.CreatedAt), formatTime(approval.ExpiresAt),
		boolToInt(approval.SingleUse), string(approval.Decision),
		formatTime(approval.DecidedAt), formatTime(approval.ConsumedAt), formatTime(approval.CanceledAt))
	if err != nil {
		return fmt.Errorf("store: save approval: %w", err)
	}
	return nil
}

func saveProposalExec(execer sqlExecer, proposal domain.OnboardingProposal) error {
	if strings.TrimSpace(proposal.ID) == "" {
		return errors.New("store: a proposal needs an id")
	}
	_, err := execer.Exec(`INSERT INTO onboarding_proposals (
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

func saveClientExec(execer sqlExecer, client domain.Client) error {
	if strings.TrimSpace(client.ID) == "" {
		return errors.New("store: a client needs an id")
	}
	if !looksLikeHash(client.TokenHash) {
		return errors.New("store: refusing to store anything that is not a SHA-256 hex token hash")
	}
	_, err := execer.Exec(`INSERT INTO clients (id, code, display_name, token_hash, revoked, created_at, revoked_at,
			allow_discovery_read, allow_onboarding_request, paused, paused_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			code = excluded.code, display_name = excluded.display_name,
			token_hash = excluded.token_hash, revoked = excluded.revoked,
			revoked_at = excluded.revoked_at,
			allow_discovery_read = excluded.allow_discovery_read,
			allow_onboarding_request = excluded.allow_onboarding_request,
			paused = excluded.paused, paused_at = excluded.paused_at`,
		client.ID, client.Code, client.DisplayName, client.TokenHash,
		boolToInt(client.Revoked), formatTime(client.CreatedAt), formatTime(client.RevokedAt),
		boolToInt(client.AllowDiscoveryRead), boolToInt(client.AllowOnboardingRequest),
		boolToInt(client.Paused), formatTime(client.PausedAt))
	if err != nil {
		return fmt.Errorf("store: save client: %w", err)
	}
	return nil
}

func saveDeviceExec(execer sqlExecer, device domain.OnboardDevice) error {
	if !domain.ValidSSHProfile(device.SSHProfile, device.OSFamily, device.Protocol, device.Username) {
		return errors.New("store: incompatible SSH profile")
	}
	if strings.TrimSpace(device.ID) == "" {
		return errors.New("store: a device needs an id")
	}
	_, err := execer.Exec(`INSERT INTO devices (
		id, code, alias, address, port, username, platform, adoption, reachability,
		host_key_algorithm, host_key_fingerprint, host_key_confirmed_at,
		observed_algorithm, observed_fingerprint, observed_at,
		key_ref, public_key, key_comment, unsupported_reason,
		remote_cleanup_pending, source, created_at, updated_at, last_seen, cleanup_note,
		cleanup_verification, os_family, protocol, group_name, paused, paused_at, last_failure, ssh_profile
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(id) DO UPDATE SET
		code = excluded.code, alias = excluded.alias, address = excluded.address,
		port = excluded.port, username = excluded.username, platform = excluded.platform,
		adoption = excluded.adoption, reachability = excluded.reachability,
		host_key_algorithm = excluded.host_key_algorithm,
		host_key_fingerprint = excluded.host_key_fingerprint,
		host_key_confirmed_at = excluded.host_key_confirmed_at,
		observed_algorithm = excluded.observed_algorithm,
		observed_fingerprint = excluded.observed_fingerprint,
		observed_at = excluded.observed_at,
		key_ref = excluded.key_ref, public_key = excluded.public_key,
		key_comment = excluded.key_comment, unsupported_reason = excluded.unsupported_reason,
		remote_cleanup_pending = excluded.remote_cleanup_pending,
		source = excluded.source, updated_at = excluded.updated_at, last_seen = excluded.last_seen,
		cleanup_note = excluded.cleanup_note,
		cleanup_verification = excluded.cleanup_verification,
		os_family = excluded.os_family, protocol = excluded.protocol,
		group_name = excluded.group_name, paused = excluded.paused, paused_at = excluded.paused_at,
		last_failure = excluded.last_failure, ssh_profile = excluded.ssh_profile`,
		device.ID, device.Code, device.Alias, device.Address, device.Port, device.Username,
		device.Platform, string(device.Adoption), string(device.Reachability),
		device.HostKeyAlgorithm, device.HostKeyFingerprint, formatTime(device.HostKeyConfirmedAt),
		device.ObservedAlgorithm, device.ObservedFingerprint, formatTime(device.ObservedAt),
		device.KeyRef, device.PublicKey, device.KeyComment, device.UnsupportedReason,
		boolToInt(device.RemoteCleanupPending), device.Source,
		formatTime(device.CreatedAt), formatTime(device.UpdatedAt), formatTime(device.LastSeen),
		device.CleanupNote, string(device.CleanupVerification),
		deviceOSFamily(device), deviceProtocol(device), device.Group,
		boolToInt(device.Paused), formatTime(device.PausedAt), encodeFailure(device.LastFailure), device.SSHProfile)
	if err != nil {
		return fmt.Errorf("store: save device: %w", err)
	}
	return nil
}

func cancelOpenApprovalsExec(execer sqlExecer, deviceID, clientID string, now time.Time) (int, error) {
	const empty = ""
	query := `UPDATE approvals SET decision = ?, decided_at = ?, canceled_at = ?
		WHERE decision IN (?, ?) AND consumed_at = ? AND canceled_at = ?`
	args := []any{string(domain.DecisionCanceled), formatTime(now), formatTime(now),
		string(domain.DecisionPending), string(domain.DecisionApproved), empty, empty}
	if strings.TrimSpace(deviceID) != "" {
		query += " AND device_id = ?"
		args = append(args, deviceID)
	}
	if strings.TrimSpace(clientID) != "" {
		query += " AND client = ?"
		args = append(args, clientID)
	}
	result, err := execer.Exec(query, args...)
	if err != nil {
		return 0, fmt.Errorf("store: cancel the open approvals: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: cancel the open approvals: %w", err)
	}
	return int(affected), nil
}

func cancelPendingProposalsTx(tx *sql.Tx, clientID string, now time.Time) ([]domain.OnboardingProposal, error) {
	rows, err := tx.Query("SELECT "+proposalColumns+" FROM onboarding_proposals WHERE status = ? ORDER BY created_at, id", string(domain.ProposalPending))
	if err != nil {
		return nil, fmt.Errorf("store: list pending proposals: %w", err)
	}
	proposals := make([]domain.OnboardingProposal, 0, 4)
	for rows.Next() {
		proposal, err := scanProposal(rows)
		if err != nil {
			rows.Close()
			return nil, fmt.Errorf("store: scan proposal: %w", err)
		}
		if strings.TrimSpace(clientID) != "" && proposal.ClientID != clientID {
			continue
		}
		proposals = append(proposals, proposal)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	_ = rows.Close()

	canceled := make([]domain.OnboardingProposal, 0, len(proposals))
	for _, proposal := range proposals {
		result, err := tx.Exec(`UPDATE onboarding_proposals
			SET status = ?, decided_at = ?
			WHERE id = ? AND status = ?`,
			string(domain.ProposalCanceled), formatTime(now), proposal.ID, string(domain.ProposalPending))
		if err != nil {
			return nil, fmt.Errorf("store: cancel the pending proposal: %w", err)
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return nil, fmt.Errorf("store: cancel the pending proposal: %w", err)
		}
		if affected != 1 {
			continue
		}
		proposal.Status = domain.ProposalCanceled
		proposal.DecidedAt = now
		canceled = append(canceled, proposal)
	}
	return canceled, nil
}

func bumpPolicyVersionTx(tx *sql.Tx, now time.Time) (string, error) {
	if _, err := tx.Exec("UPDATE policy_state SET counter = counter + 1, updated_at = ? WHERE id = 1",
		formatTime(now)); err != nil {
		return "", fmt.Errorf("store: bump the policy counter: %w", err)
	}
	var counter int
	if err := tx.QueryRow("SELECT counter FROM policy_state WHERE id = 1").Scan(&counter); err != nil {
		return "", fmt.Errorf("store: read the policy counter: %w", err)
	}
	if counter <= 0 {
		counter = 1
	}
	return policy.Version(counter), nil
}

// SaveApprovalWithAudit records one approval and its audit event in one
// SQLite transaction, so an approval is never visible without its audit
// record and a failed audit write never returns an unsaved approval.
func (s *Store) SaveApprovalWithAudit(approval domain.Approval, event domain.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store: the ledger is closed")
	}
	if fault := s.auditFaultLocked(); fault != nil {
		return fmt.Errorf("%w: %v", ErrAuditWrite, fault)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("store: begin the approval transaction: %w", err)
	}
	if err := saveApprovalExec(tx, approval); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := insertAuditExec(tx, event); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit the approval transaction: %w", err)
	}
	return nil
}

// SaveProposalWithAudit records one onboarding proposal and its audit event in
// one SQLite transaction, so an unsaved proposal is never returned as
// pending.
func (s *Store) SaveProposalWithAudit(proposal domain.OnboardingProposal, event domain.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store: the ledger is closed")
	}
	if fault := s.auditFaultLocked(); fault != nil {
		return fmt.Errorf("%w: %v", ErrAuditWrite, fault)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("store: begin the proposal transaction: %w", err)
	}
	if err := saveProposalExec(tx, proposal); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := insertAuditExec(tx, event); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit the proposal transaction: %w", err)
	}
	return nil
}

// FinalizeAudit updates the durable start record of one call with its
// completion outcome. A missing start record is an error, never a silent
// success.
func (s *Store) FinalizeAudit(event domain.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store: the ledger is closed")
	}
	if fault := s.auditFaultLocked(); fault != nil {
		return fmt.Errorf("store: the audit record could not be written: %w", fault)
	}
	if strings.TrimSpace(event.ID) == "" {
		return errors.New("store: finalize audit: an id is required")
	}
	result, err := s.db.Exec(`UPDATE audit_events SET
		time = ?, client_code = ?, device_code = ?, action = ?, decision = ?,
		result_code = ?, request_id = ?, policy_version = ?, duration_ms = ?, note = ?
		WHERE id = ?`,
		formatTime(event.Time),
		audit.SanitizeText(event.ClientCode), audit.SanitizeText(event.DeviceCode),
		audit.SanitizeText(event.Action), string(event.Decision), string(event.ResultCode),
		audit.SanitizeText(event.RequestID), audit.SanitizeText(event.PolicyVersion),
		event.DurationMS, audit.SanitizeText(event.Note), event.ID)
	if err != nil {
		return fmt.Errorf("store: finalize audit event: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: finalize audit event: %w", err)
	}
	if affected != 1 {
		return fmt.Errorf("store: finalize audit event: the start record %s was not found", event.ID)
	}
	return nil
}

// SaveDeviceAndCancelApprovals persists one device transition and cancels
// every open approval of that device in one SQLite transaction. Either both
// changes commit or neither does, so a caller never claims approvals were
// voided when the device change failed.
func (s *Store) SaveDeviceAndCancelApprovals(device domain.OnboardDevice, now time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return 0, errors.New("store: the ledger is closed")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, fmt.Errorf("store: begin the device transaction: %w", err)
	}
	if err := saveDeviceExec(tx, device); err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	voided, err := cancelOpenApprovalsExec(tx, device.ID, "", now)
	if err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("store: commit the device transaction: %w", err)
	}
	return voided, nil
}

// CancelDeviceApprovalsAndProposals voids every open approval of one device
// and cancels every pending onboarding proposal bound to that device in one
// SQLite transaction. It is deliberately separate from the device state write
// so a revocation can durably deny local access even when approval cleanup
// fails.
func (s *Store) CancelDeviceApprovalsAndProposals(deviceID string, now time.Time) (int, []domain.OnboardingProposal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return 0, nil, errors.New("store: the ledger is closed")
	}
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		return 0, nil, errors.New("store: a device id is required")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, nil, fmt.Errorf("store: begin the device approval cleanup transaction: %w", err)
	}
	voided, err := cancelOpenApprovalsExec(tx, deviceID, "", now)
	if err != nil {
		_ = tx.Rollback()
		return 0, nil, err
	}
	canceled, err := cancelPendingProposalsForDeviceTx(tx, deviceID, now)
	if err != nil {
		_ = tx.Rollback()
		return 0, nil, err
	}
	if err := tx.Commit(); err != nil {
		return 0, nil, fmt.Errorf("store: commit the device approval cleanup transaction: %w", err)
	}
	return voided, canceled, nil
}

func cancelPendingProposalsForDeviceTx(tx *sql.Tx, deviceID string, now time.Time) ([]domain.OnboardingProposal, error) {
	rows, err := tx.Query("SELECT "+proposalColumns+" FROM onboarding_proposals WHERE status = ? AND device_id = ? ORDER BY created_at, id",
		string(domain.ProposalPending), deviceID)
	if err != nil {
		return nil, fmt.Errorf("store: list pending device proposals: %w", err)
	}
	proposals := make([]domain.OnboardingProposal, 0, 4)
	for rows.Next() {
		proposal, err := scanProposal(rows)
		if err != nil {
			rows.Close()
			return nil, fmt.Errorf("store: scan proposal: %w", err)
		}
		proposals = append(proposals, proposal)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	_ = rows.Close()
	canceled := make([]domain.OnboardingProposal, 0, len(proposals))
	for _, proposal := range proposals {
		result, err := tx.Exec(`UPDATE onboarding_proposals
			SET status = ?, decided_at = ?
			WHERE id = ? AND status = ?`,
			string(domain.ProposalCanceled), formatTime(now), proposal.ID, string(domain.ProposalPending))
		if err != nil {
			return nil, fmt.Errorf("store: cancel the pending device proposal: %w", err)
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return nil, fmt.Errorf("store: cancel the pending device proposal: %w", err)
		}
		if affected != 1 {
			continue
		}
		proposal.Status = domain.ProposalCanceled
		proposal.DecidedAt = now
		canceled = append(canceled, proposal)
	}
	return canceled, nil
}

// CancelOpenApprovalsAndProposals cancels every open approval and every
// pending onboarding proposal matching the filter in one SQLite transaction.
// An empty filter matches everything.
func (s *Store) CancelOpenApprovalsAndProposals(deviceID, clientID string, now time.Time) (int, []domain.OnboardingProposal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return 0, nil, errors.New("store: the ledger is closed")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, nil, fmt.Errorf("store: begin the cancellation transaction: %w", err)
	}
	voided, err := cancelOpenApprovalsExec(tx, deviceID, clientID, now)
	if err != nil {
		_ = tx.Rollback()
		return 0, nil, err
	}
	canceled, err := cancelPendingProposalsTx(tx, clientID, now)
	if err != nil {
		_ = tx.Rollback()
		return 0, nil, err
	}
	if err := tx.Commit(); err != nil {
		return 0, nil, fmt.Errorf("store: commit the cancellation transaction: %w", err)
	}
	return voided, canceled, nil
}

// SaveClientAndCancelProposals records a client and optionally cancels its
// pending proposals in one transaction.
func (s *Store) SaveClientAndCancelProposals(client domain.Client, cancelProposals bool, now time.Time) ([]domain.OnboardingProposal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, errors.New("store: the ledger is closed")
	}
	if strings.TrimSpace(client.ID) == "" {
		return nil, errors.New("store: a client needs an id")
	}
	if !looksLikeHash(client.TokenHash) {
		return nil, errors.New("store: refusing to store anything that is not a SHA-256 hex token hash")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("store: begin the client transaction: %w", err)
	}
	if err := saveClientExec(tx, client); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	var canceled []domain.OnboardingProposal
	if cancelProposals {
		canceled, err = cancelPendingProposalsTx(tx, client.ID, now)
		if err != nil {
			_ = tx.Rollback()
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("store: commit the client transaction: %w", err)
	}
	return canceled, nil
}

// RevokeClientAndCancel marks a client credential revoked, bumps the local
// policy version, voids its open approvals and cancels its pending proposals
// in one SQLite transaction.
func (s *Store) RevokeClientAndCancel(client domain.Client, now time.Time) (string, int, []domain.OnboardingProposal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return "", 0, nil, errors.New("store: the ledger is closed")
	}
	if strings.TrimSpace(client.ID) == "" {
		return "", 0, nil, errors.New("store: a client needs an id")
	}
	if !looksLikeHash(client.TokenHash) {
		return "", 0, nil, errors.New("store: refusing to store anything that is not a SHA-256 hex token hash")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return "", 0, nil, fmt.Errorf("store: begin the client revoke transaction: %w", err)
	}
	if err := saveClientExec(tx, client); err != nil {
		_ = tx.Rollback()
		return "", 0, nil, err
	}
	version, err := bumpPolicyVersionTx(tx, now)
	if err != nil {
		_ = tx.Rollback()
		return "", 0, nil, err
	}
	voided, err := cancelOpenApprovalsExec(tx, "", client.ID, now)
	if err != nil {
		_ = tx.Rollback()
		return "", 0, nil, err
	}
	canceled, err := cancelPendingProposalsTx(tx, client.ID, now)
	if err != nil {
		_ = tx.Rollback()
		return "", 0, nil, err
	}
	if err := tx.Commit(); err != nil {
		return "", 0, nil, fmt.Errorf("store: commit the client revoke transaction: %w", err)
	}
	return version, voided, canceled, nil
}

// ApproveProposalInput carries the atomic proposal approval of one pending
// onboarding proposal.
type ApproveProposalInput struct {
	ProposalID string
	Now        time.Time
	Device     domain.OnboardDevice
	Lead       domain.DiscoveryLead
	Guard      func() error
	Audit      domain.AuditEvent
}

// ApproveProposalAtomic verifies the proposal is still pending and not
// expired, the requesting client still exists, is not revoked and is still
// allowed to request onboarding, then transitions the proposal to approved
// and registers the device and adopted lead state in one SQLite transaction.
func (s *Store) ApproveProposalAtomic(in ApproveProposalInput) (domain.OnboardingProposal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return domain.OnboardingProposal{}, errors.New("store: the ledger is closed")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return domain.OnboardingProposal{}, fmt.Errorf("store: begin the proposal approval transaction: %w", err)
	}
	rollback := func(retErr error) (domain.OnboardingProposal, error) {
		_ = tx.Rollback()
		return domain.OnboardingProposal{}, retErr
	}
	if in.Guard != nil {
		if err := in.Guard(); err != nil {
			return rollback(err)
		}
	}
	row := tx.QueryRow("SELECT "+proposalColumns+" FROM onboarding_proposals WHERE id = ?", in.ProposalID)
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
	if proposal.Expired(in.Now) {
		proposal.Status = domain.ProposalExpired
		proposal.DecidedAt = in.Now
		if _, err := tx.Exec(`UPDATE onboarding_proposals SET status = ?, decided_at = ? WHERE id = ? AND status = ?`,
			string(domain.ProposalExpired), formatTime(in.Now), proposal.ID, string(domain.ProposalPending)); err != nil {
			return rollback(fmt.Errorf("store: expire proposal: %w", err))
		}
		if err := tx.Commit(); err != nil {
			return domain.OnboardingProposal{}, fmt.Errorf("store: commit proposal expiry: %w", err)
		}
		return proposal, ErrProposalNotPending
	}
	clientRow := tx.QueryRow("SELECT "+clientColumns+" FROM clients WHERE id = ?", proposal.ClientID)
	client, err := scanClient(clientRow)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return rollback(fmt.Errorf("store: read requesting client: %w", err))
	}
	clientInactive := errors.Is(err, sql.ErrNoRows) || client.Revoked || !client.AllowOnboardingRequest
	if clientInactive {
		proposal.Status = domain.ProposalCanceled
		proposal.DecidedAt = in.Now
		if _, err := tx.Exec(`UPDATE onboarding_proposals SET status = ?, decided_at = ? WHERE id = ? AND status = ?`,
			string(domain.ProposalCanceled), formatTime(in.Now), proposal.ID, string(domain.ProposalPending)); err != nil {
			return rollback(fmt.Errorf("store: cancel proposal: %w", err))
		}
		if err := tx.Commit(); err != nil {
			return domain.OnboardingProposal{}, fmt.Errorf("store: commit proposal cancellation: %w", err)
		}
		return proposal, ErrClientInactive
	}
	if strings.TrimSpace(in.Lead.ID) == "" {
		in.Lead.ID = proposal.LeadID
	}
	services, err := marshalStrings(in.Lead.Services)
	if err != nil {
		return rollback(fmt.Errorf("store: encode lead services: %w", err))
	}
	sources, err := marshalStrings(in.Lead.Sources)
	if err != nil {
		return rollback(fmt.Errorf("store: encode lead sources: %w", err))
	}
	result, err := tx.Exec(`UPDATE leads SET
		device_name = ?, hostname = ?, address = ?, port = ?, service_type = ?, source = ?,
		vendor = ?, mac_prefix = ?, device_kind = ?, os_hint = ?, protocol_hint = ?,
		services = ?, sources = ?, state = ?, note = ?, discovered_at = ?
		WHERE id = ?`,
		in.Lead.DeviceName, in.Lead.Hostname, in.Lead.Address, in.Lead.Port,
		in.Lead.ServiceType, in.Lead.Source, in.Lead.Vendor, in.Lead.MACPrefix,
		in.Lead.DeviceKind, string(in.Lead.OSHint), string(in.Lead.ProtocolHint),
		services, sources, string(in.Lead.State), in.Lead.Note,
		formatTime(in.Lead.DiscoveredAt), in.Lead.ID)
	if err != nil {
		return rollback(fmt.Errorf("store: adopt lead: %w", err))
	}
	if affected, affErr := result.RowsAffected(); affErr != nil {
		return rollback(fmt.Errorf("store: adopt lead: %w", affErr))
	} else if affected == 0 {
		return rollback(ErrNotFound)
	}
	if err := saveDeviceExec(tx, in.Device); err != nil {
		return rollback(err)
	}
	result, err = tx.Exec(`UPDATE onboarding_proposals SET status = ?, device_id = ?, decided_at = ?
		WHERE id = ? AND status = ?`,
		string(domain.ProposalApproved), in.Device.ID, formatTime(in.Now), proposal.ID, string(domain.ProposalPending))
	if err != nil {
		return rollback(fmt.Errorf("store: approve proposal: %w", err))
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return rollback(fmt.Errorf("store: approve proposal: %w", err))
	}
	if affected != 1 {
		return rollback(ErrProposalNotPending)
	}
	if err := insertAuditExec(tx, in.Audit); err != nil {
		return rollback(err)
	}
	if err := tx.Commit(); err != nil {
		return domain.OnboardingProposal{}, fmt.Errorf("store: commit the proposal approval transaction: %w", err)
	}
	proposal.Status = domain.ProposalApproved
	proposal.DeviceID = in.Device.ID
	proposal.DecidedAt = in.Now
	return proposal, nil
}
