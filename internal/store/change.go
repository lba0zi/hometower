package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/lba0zi/hometower/internal/domain"
)

const changeColumns = `request_id, kind, requester_kind, client_id, client_code,
	device_id, device_code, file_ref, file_label, base_sha256, base_size,
	new_sha256, new_size, policy_version, restore_of, status, result_code, outcome,
	message, file_written, read_back_verified, service_effect, binding, expires_at,
	created_at, updated_at, applied_at`

func saveChangeExec(execer sqlExecer, change domain.ChangeRequest) error {
	if strings.TrimSpace(change.RequestID) == "" {
		return errors.New("store: a change request needs an id")
	}
	result, err := execer.Exec(`INSERT INTO change_requests (
			request_id, kind, requester_kind, client_id, client_code,
			device_id, device_code, file_ref, file_label, base_sha256, base_size,
			new_sha256, new_size, policy_version, restore_of, status, result_code, outcome,
			message, file_written, read_back_verified, service_effect, binding, expires_at,
			created_at, updated_at, applied_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(request_id) DO UPDATE SET
			status = excluded.status, result_code=excluded.result_code, file_written=excluded.file_written,
 read_back_verified=excluded.read_back_verified,updated_at=excluded.updated_at,applied_at=excluded.applied_at
 WHERE binding=excluded.binding AND ((status='pending_approval' AND excluded.status IN ('applying','denied','expired','canceled')) OR (status='applying' AND excluded.status IN ('applied','conflict','failed','status_unknown','canceled')))`,
		change.RequestID, change.Kind, change.RequesterKind, change.ClientID, change.ClientCode,
		change.DeviceID, change.DeviceCode, change.FileRef, change.FileLabel,
		change.BaseSHA256, change.BaseSize, change.NewSHA256, change.NewSize,
		change.PolicyVersion, change.RestoreOf, change.Status, change.ResultCode,
		change.Outcome, change.Message, boolToInt(change.FileWritten),
		boolToInt(change.ReadBackVerified), change.ServiceEffect, change.Binding, formatTime(change.ExpiresAt),
		formatTime(change.CreatedAt), formatTime(change.UpdatedAt), formatTime(change.AppliedAt))
	if err != nil {
		return fmt.Errorf("store: save change request: %w", err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return errors.New("invalid change transition")
	}
	return nil
}

// SaveChangeWithAudit updates a change request and appends its audit event in
// one transaction.
func (s *Store) SaveChangeWithAudit(change domain.ChangeRequest, event domain.AuditEvent) error {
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
		return fmt.Errorf("store: begin the change update transaction: %w", err)
	}
	if err := saveChangeExec(tx, change); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := insertAuditExec(tx, event); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit the change update transaction: %w", err)
	}
	return nil
}

// ChangeRequest returns one change request by id.
func (s *Store) ChangeRequest(id string) (domain.ChangeRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return domain.ChangeRequest{}, errors.New("store: the ledger is closed")
	}
	row := s.db.QueryRow("SELECT "+changeColumns+" FROM change_requests WHERE request_id = ?", id)
	change, err := scanChangeRequest(row)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.ChangeRequest{}, ErrNotFound
	}
	if err != nil {
		return domain.ChangeRequest{}, fmt.Errorf("store: read change request: %w", err)
	}
	return change, nil
}

// ChangeRequests returns every change request, newest first.
func (s *Store) ChangeRequests() ([]domain.ChangeRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, errors.New("store: the ledger is closed")
	}
	rows, err := s.db.Query("SELECT " + changeColumns + " FROM change_requests ORDER BY created_at DESC, request_id DESC")
	if err != nil {
		return nil, fmt.Errorf("store: list change requests: %w", err)
	}
	defer rows.Close()
	changes := make([]domain.ChangeRequest, 0, 8)
	for rows.Next() {
		change, err := scanChangeRequest(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan change request: %w", err)
		}
		changes = append(changes, change)
	}
	return changes, rows.Err()
}

func scanChangeRequest(row scanner) (domain.ChangeRequest, error) {
	var change domain.ChangeRequest
	var fileWritten, readBackVerified int
	var expiresAt, createdAt, updatedAt, appliedAt string
	if err := row.Scan(
		&change.RequestID, &change.Kind, &change.RequesterKind, &change.ClientID, &change.ClientCode,
		&change.DeviceID, &change.DeviceCode, &change.FileRef, &change.FileLabel,
		&change.BaseSHA256, &change.BaseSize, &change.NewSHA256, &change.NewSize,
		&change.PolicyVersion, &change.RestoreOf, &change.Status, &change.ResultCode,
		&change.Outcome, &change.Message, &fileWritten, &readBackVerified,
		&change.ServiceEffect, &change.Binding, &expiresAt, &createdAt, &updatedAt, &appliedAt); err != nil {
		return domain.ChangeRequest{}, err
	}
	change.FileWritten = fileWritten != 0
	change.ReadBackVerified = readBackVerified != 0
	change.ExpiresAt = parseTime(expiresAt)
	change.CreatedAt = parseTime(createdAt)
	change.UpdatedAt = parseTime(updatedAt)
	change.AppliedAt = parseTime(appliedAt)
	return change, nil
}

// MarkChangeUnknown is only a fallback after an already dispatched operation
// loses its audit sink. It cannot authorize, retry or claim success.
func (s *Store) MarkChangeUnknown(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store: the ledger is closed")
	}
	_, err := s.db.Exec("UPDATE change_requests SET status='status_unknown', result_code='status_unknown' WHERE request_id=? AND status='applying'", id)
	return err
}
