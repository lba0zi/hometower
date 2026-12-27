package store

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"github.com/lba0zi/hometower/internal/domain"
)

// ReplaceGrant commits the grant, version change, approval cancellations and
// operator audit record together. Revocation remains a separate fail-safe path.
func (s *Store) ReplaceGrant(grant domain.AgentGrant, event domain.AuditEvent) (string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return "", 0, errors.New("store: the ledger is closed")
	}
	if fault := s.auditFaultLocked(); fault != nil {
		return "", 0, fmt.Errorf("%w: %v", ErrAuditWrite, fault)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return "", 0, err
	}
	defer tx.Rollback()
	version, err := bumpPolicyVersionTx(tx, grant.UpdatedAt)
	if err != nil {
		return "", 0, err
	}
	grant.PolicyVersion = version
	if err := saveGrantExec(tx, grant); err != nil {
		return "", 0, err
	}
	voided, err := cancelOpenApprovalsExec(tx, grant.DeviceID, grant.ClientID, grant.UpdatedAt)
	if err != nil {
		return "", 0, err
	}
	event.PolicyVersion = version
	event.Note = fmt.Sprintf("grant replaced with %d action(s) and %d read rule(s), %d approval(s) voided", len(grant.Actions), len(grant.AccessRules), voided)
	if err := insertAuditExec(tx, event); err != nil {
		return "", 0, err
	}
	return version, voided, tx.Commit()
}

// Drop overrides in the same transaction that removes a service. Adding the
// name again later must not revive any earlier automatic access.
func pruneServiceRules(tx *sql.Tx, p domain.DevicePolicy, version string) error {
	rows, err := tx.Query("SELECT "+grantColumns+" FROM grants WHERE device_id = ?", p.DeviceID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var changed []domain.AgentGrant
	for rows.Next() {
		g, err := scanGrant(rows)
		if err != nil {
			return err
		}
		before := len(g.AccessRules)
		g.AccessRules = slices.DeleteFunc(g.AccessRules, func(rule domain.AccessRule) bool {
			return rule.Action == domain.ActionServiceHealth && !p.AllowsService(rule.Service)
		})
		if before != len(g.AccessRules) {
			g.PolicyVersion = version
			g.UpdatedAt = p.UpdatedAt
			changed = append(changed, g)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, g := range changed {
		if err := saveGrantExec(tx, g); err != nil {
			return err
		}
	}
	return nil
}
