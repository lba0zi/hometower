package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/lba0zi/hometower/internal/domain"
)

// ReplaceGrant commits the grant, version change, approval cancellations and
// operator audit record together. Revocation remains a separate fail-safe path.
func (s *Store) ReplaceGrant(grant domain.AgentGrant, event domain.AuditEvent) (string, int, error) {
	return s.ReplaceGrants([]domain.AgentGrant{grant}, []domain.AuditEvent{event})
}

// ReplaceGrants applies one version to the entire reviewed set, including
// approval invalidation and one audit row per target, or rolls everything back.
func (s *Store) ReplaceGrants(grants []domain.AgentGrant, events []domain.AuditEvent) (string, int, error) {
	if len(grants) == 0 || len(events) != len(grants) {
		return "", 0, errors.New("invalid grant set")
	}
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
	version, err := bumpPolicyVersionTx(tx, grants[0].UpdatedAt)
	if err != nil {
		return "", 0, err
	}
	total := 0
	for i, grant := range grants {
		event := events[i]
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
		total += voided
	}
	return version, total, tx.Commit()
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

type ToolCount struct {
	Client  string        `json:"client"`
	Tool    domain.Action `json:"tool"`
	Total   int           `json:"total"`
	Success int           `json:"success"`
	Pending int           `json:"pending"`
	Last    string        `json:"last"`
}

func (s *Store) ToolCounts() ([]ToolCount, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query("SELECT client_code,action,count(*),sum(result_code=?),sum(result_code=?),max(time) FROM audit_events WHERE result_code<>'' AND client_code<>'' AND client_code<>'operator' GROUP BY client_code,action ORDER BY client_code,action", domain.ResultOK, domain.ResultApprovalPending)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ToolCount{}
	for rows.Next() {
		var v ToolCount
		if err = rows.Scan(&v.Client, &v.Tool, &v.Total, &v.Success, &v.Pending, &v.Last); err != nil {
			return nil, err
		}
		if v.Tool.KnownLocal() {
			out = append(out, v)
		}
	}
	return out, rows.Err()
}

// ConsumeRead reserves one read against exactly the grant and rule snapshot
// that passed the gate. A competing write or revocation fails closed.
func (s *Store) ConsumeRead(g domain.AgentGrant, a domain.Action, service string) bool {
	if g.Revoked || !g.Allows(a) || !a.ConfigurableRead() {
		return false
	}
	before, e := json.Marshal(g.AccessRules)
	if e != nil {
		return false
	}
	rules := slices.Clone(g.AccessRules)
	for i, r := range rules {
		if r.Action != a || r.Service != service {
			continue
		}
		if r.Mode != domain.AccessLimited || r.Remaining <= 0 {
			return false
		}
		rules[i].Remaining--
		after, e := json.Marshal(rules)
		if e != nil {
			return false
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.db == nil {
			return false
		}
		result, e := s.db.Exec("UPDATE grants SET access_rules=? WHERE client_id=? AND device_id=? AND policy_version=? AND revoked=0 AND access_rules=?", string(after), g.ClientID, g.DeviceID, g.PolicyVersion, string(before))
		if e != nil {
			return false
		}
		n, e := result.RowsAffected()
		return e == nil && n == 1
	}
	return false
}
