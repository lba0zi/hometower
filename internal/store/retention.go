package store

import (
	"crypto/rand"
	"errors"
	"fmt"
	"github.com/lba0zi/hometower/internal/domain"
	"time"
)

// RetainAudit runs only at operator-configured local startup, under the exclusive
// controller lock. Never split a request across a cutoff, or discard evidence
// of an unfinished operation. Freed SQLite pages are reused, not vacuumed.
func (s *Store) RetainAudit(days int, now time.Time) (int64, error) {
	if days < 30 || days > 3650 || now.IsZero() {
		return 0, errors.New("audit retention must be 30 to 3650 days")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return 0, errors.New("ledger unavailable")
	}
	if err := s.auditFaultLocked(); err != nil {
		return 0, err
	}
	tx, e := s.db.Begin()
	if e != nil {
		return 0, e
	}
	defer tx.Rollback()
	cut := formatTime(now.UTC().AddDate(0, 0, -days))
	result, e := tx.Exec(`DELETE FROM audit_events WHERE julianday(time)<julianday(?)
 AND result_code<>'' AND decision NOT IN ('approval_pending','interrupted')
 AND request_id NOT IN (SELECT request_id FROM audit_events WHERE request_id<>'' AND
 (julianday(time) IS NULL OR julianday(time)>=julianday(?) OR result_code='' OR decision IN ('approval_pending','interrupted')))`, cut, cut)
	if e != nil {
		return 0, e
	}
	n, e := result.RowsAffected()
	if e != nil {
		return 0, e
	}
	if n > 0 {
		e = insertAuditExec(tx, domain.AuditEvent{ID: "aud-" + rand.Text(), Time: now, ClientCode: "operator", Action: "audit_retention", Decision: domain.AuditDecisionAutoAllowed, ResultCode: domain.ResultOK, Note: fmt.Sprintf("retained %d days, removed %d completed records", days, n)})
		if e != nil {
			return 0, e
		}
	}
	return n, tx.Commit()
}
