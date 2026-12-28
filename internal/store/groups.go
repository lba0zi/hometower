package store

import (
	"errors"

	"github.com/lba0zi/hometower/internal/domain"
)

var ErrGroupChanged = errors.New("store: device selection changed")

// MoveGroup commits the entire selection and its audit trail together.
// Only metadata columns are written, never a stale device snapshot.
func (s *Store) MoveGroup(devices []domain.OnboardDevice, group string, events []domain.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store: the ledger is closed")
	}
	if len(devices) == 0 || len(events) != len(devices) {
		return ErrGroupChanged
	}
	if s.auditFaultLocked() != nil {
		return ErrAuditWrite
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for i, d := range devices {
		e := events[i]
		result, err := tx.Exec("UPDATE devices SET group_name=?,updated_at=? WHERE id=? AND group_name=? AND alias=? AND adoption<>?", group, formatTime(e.Time), d.ID, d.Group, d.Alias, domain.AdoptionRevoked)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return ErrGroupChanged
		}
		if err := insertAuditExec(tx, e); err != nil {
			return err
		}
	}
	return tx.Commit()
}
