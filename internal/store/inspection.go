package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/lba0zi/hometower/internal/domain"
)

func scanSchedule(r scanner) (domain.InspectionSchedule, error) {
	var id, rev, raw string
	var item domain.InspectionSchedule
	if err := r.Scan(&id, &rev, &raw); err != nil {
		return item, err
	}
	if json.Unmarshal([]byte(raw), &item) != nil || item.DeviceID != id || item.Revision != rev || rev == "" {
		return domain.InspectionSchedule{}, errors.New("invalid inspection record")
	}
	return item, nil
}

func (s *Store) Inspection(id string) (domain.InspectionSchedule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	item, err := scanSchedule(s.db.QueryRow("SELECT device_id,revision,schedule FROM inspections WHERE device_id=?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.InspectionSchedule{DeviceID: id, Settings: domain.InspectionSettings{Mode: "manual", Services: []string{}}}, nil
	}
	return item, err
}

func (s *Store) ScheduledInspections() ([]domain.InspectionSchedule, error) {
	return s.inspections(true)
}

// InspectionSchedules includes on-demand devices with an explicit scope.
// A device with no saved schedule defaults to on demand.
func (s *Store) InspectionSchedules() ([]domain.InspectionSchedule, error) {
	return s.inspections(false)
}

func (s *Store) inspections(scheduledOnly bool) ([]domain.InspectionSchedule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT i.device_id,i.revision,i.schedule FROM inspections i
		JOIN devices d ON d.id=i.device_id WHERE (NOT ? OR d.paused=0) AND d.adoption='managed'`, scheduledOnly)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []domain.InspectionSchedule
	for rows.Next() {
		item, err := scanSchedule(rows)
		if err != nil {
			return nil, err
		}
		if !scheduledOnly || item.Settings.Mode != "manual" {
			items = append(items, item)
		}
	}
	return items, rows.Err()
}

// SaveInspection makes the owner's choice and its audit entry atomic.
// Comparing the device snapshot also catches a concurrent re-enrollment.
func (s *Store) SaveInspection(d domain.OnboardDevice, item domain.InspectionSchedule, event domain.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.auditFaultLocked(); err != nil {
		return fmt.Errorf("%w: %v", ErrAuditWrite, err)
	}
	raw, err := json.Marshal(item)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.Exec(`INSERT INTO inspections (device_id,revision,schedule)
		SELECT id,?,? FROM devices WHERE id=? AND adoption='managed' AND updated_at=?
		ON CONFLICT(device_id) DO UPDATE SET revision=excluded.revision,schedule=excluded.schedule`,
		item.Revision, string(raw), item.DeviceID, formatTime(d.UpdatedAt))
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return ErrNotFound
	}
	if err := insertAuditExec(tx, event); err != nil {
		return err
	}
	return tx.Commit()
}

// A finishing round cannot reinstate a deleted or superseded policy.
func (s *Store) AdvanceInspection(item domain.InspectionSchedule) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := json.Marshal(item)
	if err != nil {
		return err
	}
	result, err := s.db.Exec("UPDATE inspections SET schedule=? WHERE device_id=? AND revision=?", string(raw), item.DeviceID, item.Revision)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return ErrNotFound
	}
	return nil
}
