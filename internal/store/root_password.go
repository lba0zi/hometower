package store

import (
	"database/sql"
	"errors"
)

// These markers are local management metadata, never authentication material.
// A missing row means no consent, including for every pre-upgrade device.
const (
	RootSaved   = "saved"
	RootCleanup = "cleanup"
)

func (s *Store) RootPasswordState(id string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var state string
	err := s.db.QueryRow("SELECT state FROM root_password_state WHERE device_id=?", id).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return state, err
}

func (s *Store) SetRootPasswordState(id, state string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if state == "" {
		_, err := s.db.Exec("DELETE FROM root_password_state WHERE device_id=?", id)
		return err
	}
	_, err := s.db.Exec(`INSERT INTO root_password_state(device_id,state) VALUES(?,?)
 ON CONFLICT(device_id) DO UPDATE SET state=excluded.state`, id, state)
	return err
}
