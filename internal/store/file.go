package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/lba0zi/hometower/internal/domain"
)

const registeredFileColumns = `id, device_id, label, path, allow_change, created_at, updated_at`

// SaveRegisteredFile inserts or replaces one locally registered read-only
// file. The path is stored only in the local ledger.
func (s *Store) SaveRegisteredFile(file domain.RegisteredFile) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store: the ledger is closed")
	}
	if strings.TrimSpace(file.Ref) == "" || strings.TrimSpace(file.DeviceID) == "" ||
		strings.TrimSpace(file.Path) == "" {
		return errors.New("store: a registered file needs a reference, device and path")
	}
	_, err := s.db.Exec(`INSERT INTO registered_files
		(id, device_id, label, path, allow_change, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			device_id = excluded.device_id, label = excluded.label, path = excluded.path,
			allow_change = excluded.allow_change, updated_at = excluded.updated_at`,
		file.Ref, file.DeviceID, file.Label, file.Path, boolToInt(file.AllowChange),
		formatTime(file.CreatedAt), formatTime(file.UpdatedAt))
	if err != nil {
		return fmt.Errorf("store: save registered file: %w", err)
	}
	return nil
}

// RegisteredFile returns one registered file by device and opaque reference.
func (s *Store) RegisteredFile(deviceID, ref string) (domain.RegisteredFile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return domain.RegisteredFile{}, errors.New("store: the ledger is closed")
	}
	row := s.db.QueryRow("SELECT "+registeredFileColumns+
		" FROM registered_files WHERE id = ? AND device_id = ?", ref, deviceID)
	file, err := scanRegisteredFile(row)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.RegisteredFile{}, ErrNotFound
	}
	if err != nil {
		return domain.RegisteredFile{}, fmt.Errorf("store: read registered file: %w", err)
	}
	return file, nil
}

// RegisteredFiles returns the files registered for one device, oldest first.
func (s *Store) RegisteredFiles(deviceID string) ([]domain.RegisteredFile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, errors.New("store: the ledger is closed")
	}
	rows, err := s.db.Query("SELECT "+registeredFileColumns+
		" FROM registered_files WHERE device_id = ? ORDER BY created_at, id", deviceID)
	if err != nil {
		return nil, fmt.Errorf("store: list registered files: %w", err)
	}
	defer rows.Close()
	files := make([]domain.RegisteredFile, 0, 4)
	for rows.Next() {
		file, err := scanRegisteredFile(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan registered file: %w", err)
		}
		files = append(files, file)
	}
	return files, rows.Err()
}

// AllRegisteredFiles returns every registered file ordered by device and
// creation time. It is used for local console management only.
func (s *Store) AllRegisteredFiles() ([]domain.RegisteredFile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, errors.New("store: the ledger is closed")
	}
	rows, err := s.db.Query("SELECT " + registeredFileColumns +
		" FROM registered_files ORDER BY device_id, created_at, id")
	if err != nil {
		return nil, fmt.Errorf("store: list all registered files: %w", err)
	}
	defer rows.Close()
	files := make([]domain.RegisteredFile, 0, 4)
	for rows.Next() {
		file, err := scanRegisteredFile(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan registered file: %w", err)
		}
		files = append(files, file)
	}
	return files, rows.Err()
}

// DeleteRegisteredFile removes one registered file of a device.
func (s *Store) DeleteRegisteredFile(deviceID, ref string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store: the ledger is closed")
	}
	result, err := s.db.Exec("DELETE FROM registered_files WHERE id = ? AND device_id = ?", ref, deviceID)
	if err != nil {
		return fmt.Errorf("store: delete registered file: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: delete registered file: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// RegisteredFileByPath returns an existing registration for the same device
// and path, if any, so a duplicate registration is stable instead of failing.
func (s *Store) RegisteredFileByPath(deviceID, path string) (domain.RegisteredFile, error) {
	files, err := s.RegisteredFiles(deviceID)
	if err != nil {
		return domain.RegisteredFile{}, err
	}
	for _, file := range files {
		if file.Path == path {
			return file, nil
		}
	}
	return domain.RegisteredFile{}, ErrNotFound
}

func scanRegisteredFile(row scanner) (domain.RegisteredFile, error) {
	var file domain.RegisteredFile
	var allowChange int
	var createdAt, updatedAt string
	if err := row.Scan(&file.Ref, &file.DeviceID, &file.Label, &file.Path, &allowChange, &createdAt, &updatedAt); err != nil {
		return domain.RegisteredFile{}, err
	}
	file.AllowChange = allowChange != 0
	file.CreatedAt = parseTime(createdAt)
	file.UpdatedAt = parseTime(updatedAt)
	return file, nil
}
