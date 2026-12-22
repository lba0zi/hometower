package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Blob names are generated internally. They are restricted to a closed shape
// so a caller can never escape the owner-only blob directory.
func validBlobName(name string) bool {
	if len(name) == 0 || len(name) > 120 {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '-' || r == '_':
		default:
			return false
		}
	}
	return true
}

func (s *Store) blobDir() string {
	return filepath.Join(filepath.Dir(s.path), "blobs")
}

func (s *Store) ensureBlobDirLocked() (string, error) {
	dir := s.blobDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("store: create the private blob directory: %w", err)
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return "", errors.New("invalid blob directory")
	}
	if err := tightenDir(dir); err != nil {
		return "", err
	}
	return dir, nil
}

// SaveBlob stores an owner-only staged or backup body under the data
// directory. The file is written to a private temporary file, synced and
// atomically renamed into place with 0600 / owner-only protection.
func (s *Store) SaveBlob(name string, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store: the ledger is closed")
	}
	if !validBlobName(name) {
		return errors.New("store: invalid blob name")
	}
	dir, err := s.ensureBlobDirLocked()
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".blob-*.tmp")
	if err != nil {
		return fmt.Errorf("store: create blob temporary file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := ensurePrivateFile(tmpName); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("store: write blob: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("store: sync blob: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("store: close blob: %w", err)
	}
	target := filepath.Join(dir, name)
	if err := os.Rename(tmpName, target); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("store: place blob: %w", err)
	}
	return ensurePrivateFile(target)
}

// ReadBlob returns the exact bytes of one private blob.
func (s *Store) ReadBlob(name string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !validBlobName(name) {
		return nil, errors.New("store: invalid blob name")
	}
	dir, err := s.ensureBlobDirLocked()
	if err != nil {
		return nil, err
	}
	file := filepath.Join(dir, name)
	if info, err := os.Lstat(file); err != nil || !info.Mode().IsRegular() || info.Size() > 32768 {
		return nil, ErrNotFound
	}
	data, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: read blob: %w", err)
	}
	return data, nil
}

// DeleteBlob removes one private blob. A missing blob is an idempotent
// success so failed proposal cleanup can always be retried.
func (s *Store) DeleteBlob(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !validBlobName(name) {
		return errors.New("store: invalid blob name")
	}
	if err := os.Remove(filepath.Join(s.blobDir(), name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("store: delete blob: %w", err)
	}
	return nil
}

// BlobDir returns the private blob directory path for local diagnostics.
func (s *Store) BlobDir() string { return s.blobDir() }
