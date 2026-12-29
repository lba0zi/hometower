package store

import (
	"os"
)

// CreatePrivateDir creates a new private directory and refuses to reuse an
// existing one. Restore must never replace a live or previous installation.
func CreatePrivateDir(path string) error {
	if err := os.Mkdir(path, dataDirMode); err != nil {
		return err
	}
	if err := tightenDir(path); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// EnsureDataDir secures directories the controller creates. Existing
// directories belong to the operator and their permissions are retained.
func EnsureDataDir(dir string) error {
	_, statErr := os.Stat(dir)
	if err := os.MkdirAll(dir, dataDirMode); err != nil {
		return err
	}
	if os.IsNotExist(statErr) {
		return tightenDir(dir)
	}
	return nil
}
