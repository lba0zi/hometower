//go:build !windows

package store

import (
	"fmt"
	"os"
)

// The owner-only modes of the ledger and of the directory that holds it.
const (
	// ledgerFileMode is the mode of the ledger file and of every backup.
	ledgerFileMode os.FileMode = 0o600
	// dataDirMode is the mode of a directory HomeTower creates for the ledger.
	dataDirMode os.FileMode = 0o700
)

// ensurePrivateFile applies the owner-only mode to a file before or after
// sensitive bytes are written to it.
func ensurePrivateFile(path string) error { return tighten(path) }

// tighten makes the ledger file readable and writable by its owner only.
//
// It is applied after the migration as well, because a brand new ledger file
// only exists once the migration touched it, and it must never keep the
// default of the process umask.
func tighten(path string) error {
	if err := os.Chmod(path, ledgerFileMode); err != nil {
		return fmt.Errorf("store: tighten the ledger permissions: %w", err)
	}
	return nil
}

// tightenDir makes a data directory HomeTower created accessible by its owner
// only, so the ledger inside it never inherits a wider mode from the umask.
func tightenDir(dir string) error {
	if err := os.Chmod(dir, dataDirMode); err != nil {
		return fmt.Errorf("store: tighten the data directory permissions: %w", err)
	}
	return nil
}
