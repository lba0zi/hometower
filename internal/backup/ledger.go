package backup

import (
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/lba0zi/hometower/internal/store"
)

// Use a read-only connection instead of store.Open, which migrates and
// expires rows. Hold a SQLite read transaction throughout the snapshot and
// refuse WAL or an outstanding journal, including on pre-lock installations.
func ledger(dir string, snapshot func() error) error {
	p, e := filepath.Abs(filepath.Join(dir, store.FileName))
	if e != nil {
		return e
	}
	info, e := os.Lstat(p)
	if e != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return errors.New("missing or invalid controller ledger")
	}
	if info.Size() > maxSize {
		return errLimit
	}
	for _, suffix := range []string{"-journal", "-wal", "-shm"} {
		if _, err := os.Lstat(p + suffix); !os.IsNotExist(err) {
			return errors.New("outstanding SQLite journal, stop the controller cleanly first")
		}
	}
	uriPath := filepath.ToSlash(p)
	if !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath
	}
	uri := url.URL{Scheme: "file", Path: uriPath, RawQuery: "mode=ro"}
	db, e := sql.Open("sqlite", uri.String())
	if e != nil {
		return e
	}
	defer db.Close()
	tx, e := db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var schema, tables int
	var mode, status string
	if tx.QueryRow("PRAGMA user_version").Scan(&schema) != nil || schema != store.SchemaVersion {
		return errors.New("unsupported ledger schema, use the matching controller version")
	}
	if tx.QueryRow("PRAGMA journal_mode").Scan(&mode) != nil || mode != "delete" {
		return errors.New("non-default SQLite journal mode")
	}
	if tx.QueryRow("PRAGMA quick_check").Scan(&status) != nil || status != "ok" || tx.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('devices','audit_events','approvals')").Scan(&tables) != nil || tables != 3 {
		return errors.New("ledger integrity check failed")
	}
	if snapshot != nil {
		return snapshot()
	}
	return nil
}
