// Package ownercheck implements an opt-in local step-up. A dedicated private
// directory contains only verifier names. Codes are issued once, offline.
package ownercheck

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func name(code string) string {
	digest := sha256.Sum256([]byte(code))
	return hex.EncodeToString(digest[:])
}
func CheckDir(dir string) error {
	fi, e := os.Lstat(dir)
	if !filepath.IsAbs(dir) || e != nil || !fi.IsDir() || (runtime.GOOS != "windows" && fi.Mode().Perm()&0077 != 0) {
		return errors.New("owner code directory must be an existing private absolute directory")
	}
	return nil
}

func Generate(dir string) ([]string, error) {
	if !filepath.IsAbs(dir) {
		return nil, errors.New("choose a new absolute directory")
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return nil, err
	}
	if err := CheckDir(dir); err != nil {
		return nil, err
	}
	var codes []string
	for range 24 {
		code := rand.Text()
		f, err := os.OpenFile(filepath.Join(dir, name(code)), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return nil, err
		}
		if err = f.Close(); err != nil {
			return nil, err
		}
		codes = append(codes, code)
	}
	return codes, nil
}

// Consume admits at most one request across concurrent servers. A successful
// removal is not a reliable exclusive claim on platforms with deferred deletion.
// Keep a durable name reservation for the lifetime of this set (at most 24).
// Never roll it back after an I/O error or an interrupted request.
func Consume(dir, code string) bool {
	if len(code) != 26 || strings.TrimSpace(code) != code || CheckDir(dir) != nil {
		return false
	}
	path := filepath.Join(dir, name(code))
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() != 0 {
		return false
	}
	claim, err := os.OpenFile(path+".used", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return false
	}
	if err := claim.Close(); err != nil {
		return false
	}
	return os.Remove(path) == nil
}
