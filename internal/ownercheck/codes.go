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

// Exclusively removing the verifier admits one request across concurrent servers.
// Failure or cancellation after admission cannot make a code valid again.
func Consume(dir, code string) bool {
	if len(code) != 26 || strings.TrimSpace(code) != code || CheckDir(dir) != nil {
		return false
	}
	path := filepath.Join(dir, name(code))
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular() && fi.Size() == 0 && os.Remove(path) == nil
}
