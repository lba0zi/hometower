package control

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
)

// The per-device SFTP lane serializes first use. Keep only a random key
// reference on disk. A missing or locked key must never be regenerated over
// an existing reference, even if the credential backend reports "not found".
func (m *Manager) backupKey(ctx context.Context, device string, create bool) ([]byte, error) {
	file := m.store.Path() + ".sftp-key-" + device
	st, err := os.Lstat(file)
	var ref string
	var expected []byte
	if os.IsNotExist(err) && create {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var id [16]byte
		rand.Read(id[:])
		opaque := hex.EncodeToString(id[:])
		ref = "hometower:sftp:" + device + ":" + opaque
		raw := make([]byte, 32)
		rand.Read(raw)
		expected = []byte(hex.EncodeToString(raw))
		clear(raw)
		defer clear(expected)
		if err = m.keyring.Put(ctx, ref, expected); err != nil {
			return nil, err
		}
		f, e := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return nil, e
		}
		_, e = f.WriteString(opaque)
		if e == nil {
			e = f.Sync()
		}
		if closeErr := f.Close(); closeErr != nil || e != nil {
			return nil, ErrPolicyChanged
		}
	} else {
		if err != nil || !st.Mode().IsRegular() || st.Size() != 32 {
			return nil, ErrPolicyChanged
		}
		opaque, e := os.ReadFile(file)
		if e != nil || len(opaque) != 32 {
			return nil, ErrPolicyChanged
		}
		if _, e = hex.DecodeString(string(opaque)); e != nil {
			return nil, ErrPolicyChanged
		}
		ref = "hometower:sftp:" + device + ":" + string(opaque)
	}
	stored, err := m.keyring.Get(ctx, ref)
	if err != nil {
		return nil, err
	}
	defer clear(stored)
	stored = bytes.TrimSpace(stored)
	if len(stored) != 64 || expected != nil && !bytes.Equal(stored, expected) {
		return nil, ErrPolicyChanged
	}
	return hex.DecodeString(string(stored))
}
