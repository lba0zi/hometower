package onboarding

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/store"
)

const (
	PasswordRemember = "remember"
	PasswordSaved    = "saved"
)

// Keep the lookup key stable for cleanup, even if the endpoint has changed.
// The secret itself is bound to the complete pinned SSH identity. Neither the
// reference nor its contents may be supplied by the caller.
func rootRef(id string) string {
	return fmt.Sprintf("hometower:root:%x", sha256.Sum256([]byte(id)))
}

func rootBinding(d domain.OnboardDevice) []byte {
	data, _ := json.Marshal([]any{d.ID, d.Address, d.Port, d.Username, d.SSHProfile, d.HostKeyAlgorithm, d.HostKeyFingerprint, d.PublicKey})
	return []byte(fmt.Sprintf("root-v1:%x:", sha256.Sum256(data)))
}

func (m *Manager) savedRootPassword(ctx context.Context, d domain.OnboardDevice) ([]byte, error) {
	state, err := m.store.RootPasswordState(d.ID)
	if err != nil || state != store.RootSaved {
		return nil, fmt.Errorf("%w: no saved root password is available", ErrInvalidState)
	}
	encoded, err := m.keyring.Get(ctx, rootRef(d.ID))
	defer zeroBytes(encoded)
	if err != nil {
		if errors.Is(err, keyring.ErrSecretNotFound) {
			_ = m.store.SetRootPasswordState(d.ID, "")
		}
		return nil, fmt.Errorf("%w: cannot read the saved root password; check the system keyring", ErrInvalidState)
	}
	payload, ok := bytes.CutPrefix(bytes.TrimRight(encoded, "\r\n"), rootBinding(d))
	if !ok {
		return nil, fmt.Errorf("%w: the saved credential does not match this device", ErrInvalidState)
	}
	decoded, err := base64.RawStdEncoding.AppendDecode(nil, payload)
	if err != nil || len(decoded) == 0 {
		zeroBytes(decoded)
		return nil, fmt.Errorf("%w: invalid stored credential", ErrInvalidState)
	}
	return decoded, nil
}

// Called under the device lease after password authentication and successful
// public-key verification. A failed save must not report the SSH write as
// failed or cause another remote write. Only a confirmed save enables reuse.
func (m *Manager) rememberRoot(ctx context.Context, d domain.OnboardDevice, password []byte) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	current, err := m.load(d.ID)
	if err != nil || ctx.Err() != nil || m.emergencyStopActive() || current.Paused ||
		current.Adoption != domain.AdoptionManaged || !bytes.Equal(rootBinding(d), rootBinding(current)) {
		return "not_saved"
	}
	// Precommit a non-usable marker so an interrupted Put still has a clear
	// cleanup path. A previously saved item must be explicitly forgotten first.
	if state, err := m.store.RootPasswordState(d.ID); err != nil || state != "" {
		return "not_saved"
	}
	if m.audit("root_credential_save", &d, domain.AuditDecisionAutoAllowed, domain.ResultOK,
		"operator requested local keyring storage after verified SSH setup") != nil {
		return "not_saved"
	}
	if m.store.SetRootPasswordState(d.ID, store.RootCleanup) != nil {
		return "not_saved"
	}
	// Secret Service clients may add a newline. Encode only for transport into
	// the OS vault, preserving whitespace and arbitrary UTF-8 in the password.
	encoded := base64.RawStdEncoding.AppendEncode(rootBinding(d), password)
	defer zeroBytes(encoded)
	writeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if m.keyring.Put(writeCtx, rootRef(d.ID), encoded) == nil {
		check, readErr := m.keyring.Get(writeCtx, rootRef(d.ID))
		match := readErr == nil && bytes.Equal(bytes.TrimRight(check, "\r\n"), encoded)
		zeroBytes(check)
		if match && writeCtx.Err() == nil && !m.emergencyStopActive() && m.store.SetRootPasswordState(d.ID, store.RootSaved) == nil {
			return store.RootSaved
		}
	}
	if m.clearRootLocked(d) != nil {
		return store.RootCleanup
	}
	return "not_saved"
}

// Local deletion remains available even while the device or all SSH access
// is paused. Deny reuse before deleting and keep a retry marker on failure.
func (m *Manager) clearRootLocked(d domain.OnboardDevice) error {
	state, err := m.store.RootPasswordState(d.ID)
	if err != nil || state == "" {
		return err
	}
	if err = m.store.SetRootPasswordState(d.ID, store.RootCleanup); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err = m.keyring.Delete(ctx, rootRef(d.ID)); err != nil && !errors.Is(err, keyring.ErrSecretNotFound) {
		_ = m.audit("root_credential_forget", &d, domain.AuditDecisionFailed, domain.ResultError, "local credential cleanup needs another attempt")
		return fmt.Errorf("%w: unlock the system keyring and retry forgetting the root password", ErrInvalidState)
	}
	if err = m.store.SetRootPasswordState(d.ID, ""); err != nil {
		return err
	}
	return m.audit("root_credential_forget", &d, domain.AuditDecisionAutoAllowed, domain.ResultOK, "local root credential removed")
}

func (m *Manager) ForgetRootPassword(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, err := m.load(id)
	if err != nil {
		return err
	}
	lease, err := m.newInstallLease(id, ctx)
	if err != nil {
		return err
	}
	defer lease.finish()
	return m.clearRootLocked(d)
}
