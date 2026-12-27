package keyring

import (
	"context"
	"errors"
	"sync"
)

// Errors every Store implementation returns. They are deliberately distinct:
// an operator must be able to tell "there is no secure storage on this
// machine" from "the storage exists but is locked right now".
var (
	// ErrKeyringUnavailable means no secure system keyring could be used.
	// HomeTower never falls back to a plaintext file when this happens.
	ErrKeyringUnavailable = errors.New("keyring unavailable: no secure system keyring can be used, so real takeover is refused; plaintext credential storage is not supported and only demo mode can run")
	// ErrKeyringLocked means a secure keyring exists but is locked.
	ErrKeyringLocked = errors.New("keyring locked: the secure system keyring is locked, so no credential can be read or written")
	// ErrSecretNotFound means the keyring holds no secret under this ref.
	ErrSecretNotFound = errors.New("keyring: no secret stored under this reference")
)

// ServiceName is the Secret Service attribute HomeTower stores its secrets under.
const ServiceName = "hometower"

// DeviceRef returns the stable credential reference of one device.
func DeviceRef(deviceID string) string { return "hometower:device:" + deviceID }

// Store is the credential storage contract.
//
// A Store holds device keys, default MCP tokens and remembered root passwords under
// separate references. It never holds a personal key
// of the operator, and no implementation may write a secret anywhere else.
type Store interface {
	// Put stores secret under ref, replacing any previous value.
	Put(ctx context.Context, ref string, secret []byte) error
	// Get returns the secret stored under ref, or ErrSecretNotFound.
	Get(ctx context.Context, ref string) ([]byte, error)
	// Delete removes the secret stored under ref. Deleting a ref that holds
	// nothing is not an error.
	Delete(ctx context.Context, ref string) error
	// Status reports what the backend can currently do.
	Status() Status
}

// Memory is an in-process Store used by unit tests and by the isolated
// integration tests.
//
// It is never used by a shipped binary: NewMemory is only called from test
// code, and it can simulate an unavailable or a locked keyring so the refusal
// paths are exercised for real instead of being assumed.
type Memory struct {
	mu          sync.Mutex
	secrets     map[string][]byte
	locked      bool
	unavailable bool
	deleteErr   error
}

// NewMemory returns an empty, unlocked in-process store.
func NewMemory() *Memory { return &Memory{secrets: map[string][]byte{}} }

// SetLocked simulates a locked keyring.
func (m *Memory) SetLocked(locked bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.locked = locked
}

// SetUnavailable simulates a machine without a secure keyring.
func (m *Memory) SetUnavailable(unavailable bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.unavailable = unavailable
}

// SetDeleteError makes every Delete fail with err. It is how a keyring that
// accepts writes but refuses a delete is simulated, so a swallowed delete
// error cannot pass a test.
func (m *Memory) SetDeleteError(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deleteErr = err
}

// Refs returns the refs currently held, for assertions in tests.
func (m *Memory) Refs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	refs := make([]string, 0, len(m.secrets))
	for ref := range m.secrets {
		refs = append(refs, ref)
	}
	return refs
}

func (m *Memory) guard() error {
	switch {
	case m.unavailable:
		return ErrKeyringUnavailable
	case m.locked:
		return ErrKeyringLocked
	default:
		return nil
	}
}

// Put stores a copy of secret under ref.
func (m *Memory) Put(_ context.Context, ref string, secret []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.guard(); err != nil {
		return err
	}
	m.secrets[ref] = append([]byte(nil), secret...)
	return nil
}

// Get returns a copy of the secret stored under ref.
func (m *Memory) Get(_ context.Context, ref string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.guard(); err != nil {
		return nil, err
	}
	secret, ok := m.secrets[ref]
	if !ok {
		return nil, ErrSecretNotFound
	}
	return append([]byte(nil), secret...), nil
}

// Delete removes the secret stored under ref.
func (m *Memory) Delete(_ context.Context, ref string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.guard(); err != nil {
		return err
	}
	if m.deleteErr != nil {
		return m.deleteErr
	}
	delete(m.secrets, ref)
	return nil
}

// Status reports the simulated state.
func (m *Memory) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	status := Status{Backend: "memory", Available: true, DemoOnly: false}
	switch {
	case m.unavailable:
		status.Available = false
		status.DemoOnly = true
		status.Reason = ErrKeyringUnavailable.Error()
	case m.locked:
		status.Locked = true
		status.Reason = ErrKeyringLocked.Error()
	default:
		status.Reason = "in-process test keyring"
	}
	return status
}
