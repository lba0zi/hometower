//go:build linux

package keyring

import "context"

// probeStatus runs the static probe of this platform.
func probeStatus(ctx context.Context) Status { return probeSecretService(ctx) }

// NewDefaultStore builds the credential store of this platform.
//
// On Linux that is the Secret Service backend, driven through the system
// secret-tool client. It returns ErrKeyringUnavailable when no secure
// keyring was detected; it never falls back to a plaintext file.
func NewDefaultStore(ctx context.Context) (Store, error) {
	return NewSecretService(ctx)
}
