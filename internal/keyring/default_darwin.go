//go:build darwin

package keyring

import "context"

// probeStatus runs the static probe of this platform.
func probeStatus(ctx context.Context) Status { return ProbeKeychain(ctx) }

// NewDefaultStore builds the credential store of this platform.
//
// On macOS that is the Keychain backend, driven through /usr/bin/security. It
// returns ErrKeyringUnavailable when no Keychain client was detected; it
// never falls back to a plaintext file.
func NewDefaultStore(ctx context.Context) (Store, error) {
	return NewKeychain(ctx)
}
