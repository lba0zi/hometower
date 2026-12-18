//go:build windows

package keyring

import "context"

// probeStatus runs the static probe of this platform.
func probeStatus(ctx context.Context) Status { return ProbeWinCred(ctx) }

// NewDefaultStore builds the credential store of this platform.
//
// On Windows that is the Credential Manager backend, driven through advapi32
// with no CGO. It returns ErrKeyringUnavailable when the credential entry
// points are missing; it never falls back to a plaintext file.
func NewDefaultStore(ctx context.Context) (Store, error) {
	return NewWinCred(ctx)
}
