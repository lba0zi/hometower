//go:build !linux && !darwin && !windows

package keyring

import "context"

// probeStatus reports that this platform has no secure keyring backend yet.
//
// Linux uses the Secret Service, macOS the Keychain and Windows the
// Credential Manager, so a build for any other platform is demo only and
// refuses every real takeover action.
func probeStatus(_ context.Context) Status {
	return Status{
		Backend:  "none",
		DemoOnly: true,
		Reason:   "No secure system keyring backend exists for this platform yet. HomeTower refuses to store credentials in plaintext, so only demo mode is available.",
		Checks: []Check{{
			Name:   "platform",
			OK:     false,
			Detail: "this platform has no keyring backend in this build",
		}},
	}
}

// NewDefaultStore always returns ErrKeyringUnavailable on this platform.
func NewDefaultStore(_ context.Context) (Store, error) {
	return nil, ErrKeyringUnavailable
}
