package keyring

import "context"

// Unavailable is a Store that refuses every operation.
//
// It is what the daemon uses when no secure system keyring was detected, so
// the console can still start and explain why real takeover is blocked. It
// never stores anything and never falls back to a file.
type Unavailable struct {
	// Reason is shown to the operator.
	Reason string
}

// Put always fails.
func (u Unavailable) Put(context.Context, string, []byte) error { return ErrKeyringUnavailable }

// Get always fails.
func (u Unavailable) Get(context.Context, string) ([]byte, error) { return nil, ErrKeyringUnavailable }

// Delete always fails.
func (u Unavailable) Delete(context.Context, string) error { return ErrKeyringUnavailable }

// Status reports that only demo mode can run.
func (u Unavailable) Status() Status {
	reason := u.Reason
	if reason == "" {
		reason = ErrKeyringUnavailable.Error()
	}
	return Status{Backend: "none", Available: false, DemoOnly: true, Reason: reason}
}
