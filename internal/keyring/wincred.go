package keyring

import (
	"context"
	"errors"
	"fmt"
	"syscall"
)

// WinCredMaxBlobSize is CRED_MAX_CREDENTIAL_BLOB_SIZE, the largest secret a
// Windows generic credential can hold.
//
// The limit is a property of the Win32 credential manager, not of hometower: a
// larger secret is refused here instead of failing deep inside advapi32.
const WinCredMaxBlobSize = 2560

// ErrSecretTooLarge is returned when a secret does not fit into a Windows
// generic credential.
var ErrSecretTooLarge = fmt.Errorf("keyring: the secret is larger than the %d byte limit of a Windows generic credential", WinCredMaxBlobSize)

// winCredTargetPrefix prefixes every credential target name HomeTower writes, so
// every credential of this tool is recognizable in the Windows Credential
// Manager UI and can never collide with a credential of another application.
const winCredTargetPrefix = "hometower/"

// Win32 error codes classifyWinCredError maps. They are plain numbers on
// purpose: the core of the backend carries no build tag, so its unit tests
// run on every platform, and wincred_windows.go proves at compile time that
// these numbers are the constants of the Windows SDK.
const (
	// winErrAccessDenied is ERROR_ACCESS_DENIED: the credential manager
	// exists and holds the session, but refuses this call right now.
	winErrAccessDenied syscall.Errno = 5
	// winErrNotFound is ERROR_NOT_FOUND: no credential is stored under the
	// target name.
	winErrNotFound syscall.Errno = 1168
	// winErrNoSuchLogonSession is ERROR_NO_SUCH_LOGON_SESSION: there is no
	// logon session that could hold a credential, so nothing can be stored.
	winErrNoSuchLogonSession syscall.Errno = 1312
)

// winCredAPI is the seam between the backend and advapi32.
//
// It exists so the whole backend, including its refusals and its error
// mapping, can be exercised on any platform: the tests hand in a fake, and
// only wincred_windows.go ever talks to the real credential manager.
type winCredAPI interface {
	// Write stores secret under target, replacing any previous value.
	Write(target string, secret []byte) error
	// Read returns the secret stored under target.
	Read(target string) ([]byte, error)
	// Delete removes the credential stored under target.
	Delete(target string) error
}

// WinCred is the Windows Credential Manager backend.
//
// The secret is handed to advapi32 in memory and never touches a file, an
// environment variable, the command line or the ledger. The type carries no
// build tag, so its unit tests run on any platform through the API seam.
type WinCred struct {
	api winCredAPI
}

// NewWinCredWith builds the backend on an explicit API. It is the seam the
// tests use; NewWinCred is the form that talks to the real credential manager.
func NewWinCredWith(api winCredAPI) (*WinCred, error) {
	if api == nil {
		return nil, ErrKeyringUnavailable
	}
	return &WinCred{api: api}, nil
}

// Status reports the backend identity.
func (w *WinCred) Status() Status {
	return Status{
		Available: true,
		Backend:   "wincred",
		DemoOnly:  false,
		Reason:    "Windows Credential Manager backend through advapi32, with no CGO",
	}
}

// winCredTarget returns the credential target name of a reference.
func winCredTarget(ref string) string { return winCredTargetPrefix + ref }

// Put stores secret under ref, replacing any previous value.
func (w *WinCred) Put(_ context.Context, ref string, secret []byte) error {
	// The reference is the only variable part of the target name, so it is
	// held to the same strict shape as on every other platform.
	if err := validKeychainRef(ref); err != nil {
		return err
	}
	if len(secret) == 0 {
		return errors.New("keyring: refusing to store an empty secret")
	}
	if len(secret) > WinCredMaxBlobSize {
		return ErrSecretTooLarge
	}
	return classifyWinCredError(w.api.Write(winCredTarget(ref), secret))
}

// Get returns the secret stored under ref, or ErrSecretNotFound.
func (w *WinCred) Get(_ context.Context, ref string) ([]byte, error) {
	if err := validKeychainRef(ref); err != nil {
		return nil, err
	}
	secret, err := w.api.Read(winCredTarget(ref))
	if err != nil {
		return nil, classifyWinCredError(err)
	}
	return secret, nil
}

// Delete removes the secret stored under ref. Deleting a ref that holds
// nothing is not an error.
func (w *WinCred) Delete(_ context.Context, ref string) error {
	if err := validKeychainRef(ref); err != nil {
		return err
	}
	err := classifyWinCredError(w.api.Delete(winCredTarget(ref)))
	if errors.Is(err, ErrSecretNotFound) {
		return nil
	}
	return err
}

// classifyWinCredError maps the answer of the credential manager to the errors
// of this package, so an operator can tell a missing credential from a
// credential store that refuses to answer and from a machine that has no
// usable store at all.
func classifyWinCredError(err error) error {
	if err == nil {
		return nil
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case winErrNotFound:
			return ErrSecretNotFound
		case winErrAccessDenied:
			return ErrKeyringLocked
		case winErrNoSuchLogonSession:
			return ErrKeyringUnavailable
		}
	}
	// An error the API already classified is passed through unchanged, so a
	// caller can never see two different errors for one condition.
	if errors.Is(err, ErrSecretNotFound) || errors.Is(err, ErrKeyringLocked) || errors.Is(err, ErrKeyringUnavailable) {
		return err
	}
	return fmt.Errorf("keyring: the Windows credential manager call failed: %w", err)
}
