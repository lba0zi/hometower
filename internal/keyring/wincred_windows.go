//go:build windows

package keyring

import (
	"context"
	"errors"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The Win32 credential manager constants HomeTower uses.
//
// CRED_TYPE_GENERIC is a generic credential, and CRED_PERSIST_LOCAL_MACHINE
// keeps it in the credential set of the local machine instead of tying it to
// one logon session, so a device credential survives a reboot of the console.
const (
	credTypeGeneric            = 1
	credPersistLocalMachine    = 2
	winCredCheckName           = "advapi32.dll"
	winCredUserName            = "hometower"
	winCredComment             = "hometower device credential"
	winCredReadBufferMaxLength = 4 * WinCredMaxBlobSize
)

var (
	advapi32         = windows.NewLazySystemDLL("advapi32.dll")
	procCredWriteW   = advapi32.NewProc("CredWriteW")
	procCredReadW    = advapi32.NewProc("CredReadW")
	procCredDeleteW  = advapi32.NewProc("CredDeleteW")
	procCredFree     = advapi32.NewProc("CredFree")
	winCredProbeList = []struct {
		name string
		proc *windows.LazyProc
	}{
		{"CredReadW", procCredReadW},
		{"CredWriteW", procCredWriteW},
		{"CredDeleteW", procCredDeleteW},
	}
)

// A compile time proof that the numeric Win32 codes classifyWinCredError maps
// are the constants of this platform: the array length is only valid when the
// difference is exactly zero, so a wrong number fails the build instead of
// silently misclassifying an error at runtime.
var (
	_ [0]struct{} = [uint(windows.ERROR_NOT_FOUND) - uint(winErrNotFound)]struct{}{}
	_ [0]struct{} = [uint(windows.ERROR_ACCESS_DENIED) - uint(winErrAccessDenied)]struct{}{}
	_ [0]struct{} = [uint(windows.ERROR_NO_SUCH_LOGON_SESSION) - uint(winErrNoSuchLogonSession)]struct{}{}
)

// credential mirrors CREDENTIALW of the Win32 credential manager.
//
// Only the fields HomeTower sets are meaningful; the layout has to match the
// Unicode structure exactly, because it is handed to advapi32 by pointer.
type credential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        windows.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         unsafe.Pointer
	TargetAlias        *uint16
	UserName           *uint16
}

// winCredAPI32 is the real winCredAPI, driven through advapi32 with no CGO.
type winCredAPI32 struct{}

// NewWinCred builds the backend against the real credential manager. It
// returns ErrKeyringUnavailable when advapi32 does not export the credential
// entry points, so a Windows build without a usable credential store refuses
// real takeover instead of falling back to a plaintext file.
func NewWinCred(ctx context.Context) (*WinCred, error) {
	if !ProbeWinCred(ctx).Available {
		return nil, ErrKeyringUnavailable
	}
	return NewWinCredWith(winCredAPI32{})
}

// ProbeWinCred runs the static Windows probe: it only resolves the credential
// entry points of advapi32 and never reads or writes a secret.
func ProbeWinCred(_ context.Context) Status {
	checks := make([]Check, 0, len(winCredProbeList))
	available := true
	for _, entry := range winCredProbeList {
		err := entry.proc.Find()
		checks = append(checks, Check{
			Name:   winCredCheckName + "!" + entry.name,
			OK:     err == nil,
			Detail: describeWinCredProc(entry.name, err),
		})
		if err != nil {
			available = false
		}
	}
	status := Status{Checks: checks, Backend: "none", DemoOnly: true}
	if !available {
		status.Reason = "advapi32 does not export the Windows credential manager entry points. HomeTower refuses to store credentials in plaintext, so only demo mode is available."
		return status
	}
	status.Available = true
	status.Backend = "wincred"
	status.DemoOnly = false
	status.Reason = "Windows Credential Manager detected; a secure system keyring is available."
	return status
}

func describeWinCredProc(name string, err error) string {
	if err != nil {
		return name + " not found in advapi32.dll"
	}
	return name + " found in advapi32.dll"
}

// Write stores secret under target.
func (winCredAPI32) Write(target string, secret []byte) error {
	name, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	user, err := windows.UTF16PtrFromString(winCredUserName)
	if err != nil {
		return err
	}
	comment, err := windows.UTF16PtrFromString(winCredComment)
	if err != nil {
		return err
	}
	if len(secret) == 0 || len(secret) > WinCredMaxBlobSize {
		return ErrSecretTooLarge
	}
	blob := make([]byte, len(secret))
	copy(blob, secret)
	cred := credential{
		Type:               credTypeGeneric,
		TargetName:         name,
		Comment:            comment,
		CredentialBlobSize: uint32(len(blob)),
		CredentialBlob:     &blob[0],
		Persist:            credPersistLocalMachine,
		UserName:           user,
	}
	ret, _, callErr := procCredWriteW.Call(uintptr(unsafe.Pointer(&cred)), 0)
	if ret == 0 {
		return winCredCallError("CredWriteW", callErr)
	}
	return nil
}

// Read returns the secret stored under target.
func (winCredAPI32) Read(target string) ([]byte, error) {
	name, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return nil, err
	}
	// CredReadW fills in a pointer to a credential it allocated. It is kept in
	// a typed pointer variable on purpose: the buffer is never converted back
	// from a bare uintptr, which would be an unsafe.Pointer misuse.
	var cred *credential
	ret, _, callErr := procCredReadW.Call(
		uintptr(unsafe.Pointer(name)),
		uintptr(credTypeGeneric),
		0,
		uintptr(unsafe.Pointer(&cred)),
	)
	if ret == 0 {
		return nil, winCredCallError("CredReadW", callErr)
	}
	if cred == nil {
		return nil, ErrSecretNotFound
	}
	// The buffer CredReadW returned belongs to the credential manager and is
	// always released, on every path.
	defer procCredFree.Call(uintptr(unsafe.Pointer(cred)))

	if cred.CredentialBlob == nil || cred.CredentialBlobSize == 0 {
		return nil, ErrSecretNotFound
	}
	if cred.CredentialBlobSize > winCredReadBufferMaxLength {
		return nil, ErrSecretTooLarge
	}
	blob := unsafe.Slice(cred.CredentialBlob, int(cred.CredentialBlobSize))
	secret := make([]byte, len(blob))
	copy(secret, blob)
	return secret, nil
}

// Delete removes the credential stored under target.
func (winCredAPI32) Delete(target string) error {
	name, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	ret, _, callErr := procCredDeleteW.Call(
		uintptr(unsafe.Pointer(name)),
		uintptr(credTypeGeneric),
		0,
	)
	if ret == 0 {
		return winCredCallError("CredDeleteW", callErr)
	}
	return nil
}

// winCredCallError turns the last error of a credential call into an error.
//
// LazyProc.Call always returns a non nil error value that holds a
// syscall.Errno, so a zero errno means the call itself succeeded and is never
// reported as a failure.
func winCredCallError(call string, callErr error) error {
	var errno syscall.Errno
	if errors.As(callErr, &errno) && errno != 0 {
		return errno
	}
	return errors.New("keyring: " + call + " failed without reporting a Win32 error")
}
