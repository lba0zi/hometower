//go:build windows

package store

import (
	"fmt"
	"os"
	"runtime"

	"golang.org/x/sys/windows"
)

// The owner-only modes of the ledger and of the directory that holds it.
//
// Windows has no POSIX mode bits, so these constants only describe the
// intent. The real hardening is the NTFS ACL applied by tighten and
// tightenDir: an explicit DACL that grants full control to the current user
// and to SYSTEM only, with every inherited entry removed.
const (
	// ledgerFileMode is the mode the ledger file and every backup are
	// created with.
	ledgerFileMode os.FileMode = 0o600
	// dataDirMode is the mode a directory HomeTower creates is created with.
	dataDirMode os.FileMode = 0o700
)

// ensurePrivateFile applies the protected owner/SYSTEM DACL to a file before
// or after sensitive bytes are written to it.
func ensurePrivateFile(path string) error { return restrictToOwner(path) }

// tighten makes the ledger file accessible by its owner and by SYSTEM only.
func tighten(path string) error { return restrictToOwner(path) }

// tightenDir makes a data directory HomeTower created accessible by its owner
// and by SYSTEM only, so a ledger created inside it cannot inherit a wider
// ACL from a parent directory the operator happens to own.
func tightenDir(dir string) error { return restrictToOwner(dir) }

// restrictToOwner replaces the discretionary ACL of path.
func restrictToOwner(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("store: inspect %s: %w", path, err)
	}
	return ownerOnlyACL(path, info.IsDir())
}

// ownerOnlyACL builds an explicit DACL that grants GENERIC_ALL to the user of
// the current process and to SYSTEM only, and applies it with inheritance
// switched off.
//
// PROTECTED_DACL_SECURITY_INFORMATION is what removes every inherited entry:
// a ledger that would otherwise inherit, say, the Users group of a shared
// machine is not owner-only, whatever mode bits were requested at creation.
func ownerOnlyACL(path string, isDir bool) error {
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return fmt.Errorf("store: open the process token: %w", err)
	}
	defer token.Close()

	user, err := token.GetTokenUser()
	if err != nil {
		return fmt.Errorf("store: read the user of the process token: %w", err)
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return fmt.Errorf("store: resolve the SYSTEM SID: %w", err)
	}

	// A directory has to pass its entries on to the files created inside it,
	// otherwise a ledger written later would fall back to the default ACL.
	inheritance := uint32(windows.NO_INHERITANCE)
	if isDir {
		inheritance = windows.CONTAINER_INHERIT_ACE | windows.OBJECT_INHERIT_ACE
	}

	entries := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inheritance,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(user.User.Sid),
			},
		},
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inheritance,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(system),
			},
		},
	}

	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return fmt.Errorf("store: build the owner-only ACL: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		acl,
		nil,
	); err != nil {
		return fmt.Errorf("store: apply the owner-only ACL: %w", err)
	}
	// The trustees are referenced by pointer while the ACL is built, so both
	// SIDs have to outlive the call that consumed them.
	runtime.KeepAlive(user)
	runtime.KeepAlive(system)
	return nil
}
