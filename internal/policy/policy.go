// Package policy holds the primitives of the M2 local inspection policy:
// client tokens, their hashes, the validators for the preset device
// whitelists and the formatting of the policy version.
//
// Nothing here decides anything: the authorization rules live in
// internal/control. This package only makes sure that a value which will end
// up in a fixed remote command or in a whitelist has a strictly bounded shape.
package policy

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/lba0zi/hometower/internal/domain"
)

// TokenBytes is the entropy of a client token.
const TokenBytes = 32

// Limits of a preset device whitelist.
const (
	MaxMounts   = 32
	MaxServices = 32
	MaxNameLen  = 64
)

// Errors returned by the validators.
var (
	ErrInvalidDisplayName = errors.New("policy: the display name is empty, too long or holds a control character")
	ErrInvalidMount       = errors.New("policy: a mount point must be an absolute path of at most 64 safe characters")
	ErrInvalidService     = errors.New("policy: a service identifier must be 1 to 64 characters of [A-Za-z0-9._@-] and must not contain a path segment")
	ErrTooManyEntries     = errors.New("policy: the whitelist is too long")
	// ErrUnsupportedOSFamily is returned when no mount rule exists for the
	// operating system family of a device. HomeTower never guesses one.
	ErrUnsupportedOSFamily = errors.New("policy: no mount rule exists for this operating system family")
)

var (
	mountRe   = regexp.MustCompile(`^/(?:[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*)?$`)
	serviceRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)
)

// NewToken returns a fresh high entropy client token.
//
// The token is the only secret a client ever holds. It is returned once, to
// the operator, and is never stored: only HashToken of it is persisted.
func NewToken() (string, error) {
	buf := make([]byte, TokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("policy: generate a client token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// HashToken returns the SHA-256 hex digest of a client token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// TokenMatches compares a presented token with a stored hash in constant
// time.
func TokenMatches(token, hash string) bool {
	computed := HashToken(token)
	return subtle.ConstantTimeCompare([]byte(computed), []byte(hash)) == 1
}

// ValidDisplayName reports whether a client display name is acceptable.
//
// The name is only ever shown to the operator; it never takes part in
// authentication, so the rule is simply "short, printable, no control
// character".
func ValidDisplayName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || len(trimmed) > MaxNameLen {
		return ErrInvalidDisplayName
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return ErrInvalidDisplayName
		}
	}
	return nil
}

// ValidMount reports whether a mount point may be put on a whitelist.
func ValidMount(mount string) error {
	if mount == "" || len(mount) > MaxNameLen {
		return ErrInvalidMount
	}
	if strings.Contains(mount, "..") {
		return ErrInvalidMount
	}
	if !mountRe.MatchString(mount) {
		return ErrInvalidMount
	}
	return nil
}

// ValidService reports whether a service identifier may be put on a
// whitelist.
//
// The rule is deliberately stricter than what a unit name could be: only the
// characters that can never be interpreted by a shell, no path separator and
// no parent directory segment.
func ValidService(name string) error {
	if name == "" || len(name) > MaxNameLen {
		return ErrInvalidService
	}
	if strings.Contains(name, "..") || strings.Contains(name, "/") {
		return ErrInvalidService
	}
	if !serviceRe.MatchString(name) {
		return ErrInvalidService
	}
	return nil
}

// ValidateMounts checks a whole mount whitelist.
func ValidateMounts(mounts []string) error {
	if len(mounts) > MaxMounts {
		return ErrTooManyEntries
	}
	for _, mount := range mounts {
		if err := ValidMount(mount); err != nil {
			return err
		}
	}
	return nil
}

// windowsDriveRe is the only shape a Windows mount whitelist entry may have:
// one ASCII drive letter, a colon and at most one trailing separator.
//
// Everything else is refused on purpose: a UNC path, a subdirectory such as
// C:\Windows, a relative segment, a space, a quote or a semicolon never
// reaches a remote command.
var windowsDriveRe = regexp.MustCompile("^[A-Za-z]:\\\\?$")

// mountFamily resolves the family a mount rule is looked up for. An empty
// family means linux, which is what every device registered before the family
// existed was.
func mountFamily(osFamily domain.OSFamily) domain.OSFamily {
	if osFamily == "" {
		return domain.OSFamilyLinux
	}
	return osFamily
}

// ValidMountFor reports whether a mount point may be put on the whitelist of a
// device of one operating system family.
//
// Linux, macOS and Android keep the absolute POSIX path rule of ValidMount,
// so every existing whitelist stays valid. Windows uses the drive letter rule.
func ValidMountFor(osFamily domain.OSFamily, mount string) error {
	switch mountFamily(osFamily) {
	case domain.OSFamilyLinux, domain.OSFamilyMacOS, domain.OSFamilyAndroid:
		return ValidMount(mount)
	case domain.OSFamilyWindows:
		return validWindowsMount(mount)
	default:
		return ErrUnsupportedOSFamily
	}
}

// validWindowsMount holds a Windows mount point to a single drive.
func validWindowsMount(mount string) error {
	if mount == "" || len(mount) > MaxNameLen {
		return ErrInvalidMount
	}
	if strings.Contains(mount, "..") {
		return ErrInvalidMount
	}
	for _, r := range mount {
		if r < 0x20 || r == 0x7f {
			return ErrInvalidMount
		}
	}
	// The drive letter rule already refuses every one of these; the explicit
	// list documents the intent and keeps the refusal readable.
	if strings.ContainsAny(mount, " \t\"';&|<>(){}^$!*?,") {
		return ErrInvalidMount
	}
	if !windowsDriveRe.MatchString(mount) {
		return ErrInvalidMount
	}
	return nil
}

// NormalizeMountFor returns the canonical form of a mount point of one family.
//
// A Windows drive is normalized to an upper case letter and a colon, so "c:",
// "C:" and "C:\" are one and the same whitelist entry and match the DeviceID a
// Windows device reports. Every other family keeps the value as it is.
func NormalizeMountFor(osFamily domain.OSFamily, mount string) (string, error) {
	if err := ValidMountFor(osFamily, mount); err != nil {
		return "", err
	}
	if mountFamily(osFamily) == domain.OSFamilyWindows {
		return strings.ToUpper(mount[:1]) + ":", nil
	}
	return mount, nil
}

// ValidateMountsFor checks a whole mount whitelist for one family.
func ValidateMountsFor(osFamily domain.OSFamily, mounts []string) error {
	if len(mounts) > MaxMounts {
		return ErrTooManyEntries
	}
	for _, mount := range mounts {
		if err := ValidMountFor(osFamily, mount); err != nil {
			return err
		}
	}
	return nil
}

// NormalizeMountsFor validates a whole mount whitelist for one family and
// returns it in canonical form.
func NormalizeMountsFor(osFamily domain.OSFamily, mounts []string) ([]string, error) {
	if len(mounts) > MaxMounts {
		return nil, ErrTooManyEntries
	}
	out := make([]string, 0, len(mounts))
	for _, mount := range mounts {
		normalized, err := NormalizeMountFor(osFamily, mount)
		if err != nil {
			return nil, err
		}
		out = append(out, normalized)
	}
	return out, nil
}

// ValidateServices checks a whole service whitelist.
func ValidateServices(services []string) error {
	if len(services) > MaxServices {
		return ErrTooManyEntries
	}
	for _, service := range services {
		if err := ValidService(service); err != nil {
			return err
		}
	}
	return nil
}

// Version renders the policy version of a local counter.
func Version(counter int) string { return "m2-local-" + strconv.Itoa(counter) }

// Counter parses a policy version rendered by Version.
func Counter(version string) (int, bool) {
	const prefix = "m2-local-"
	if !strings.HasPrefix(version, prefix) {
		return 0, false
	}
	value, err := strconv.Atoi(strings.TrimPrefix(version, prefix))
	if err != nil || value <= 0 {
		return 0, false
	}
	return value, true
}
