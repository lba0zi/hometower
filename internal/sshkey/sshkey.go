// Package sshkey manages the per device Ed25519 key pairs HomeTower uses to
// take over a device.
//
// Every device gets its own key pair, generated at runtime. HomeTower never
// reads, imports or derives anything from the personal keys of the operator:
// the only key material in this package comes from crypto/ed25519.
//
// The public half is rendered as a restricted authorized_keys line with a
// unique marker comment, so the line can be installed precisely and removed
// precisely later without touching any other key of the target account.
package sshkey

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

// RestrictedOptions is the authorized_keys option prefix HomeTower installs.
//
// restrict disables everything an operator did not ask for, and the explicit
// no-* options keep the line readable and stay correct on an older OpenSSH
// that does not know restrict.
const RestrictedOptions = "restrict,no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty"

// MarkerPrefix is the prefix of the unique comment that identifies the public
// key of one HomeTower device.
const MarkerPrefix = "hometower-device-"

// Errors returned by this package.
var (
	ErrInvalidPrivateKey = errors.New("sshkey: the stored private key could not be parsed")
	ErrNoKeyMatch        = errors.New("sshkey: no authorized_keys line matches this device key")
	// ErrUnrestrictedKeyPresent means an occurrence of the device key exists
	// without exactly the restricted options HomeTower installs. Accepting it
	// would leave an unrestricted credential active, so it must be refused
	// until an operator removes the unsafe entry.
	ErrUnrestrictedKeyPresent = errors.New("sshkey: an unrestricted or differently restricted copy of the device key is already present")
)

var requiredRestrictedOptions = []string{
	"restrict",
	"no-port-forwarding",
	"no-agent-forwarding",
	"no-X11-forwarding",
	"no-pty",
}

// hasExactRestrictedOptions reports whether the parsed authorized_keys
// options are exactly the restricted set HomeTower installs: no option may be
// missing, duplicated or added.
func hasExactRestrictedOptions(options []string) bool {
	if len(options) != len(requiredRestrictedOptions) {
		return false
	}
	seen := make(map[string]bool, len(requiredRestrictedOptions))
	for _, option := range options {
		seen[option] = true
	}
	for _, required := range requiredRestrictedOptions {
		if !seen[required] {
			return false
		}
	}
	return true
}

// MatchesRestricted reports whether an authorized_keys line carries exactly
// this public key with exactly the restricted options HomeTower installs.
func MatchesRestricted(line []byte, public ssh.PublicKey) bool {
	if public == nil {
		return false
	}
	parsed, _, options, _, err := ssh.ParseAuthorizedKey(line)
	if err != nil || parsed == nil {
		return false
	}
	if !bytes.Equal(parsed.Marshal(), public.Marshal()) {
		return false
	}
	return hasExactRestrictedOptions(options)
}

// KeyState counts every occurrence of one public key in an authorized_keys
// file and separates the occurrences that carry exactly the restricted
// options HomeTower installs from those that do not.
type KeyState struct {
	Total        int
	Restricted   int
	Unrestricted int
}

// InspectKey classifies every occurrence of public in content.
func InspectKey(content []byte, public ssh.PublicKey) KeyState {
	var state KeyState
	if public == nil {
		return state
	}
	for _, line := range bytes.Split(content, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		if !Matches(line, public) {
			continue
		}
		state.Total++
		if MatchesRestricted(line, public) {
			state.Restricted++
		} else {
			state.Unrestricted++
		}
	}
	return state
}

// Pair is a freshly generated device key pair. The private half is only ever
// handed to the keyring; it is never written to the ledger, a log or the API.
type Pair struct {
	Public  ssh.PublicKey
	Private ed25519.PrivateKey
}

// Comment returns the unique marker comment for a device.
func Comment(deviceID string) string { return MarkerPrefix + deviceID }

// Generate creates a new Ed25519 key pair for one device.
func Generate() (*Pair, error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("sshkey: generate ed25519 key: %w", err)
	}
	sshPublic, err := ssh.NewPublicKey(public)
	if err != nil {
		return nil, fmt.Errorf("sshkey: convert public key: %w", err)
	}
	return &Pair{Public: sshPublic, Private: private}, nil
}

// MarshalPrivate encodes the private key as an OpenSSH PEM block. The result
// is what the keyring stores and nothing else.
func MarshalPrivate(pair *Pair) ([]byte, error) {
	if pair == nil {
		return nil, errors.New("sshkey: no key pair")
	}
	block, err := ssh.MarshalPrivateKey(pair.Private, "")
	if err != nil {
		return nil, fmt.Errorf("sshkey: marshal private key: %w", err)
	}
	return pem.EncodeToMemory(block), nil
}

// ParsePrivate turns stored key material back into an SSH signer.
func ParsePrivate(encoded []byte) (ssh.Signer, error) {
	signer, err := ssh.ParsePrivateKey(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPrivateKey, err)
	}
	return signer, nil
}

// PublicKeyLine renders the bare "type base64" form of a public key.
func PublicKeyLine(public ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(public)))
}

// AuthorizedKeyLine renders the exact line an operator installs in the
// authorized_keys file of the restricted account, options included.
func AuthorizedKeyLine(public ssh.PublicKey, comment string) string {
	line := RestrictedOptions + " " + PublicKeyLine(public)
	if comment != "" {
		line += " " + comment
	}
	return line
}

// Matches reports whether an authorized_keys line carries exactly this public
// key, whatever options or comment the line has.
func Matches(line []byte, public ssh.PublicKey) bool {
	if public == nil {
		return false
	}
	parsed, _, _, _, err := ssh.ParseAuthorizedKey(line)
	if err != nil || parsed == nil {
		return false
	}
	return bytes.Equal(parsed.Marshal(), public.Marshal())
}

// RemoveLine returns content without every line that carries this device key,
// and reports how many lines were removed.
//
// Only a line whose key material is byte for byte the device key is dropped,
// so an unrelated key of the target account is never touched, whatever its
// options or comment are. Every other line of the file is preserved as is.
func RemoveLine(content []byte, public ssh.PublicKey) ([]byte, int, error) {
	lines := bytes.Split(content, []byte("\n"))
	kept := make([][]byte, 0, len(lines))
	removed := 0
	for _, line := range lines {
		if len(bytes.TrimSpace(line)) == 0 {
			kept = append(kept, line)
			continue
		}
		if Matches(line, public) {
			removed++
			continue
		}
		kept = append(kept, line)
	}
	return bytes.Join(kept, []byte("\n")), removed, nil
}

// HasLine reports whether content still carries this device key.
func HasLine(content []byte, public ssh.PublicKey) bool {
	for _, line := range bytes.Split(content, []byte("\n")) {
		if Matches(line, public) {
			return true
		}
	}
	return false
}
