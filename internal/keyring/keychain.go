package keyring

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

// KeychainBinary is the macOS client HomeTower drives. It is an absolute path
// on purpose: /usr/bin/security ships with every macOS release, so a PATH
// lookup could never be redirected to another binary.
const KeychainBinary = "/usr/bin/security"

// KeychainCheckName is the probe check name of the macOS security client.
const KeychainCheckName = "security"

// keychainSecretPrefix marks a value HomeTower encoded itself.
//
// The secret is base64 encoded before it travels to security -i, because the
// interactive parser splits a command line on whitespace and on quotes: an
// OpenSSH PEM block, with its newlines and its base64 payload, would break
// that parsing. The prefix makes the encoding explicit, so a value that was
// stored by an older build is still read back as raw bytes.
const keychainSecretPrefix = "b64:"

// keychainLabel is the human readable label of a stored credential.
const keychainLabel = "hometower device credential"

// ErrKeychainCommandFailed means the interactive security command printed a
// diagnostic although the process itself exited cleanly.
//
// "security -i" is a REPL: it reads commands from standard input and can exit
// 0 at EOF even when the subcommand it was given failed, so a clean exit code
// alone never proves that the credential was stored.
var ErrKeychainCommandFailed = errors.New("keyring: the interactive security command reported an error")

var (
	// keychainRefRe bounds the account reference. The reference is the only
	// variable part of the interactive command line, so it must never be able
	// to carry a space, a quote or a newline that would start a second
	// command inside security -i.
	keychainRefRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:._@-]{0,127}$`)
	// A missing item, however security words it.
	keychainNotFoundRe = regexp.MustCompile(`(?i)(could not be found|SecKeychainSearchCopyNext|errSecItemNotFound|no such item)`)
	// A keychain that exists but refuses to answer right now.
	keychainLockedRe = regexp.MustCompile(`(?i)(user interaction is not allowed|keychain is locked|\blocked\b|interaction is not allowed)`)
	// No usable client at all.
	keychainUnavailableRe = regexp.MustCompile(`(?i)(no such file|executable file not found|not supported|unavailable|not permitted on this platform)`)
)

// Keychain is the macOS Keychain backend, driven through /usr/bin/security.
//
// The secret never appears on the command line: Put writes one interactive
// command to standard input of "security -i", so the value cannot be read
// from the process list. Get reads the value back from standard output, where
// security prints it. Nothing is ever written to a file, an environment
// variable or the ledger.
//
// The type carries no build tag, so its unit tests run on any platform
// through the runner seam, exactly like the Secret Service backend.
type Keychain struct {
	binary string
	run    runner
}

// ProbeKeychain runs the static macOS probe against the real environment. It
// only looks for the security client; it never reads or writes a secret.
func ProbeKeychain(ctx context.Context) Status {
	return ProbeKeychainWith(ctx, exec.LookPath)
}

// ProbeKeychainWith runs the macOS probe with an injected PATH lookup.
func ProbeKeychainWith(_ context.Context, lookPath LookPath) Status {
	binary, err := lookPath(KeychainBinary)
	checks := []Check{{
		Name:   KeychainCheckName,
		OK:     err == nil,
		Detail: describeKeychainTool(binary, err),
	}}
	status := Status{Checks: checks, Backend: "none", DemoOnly: true}
	if !checks[0].OK {
		status.Reason = "No macOS Keychain client was found. HomeTower refuses to store credentials in plaintext, so only demo mode is available."
		return status
	}
	status.Available = true
	status.Backend = "keychain"
	status.DemoOnly = false
	status.Reason = "macOS Keychain client detected; a secure system keyring is available."
	return status
}

func describeKeychainTool(path string, err error) string {
	if err != nil {
		return KeychainBinary + " not found"
	}
	return "found at " + path
}

// NewKeychain builds the backend from a probe of the real environment. It
// returns ErrKeyringUnavailable when no Keychain client was detected.
func NewKeychain(ctx context.Context) (*Keychain, error) {
	return NewKeychainWith(ctx, ProbeKeychain(ctx), nil)
}

// NewKeychainWith builds the backend from an explicit probe result and
// runner. It is the seam the tests use.
func NewKeychainWith(_ context.Context, status Status, run runner) (*Keychain, error) {
	if !status.Available {
		return nil, ErrKeyringUnavailable
	}
	if run == nil {
		run = execRunner
	}
	binary := KeychainBinary
	for _, check := range status.Checks {
		if check.Name == KeychainCheckName && check.OK {
			if path := strings.TrimPrefix(check.Detail, "found at "); path != check.Detail && path != "" {
				binary = path
			}
		}
	}
	return &Keychain{binary: binary, run: run}, nil
}

// Status reports the backend identity.
func (k *Keychain) Status() Status {
	return Status{
		Available: true,
		Backend:   "keychain",
		DemoOnly:  false,
		Reason:    "macOS Keychain backend through the system security client",
	}
}

// validKeychainRef refuses a reference that could break out of the single
// interactive command line.
func validKeychainRef(ref string) error {
	if !keychainRefRe.MatchString(ref) {
		return fmt.Errorf("keyring: %q is not a valid credential reference", ref)
	}
	return nil
}

// Put stores secret under ref, replacing any previous value.
//
// The value is base64 encoded and handed to "security -i" on standard input.
// It is never part of argv.
func (k *Keychain) Put(ctx context.Context, ref string, secret []byte) error {
	if len(secret) == 0 {
		return errors.New("keyring: refusing to store an empty secret")
	}
	if err := validKeychainRef(ref); err != nil {
		return err
	}
	encoded := keychainSecretPrefix + base64.StdEncoding.EncodeToString(secret)
	line := "add-generic-password -U -a " + ref + " -s " + ServiceName +
		` -l "` + keychainLabel + `" -w ` + encoded + "\n"
	stdout, stderr, err := k.run(ctx, k.binary, []byte(line), "-i")
	if err != nil {
		if classified := classifyKeychain(stdout, stderr, err); classified != nil {
			return classified
		}
		return ErrKeychainCommandFailed
	}
	// security -i is an interactive REPL: it can exit 0 at EOF even after the
	// subcommand failed and printed a diagnostic, so the output decides and
	// never the exit code alone.
	return interactiveFailure(stdout, stderr)
}

// interactiveFailure inspects the output of "security -i" when the process
// itself exited cleanly.
//
// A classified condition (a locked keychain, an unusable client, a missing
// item) always wins. Any non-empty line on standard error, and any line on
// standard output that carries a "security:" diagnostic, fails the call as
// well: a credential is never assumed to be stored from the exit code alone.
// The interactive prompt "security> " carries no colon and stays allowed.
//
// The raw output is deliberately not echoed in the error, because security
// quotes the command line it was given.
func interactiveFailure(stdout, stderr []byte) error {
	if classified := classifyKeychain(stdout, stderr, nil); classified != nil {
		return classified
	}
	for _, line := range strings.Split(string(stderr), "\n") {
		if strings.TrimSpace(line) != "" {
			return ErrKeychainCommandFailed
		}
	}
	for _, line := range strings.Split(string(stdout), "\n") {
		if strings.Contains(line, "security:") {
			return ErrKeychainCommandFailed
		}
	}
	return nil
}

// Get returns the secret stored under ref, or ErrSecretNotFound.
func (k *Keychain) Get(ctx context.Context, ref string) ([]byte, error) {
	if err := validKeychainRef(ref); err != nil {
		return nil, err
	}
	stdout, stderr, err := k.run(ctx, k.binary, nil,
		"find-generic-password", "-s", ServiceName, "-a", ref, "-w")
	if err != nil {
		if classified := classifyKeychain(stdout, stderr, err); classified != nil {
			return nil, classified
		}
		return nil, fmt.Errorf("keyring: security failed: %v", err)
	}
	value := strings.TrimRight(string(stdout), "\r\n")
	if strings.TrimSpace(value) == "" {
		return nil, ErrSecretNotFound
	}
	return decodeKeychainSecret(value)
}

// Delete removes the secret stored under ref. Deleting a ref that holds
// nothing is not an error.
func (k *Keychain) Delete(ctx context.Context, ref string) error {
	if err := validKeychainRef(ref); err != nil {
		return err
	}
	stdout, stderr, err := k.run(ctx, k.binary, nil,
		"delete-generic-password", "-s", ServiceName, "-a", ref)
	if err == nil {
		return nil
	}
	classified := classifyKeychain(stdout, stderr, err)
	if errors.Is(classified, ErrSecretNotFound) {
		return nil
	}
	if classified != nil {
		return classified
	}
	return nil
}

// decodeKeychainSecret turns a stored value back into the secret bytes. A
// value without the encoding prefix is returned as it is, so a credential
// written by an older build is still readable.
func decodeKeychainSecret(value string) ([]byte, error) {
	rest, encoded := strings.CutPrefix(value, keychainSecretPrefix)
	if !encoded {
		return []byte(value), nil
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest))
	if err != nil {
		return nil, fmt.Errorf("keyring: the stored secret could not be decoded: %w", err)
	}
	return decoded, nil
}

// classifyKeychain maps the answer of security to the errors of this package.
// security writes part of its diagnostics to standard output, so both streams
// are inspected.
func classifyKeychain(stdout, stderr []byte, err error) error {
	text := strings.TrimSpace(string(stderr) + "\n" + string(stdout))
	switch {
	case keychainNotFoundRe.MatchString(text), exitCodeIs(err, 44):
		return ErrSecretNotFound
	case keychainLockedRe.MatchString(text):
		return ErrKeyringLocked
	case keychainUnavailableRe.MatchString(text),
		errors.Is(err, exec.ErrNotFound), errors.Is(err, os.ErrNotExist):
		return ErrKeyringUnavailable
	case err == nil:
		return nil
	default:
		return fmt.Errorf("keyring: security failed: %v", err)
	}
}

// exitCodeIs reports whether err is an *exec.ExitError with the given code.
func exitCodeIs(err error, code int) bool {
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode() == code
	}
	return false
}
