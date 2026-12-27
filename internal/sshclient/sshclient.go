// Package sshclient is the real SSH transport of the takeover mode.
//
// It is deliberately the only package that speaks SSH. The demo engine does
// not import it, so a demo instance cannot open a connection by construction.
//
// Two rules are enforced here and nowhere else:
//
//   - A host key is never trusted silently. Probe returns the presented key
//     for an operator to confirm, and Dial refuses to continue unless the
//     presented key matches the confirmed binding. A mismatch aborts the
//     connection immediately and reports both fingerprints.
//   - The only credential used is the per device key handed in by the caller,
//     which comes from the system keyring. This package never reads a file
//     under the operator's own SSH directory.
package sshclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// DefaultTimeout bounds a dial and a probe.
const DefaultTimeout = 10 * time.Second

// AuthorizedKeysPath is the file of the restricted account that HomeTower reads
// and rewrites during a precise remote cleanup.
const AuthorizedKeysPath = "~/.ssh/authorized_keys"

// AuthorizedKeysFrameBegin and AuthorizedKeysFrameEnd delimit the framed
// answer of the authorized_keys read helper. Output outside this frame is
// rejected, so a startup banner or MOTD can never be mistaken for file data.
const (
	AuthorizedKeysFrameBegin = "BEGIN_HOMETOWER_AK_V1"
	AuthorizedKeysFrameEnd   = "END_HOMETOWER_AK_V1"
)

// AuthorizedKeysCASMarker identifies the compare-and-swap write helper and
// carries the expected old state and the expected new content digest/length.
const AuthorizedKeysCASMarker = "# HOMETOWER_AK_CAS_V1"

// AuthorizedKeysConflictMarker is written to stderr by the compare-and-swap
// helper when the remote account file no longer matches the expected state.
const AuthorizedKeysConflictMarker = "HOMETOWER_AK_CONFLICT"

// AtomicWriteCommandPrefix is the first line of the POSIX compare-and-swap
// authorized_keys write helper.
const AtomicWriteCommandPrefix = AuthorizedKeysCASMarker

// AtomicWriteCommand is the POSIX compare-and-swap replacement script for the
// authorized_keys file of the restricted account.
//
// The expected old state and new content length/digest are supplied as shell
// variables by the caller. The helper refuses a symlinked .ssh directory,
// stages the new content in a 0600 temporary file in the same directory and
// verifies its exact length and SHA-256 digest BEFORE taking the lock and
// before the final compare-and-swap check. A concurrent edit made while stdin
// was streaming therefore fails closed with AuthorizedKeysConflictMarker; an
// existing inaccessible .ssh directory is never chmodded or overwritten.
const AtomicWriteCommand = `d=~/.ssh; f="$d/authorized_keys"; ` + createSSHDir + atomicReplace

const createSSHDir = `if [ -L "$d" ]; then printf 'hometower: the .ssh directory is a symlink\n' >&2; exit 1; fi; ` +
	`if [ ! -e "$d" ] && [ ! -L "$d" ]; then mkdir -m 700 "$d" || { printf 'hometower: cannot create the .ssh directory\n' >&2; exit 1; }; fi; `

const atomicReplace = `tmp=""; lock="$d/.hometower-ak.lock"; locked=0; ` +
	`cleanup() { if [ -n "$tmp" ]; then rm -f "$tmp"; fi; if [ "$locked" = "1" ]; then rmdir "$lock" 2>/dev/null || true; fi; }; ` +
	`trap cleanup EXIT HUP INT TERM; ` +
	`if [ -L "$d" ]; then printf 'hometower: the .ssh directory is a symlink\n' >&2; exit 1; fi; ` +
	`if [ ! -d "$d" ] || [ ! -r "$d" ] || [ ! -x "$d" ]; then printf 'hometower: the .ssh directory is not an accessible directory\n' >&2; exit 1; fi; ` +
	`sha_of() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'; elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'; else return 1; fi; }; ` +
	`umask 077; tmp=$(mktemp "$d/.hometower-ak.XXXXXX") || { printf 'hometower: cannot create a temporary file\n' >&2; exit 1; }; ` +
	`cat > "$tmp" || { printf 'hometower: cannot stage the content\n' >&2; exit 1; }; ` +
	`size=$(wc -c < "$tmp" | tr -d ' '); if [ "$size" != "$HOMETOWER_EXPECT_NEW_LEN" ]; then printf 'hometower: staged content length mismatch\n' >&2; exit 1; fi; ` +
	`newsha=$(sha_of "$tmp") || { printf 'hometower: cannot hash the staged content\n' >&2; exit 1; }; ` +
	`if [ "$newsha" != "$HOMETOWER_EXPECT_NEW_SHA" ]; then printf 'hometower: staged content digest mismatch\n' >&2; exit 1; fi; ` +
	`chmod 600 "$tmp" || { printf 'hometower: cannot set the temporary file permissions\n' >&2; exit 1; }; ` +
	`n=0; while ! mkdir "$lock" 2>/dev/null; do n=$((n+1)); if [ "$n" -ge 10 ]; then printf 'hometower: the authorized_keys lock is busy\n' >&2; exit 1; fi; sleep 0.1; done; locked=1; ` +
	`if [ -L "$d" ]; then printf 'hometower: the .ssh directory is a symlink\n' >&2; exit 1; fi; ` +
	`if [ ! -d "$d" ] || [ ! -r "$d" ] || [ ! -x "$d" ]; then printf 'hometower: the .ssh directory is not an accessible directory\n' >&2; exit 1; fi; ` +
	`if [ "$HOMETOWER_EXPECT_PRESENT" = "1" ]; then ` +
	`if [ ! -f "$f" ] || [ -L "$f" ] || [ ! -r "$f" ]; then printf 'HOMETOWER_AK_CONFLICT: expected authorized_keys to exist as a readable regular file\n' >&2; exit 1; fi; ` +
	`cur=$(sha_of "$f") || { printf 'hometower: cannot hash authorized_keys\n' >&2; exit 1; }; ` +
	`if [ "$cur" != "$HOMETOWER_EXPECT_SHA" ]; then printf 'HOMETOWER_AK_CONFLICT: authorized_keys changed concurrently\n' >&2; exit 1; fi; ` +
	`else ` +
	`if [ -e "$f" ] || [ -L "$f" ]; then printf 'HOMETOWER_AK_CONFLICT: authorized_keys appeared concurrently\n' >&2; exit 1; fi; ` +
	`fi; ` +
	`mv -f "$tmp" "$f" || { printf 'hometower: cannot replace authorized_keys\n' >&2; exit 1; }; tmp=""; exit 0`

// WindowsAuthorizedKeysPath is the account file of a Windows OpenSSH target,
// relative to the profile of the account HomeTower connects with.
const WindowsAuthorizedKeysPath = ".ssh\\authorized_keys"

// MissingAuthorizedKeysSentinel is retained as a named legacy marker; framed
// reads carry the explicit MISSING status instead.
const MissingAuthorizedKeysSentinel = "HOMETOWER_AUTHORIZED_KEYS_MISSING_SENTINEL"

// POSIXReadAuthorizedKeysCommand returns the account file of a POSIX OpenSSH
// target as a framed snapshot.
//
// A missing .ssh directory or missing authorized_keys is reported as MISSING
// only after the helper verified they are absent. An existing .ssh that is
// not a readable and searchable directory, or an authorized_keys path that is
// not a readable regular file, fails with a non-zero exit and never reports
// MISSING. The digest is recomputed by the client, so a file that changes
// between the two reads yields a mismatched frame and fails closed.
const POSIXReadAuthorizedKeysCommand = `d=~/.ssh; f="$d/authorized_keys"; ` +
	`if [ -L "$d" ]; then printf 'hometower: the .ssh directory is a symlink\n' >&2; exit 1; fi; ` +
	`if [ ! -e "$d" ] && [ ! -L "$d" ]; then printf 'BEGIN_HOMETOWER_AK_V1\nMISSING\n-\n-\nEND_HOMETOWER_AK_V1\n'; exit 0; fi; ` +
	`if [ ! -d "$d" ] || [ ! -r "$d" ] || [ ! -x "$d" ]; then printf 'hometower: the .ssh directory is not an accessible directory\n' >&2; exit 1; fi; ` +
	`if [ ! -e "$f" ] && [ ! -L "$f" ]; then printf 'BEGIN_HOMETOWER_AK_V1\nMISSING\n-\n-\nEND_HOMETOWER_AK_V1\n'; exit 0; fi; ` +
	`if [ ! -f "$f" ] || [ -L "$f" ] || [ ! -r "$f" ]; then printf 'hometower: authorized_keys is not a readable regular file\n' >&2; exit 1; fi; ` +
	`if command -v sha256sum >/dev/null 2>&1; then sum=$(sha256sum "$f" | awk '{print $1}'); elif command -v shasum >/dev/null 2>&1; then sum=$(shasum -a 256 "$f" | awk '{print $1}'); else printf 'hometower: no SHA-256 tool is available\n' >&2; exit 1; fi; ` +
	`[ -n "$sum" ] || { printf 'hometower: cannot hash authorized_keys\n' >&2; exit 1; }; ` +
	`b64=$(base64 < "$f") || { printf 'hometower: cannot encode authorized_keys\n' >&2; exit 1; }; b64=$(printf '%s' "$b64" | tr -d '\n\r'); ` +
	`printf 'BEGIN_HOMETOWER_AK_V1\nPRESENT\n%s\n%s\nEND_HOMETOWER_AK_V1\n' "$sum" "$b64"`

// windowsReadAuthorizedKeysBody is the PowerShell body of the framed read.
const windowsReadAuthorizedKeysBody = `$ErrorActionPreference = 'Stop'; ` +
	`[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); ` +
	`$d=Join-Path $env:USERPROFILE '.ssh'; $p=Join-Path $d 'authorized_keys'; ` +
	`if (Test-Path -LiteralPath $d) { ` +
	`if (([System.IO.File]::GetAttributes($d) -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'hometower: .ssh is a reparse point' }; ` +
	`if (-not (Test-Path -LiteralPath $d -PathType Container)) { throw 'hometower: .ssh exists and is not a directory' }; ` +
	`$null=[System.IO.Directory]::GetFileSystemEntries($d); ` +
	`if (Test-Path -LiteralPath $p) { ` +
	`$attrs=[System.IO.File]::GetAttributes($p); ` +
	`if (($attrs -band [System.IO.FileAttributes]::Directory) -ne 0) { throw 'hometower: authorized_keys is a directory' }; ` +
	`if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'hometower: authorized_keys is a reparse point' }; ` +
	`$b=[System.IO.File]::ReadAllBytes($p); ` +
	`$sha=([System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash($b))).Replace('-','').ToLowerInvariant(); ` +
	`$b64=[Convert]::ToBase64String($b); ` +
	`$lines=@('BEGIN_HOMETOWER_AK_V1','PRESENT',$sha,$b64,'END_HOMETOWER_AK_V1') ` +
	`} else { $lines=@('BEGIN_HOMETOWER_AK_V1','MISSING','-','-','END_HOMETOWER_AK_V1') } ` +
	`} else { $lines=@('BEGIN_HOMETOWER_AK_V1','MISSING','-','-','END_HOMETOWER_AK_V1') }; ` +
	`[Console]::Out.Write(($lines -join [char]10) + [char]10)`

// WindowsReadAuthorizedKeysCommand returns the framed account file snapshot
// of a Windows OpenSSH target.
const WindowsReadAuthorizedKeysCommand = "powershell -NoProfile -NonInteractive -Command \"" + windowsReadAuthorizedKeysBody + "\""

// WindowsAtomicWriteCommand is the Windows compare-and-swap replacement body.
//
// $expectPresent, $expectSha, $expectNewLen and $expectNewSha are supplied by
// the caller. The script refuses a reparse-point .ssh directory, stages the
// content in a temporary file, verifies its exact length and SHA-256 digest,
// applies the restrictive ACL to the staged file, and only then takes the
// account-scoped lock, re-verifies the old state and digest immediately before
// Move-Item, and verifies the directory and target ACLs.
const WindowsAtomicWriteCommand = `$ErrorActionPreference = 'Stop'; ` +
	`$d=Join-Path $env:USERPROFILE '.ssh'; $p=Join-Path $d 'authorized_keys'; $lockStream=$null; $tmp=$null; $lockPath=$null; ` +
	`try { ` +
	`if (Test-Path -LiteralPath $d) { ` +
	`if (([System.IO.File]::GetAttributes($d) -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'hometower: .ssh is a reparse point' }; ` +
	`if (-not (Test-Path -LiteralPath $d -PathType Container)) { throw 'hometower: .ssh exists and is not a directory' }; ` +
	`$null=[System.IO.Directory]::GetFileSystemEntries($d) ` +
	`} else { $null=New-Item -ItemType Directory -Path $d -Force; ` +
	`if (([System.IO.File]::GetAttributes($d) -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'hometower: .ssh is a reparse point' } }; ` +
	`$null=[System.IO.Directory]::GetFileSystemEntries($d); ` +
	`$inputStream=[Console]::OpenStandardInput(); $ms=New-Object System.IO.MemoryStream; $inputStream.CopyTo($ms); $bytes=$ms.ToArray(); ` +
	`if ($bytes.Length -ne $expectNewLen) { throw 'hometower: staged content length mismatch' }; ` +
	`$newHash=([System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash($bytes))).Replace('-','').ToLowerInvariant(); ` +
	`if ($newHash -ne $expectNewSha) { throw 'hometower: staged content digest mismatch' }; ` +
	`$tmp=Join-Path $d ('.hometower-ak.' + [Guid]::NewGuid().ToString('N')); ` +
	`[System.IO.File]::WriteAllBytes($tmp,$bytes); ` +
	`$staged=[System.IO.File]::ReadAllBytes($tmp); ` +
	`if ($staged.Length -ne $expectNewLen) { throw 'hometower: staged file length mismatch' }; ` +
	`$stagedHash=([System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash($staged))).Replace('-','').ToLowerInvariant(); ` +
	`if ($stagedHash -ne $expectNewSha) { throw 'hometower: staged file digest mismatch' }; ` +
	`$me=[System.Security.Principal.WindowsIdentity]::GetCurrent().Name; $g1=$me + ':(F)'; $g2='SYSTEM:(F)'; ` +
	`$null=& icacls $tmp /inheritance:r /grant:r $g1 /grant:r $g2; if ($LASTEXITCODE -ne 0) { throw 'icacls failed for the staged authorized_keys' }; ` +
	`$lockPath=Join-Path $d '.hometower-ak.lock'; ` +
	`$null=[System.IO.Directory]::GetFileSystemEntries($d); for ($i=0; $i -lt 10 -and $null -eq $lockStream; $i++) { ` +
	`try { $lockStream=[System.IO.File]::Open($lockPath,'CreateNew','ReadWrite','None') } ` +
	`catch [System.IO.IOException] { Start-Sleep -Milliseconds 100 } }; ` +
	`if ($null -eq $lockStream) { throw 'hometower: authorized_keys lock is busy' }; ` +
	`if (([System.IO.File]::GetAttributes($d) -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'hometower: .ssh is a reparse point' }; ` +
	`if (-not (Test-Path -LiteralPath $d -PathType Container)) { throw 'hometower: .ssh is not a directory' }; ` +
	`$null=[System.IO.Directory]::GetFileSystemEntries($d); ` +
	`if ($expectPresent) { ` +
	`if (-not (Test-Path -LiteralPath $p) -or -not (Test-Path -LiteralPath $p -PathType Leaf)) { throw 'HOMETOWER_AK_CONFLICT: expected authorized_keys to exist as a regular file' }; ` +
	`$attrs=[System.IO.File]::GetAttributes($p); ` +
	`if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'HOMETOWER_AK_CONFLICT: authorized_keys is a reparse point' }; ` +
	`$cur=[System.IO.File]::ReadAllBytes($p); ` +
	`$curHash=([System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash($cur))).Replace('-','').ToLowerInvariant(); ` +
	`if ($curHash -ne $expectSha) { throw 'HOMETOWER_AK_CONFLICT: authorized_keys changed concurrently' } ` +
	`} else { if (Test-Path -LiteralPath $p) { throw 'HOMETOWER_AK_CONFLICT: authorized_keys appeared concurrently' } }; ` +
	`Move-Item -LiteralPath $tmp -Destination $p -Force; $tmp=$null; ` +
	`$null=& icacls $d /inheritance:r /grant:r $g1 /grant:r $g2; if ($LASTEXITCODE -ne 0) { throw 'icacls failed for the .ssh directory' }; ` +
	`$null=& icacls $p /inheritance:r /grant:r $g1 /grant:r $g2; if ($LASTEXITCODE -ne 0) { throw 'icacls failed for authorized_keys' } ` +
	`} finally { ` +
	`if ($null -ne $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }; ` +
	`if ($null -ne $lockStream) { $lockStream.Close(); $lockStream.Dispose(); if ($null -ne $lockPath) { Remove-Item -LiteralPath $lockPath -Force -ErrorAction SilentlyContinue } } }`

// WindowsAtomicWriteCommandPrefix prefixes the generated Windows CAS command.
const WindowsAtomicWriteCommandPrefix = "powershell -NoProfile -NonInteractive -Command \""

// probeUsername is the placeholder account a probe offers. A probe never
// authenticates, so the real restricted username is deliberately not sent to a
// host the operator has not confirmed yet.
const probeUsername = "hometower-probe"

// Errors returned by this package.
var (
	// ErrNoExpectedHostKey means a real connection was asked for without a
	// confirmed host key binding.
	ErrNoExpectedHostKey = errors.New("sshclient: refusing to connect without a confirmed host key binding")
	// ErrSessionOpen is only returned before any exec request has been sent.
	ErrSessionOpen = errors.New("sshclient: open session")
	// A password-only handshake can be refused before the client ever gets
	// to submit a password. Never infer a bad secret from that case.
	ErrPasswordUnavailable = errors.New("sshclient: no supported SSH password login was offered")
	ErrPasswordRejected    = errors.New("sshclient: SSH password authentication failed")
	// ErrProbeStopped is the internal signal that ends a probe handshake.
	errProbeStopped = errors.New("sshclient: probe finished")
	// ErrAuthorizedKeysNotFound means the remote read helper explicitly
	// verified that the account file does not exist.
	ErrAuthorizedKeysNotFound = errors.New("sshclient: the remote authorized_keys file does not exist")
	// ErrOutputTooLarge is returned when a command produced more output than
	// the caller allowed. For an authorized_keys read it means the file was
	// truncated, so the caller must never write that content back.
	ErrOutputTooLarge = errors.New("sshclient: the remote output exceeded the allowed size")
	// ErrAuthorizedKeysChanged means the remote authorized_keys file no
	// longer matched the state that was read before the compare-and-swap
	// write, so the write was refused and the concurrent edit preserved.
	ErrAuthorizedKeysChanged = errors.New("sshclient: the remote authorized_keys changed concurrently; refusing to overwrite it")
	// ErrAuthorizedKeysProtocol means the remote read answer was not the
	// exact framed snapshot, for example because a startup banner was mixed
	// into standard output.
	ErrAuthorizedKeysProtocol = errors.New("sshclient: the remote authorized_keys answer was not a valid framed snapshot")
)

// HostKey is a presented or confirmed SSH host key.
type HostKey struct {
	Algorithm   string
	Fingerprint string
}

// String renders the key for an operator to compare out of band.
func (h HostKey) String() string { return h.Algorithm + " " + h.Fingerprint }

// Equal reports whether two host keys are the same key.
func (h HostKey) Equal(other HostKey) bool {
	return h.Algorithm == other.Algorithm && h.Fingerprint == other.Fingerprint
}

// Fingerprint returns the SHA-256 fingerprint of a public key.
func Fingerprint(key ssh.PublicKey) string { return ssh.FingerprintSHA256(key) }

// HostKeyOf describes a presented public key.
func HostKeyOf(key ssh.PublicKey) HostKey {
	return HostKey{Algorithm: key.Type(), Fingerprint: Fingerprint(key)}
}

// MismatchError reports that the remote presented a different host key than
// the one the operator confirmed. The connection is aborted before any
// authentication or command runs.
type MismatchError struct {
	Expected  HostKey
	Presented HostKey
}

func (e *MismatchError) Error() string {
	return fmt.Sprintf("sshclient: host key mismatch: expected %s, presented %s", e.Expected, e.Presented)
}

// Diff returns the structured difference an operator has to act on.
func (e *MismatchError) Diff() map[string]string {
	return map[string]string{
		"expectedAlgorithm":    e.Expected.Algorithm,
		"expectedFingerprint":  e.Expected.Fingerprint,
		"presentedAlgorithm":   e.Presented.Algorithm,
		"presentedFingerprint": e.Presented.Fingerprint,
	}
}

// Config describes one connection attempt.
type Config struct {
	Address  string
	Port     int
	Username string
	Timeout  time.Duration
	// Signer authenticates the connection. A probe leaves it nil and never
	// reaches the authentication phase.
	Signer ssh.Signer
	// Password is for the local key installer. Dial clears the input on return.
	Password []byte
	// PinnedKey, when set, is handed to ssh.FixedHostKey in addition to the
	// expected fingerprint check, so the callback can never accept another key.
	PinnedKey ssh.PublicKey
	// Expected is the confirmed host key binding. A real connection requires
	// it; a probe leaves it nil.
	Expected *HostKey
}

func (c Config) address() string {
	port := c.Port
	if port <= 0 {
		port = 22
	}
	return net.JoinHostPort(c.Address, strconv.Itoa(port))
}

func (c Config) timeout() time.Duration {
	if c.Timeout <= 0 {
		return DefaultTimeout
	}
	return c.Timeout
}

// Conn is an authenticated connection whose host key was verified.
type Conn struct {
	client  *ssh.Client
	raw     net.Conn
	hostKey HostKey
}

// HostKey returns the key the remote presented on this connection.
func (c *Conn) HostKey() HostKey { return c.hostKey }

// Close closes the connection.
func (c *Conn) Close() error {
	if c == nil {
		return nil
	}
	if c.client != nil {
		return c.client.Close()
	}
	if c.raw != nil {
		return c.raw.Close()
	}
	return nil
}

// closeTransport closes the underlying network connection, which unblocks a
// pending channel open or command even when the SSH library is waiting on a
// silent peer.
func (c *Conn) closeTransport() {
	if c == nil {
		return
	}
	if c.raw != nil {
		_ = c.raw.Close()
		return
	}
	if c.client != nil {
		_ = c.client.Close()
	}
}

// watchCancellation closes the underlying transport as soon as ctx is done.
// The returned function stops the watcher and must be called when the
// operation returns, so no goroutine can leak.
func (c *Conn) watchCancellation(ctx context.Context) func() {
	stop := make(chan struct{})
	settled := make(chan struct{})
	go func() {
		defer close(settled)
		select {
		case <-ctx.Done():
			c.closeTransport()
		case <-stop:
		}
	}()
	return func() {
		close(stop)
		<-settled
	}
}

// Probe performs the key exchange and returns the presented host key without
// authenticating and without running anything.
//
// The handshake is aborted from the host key callback, so no credential and
// no username is ever sent to a host the operator has not confirmed.
func Probe(ctx context.Context, cfg Config) (HostKey, error) {
	var presented HostKey
	callback := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		presented = HostKeyOf(key)
		return errProbeStopped
	}
	clientConfig := &ssh.ClientConfig{
		User:            probeUsername,
		HostKeyCallback: callback,
		Timeout:         cfg.timeout(),
	}
	conn, err := dialRaw(ctx, cfg)
	if err != nil {
		return HostKey{}, err
	}
	defer conn.Close()
	stop := closeOnCancel(ctx, conn)
	defer stop()

	_, _, _, err = ssh.NewClientConn(conn, cfg.address(), clientConfig)
	if presented.Algorithm == "" {
		if err == nil {
			return HostKey{}, errors.New("sshclient: the remote presented no host key")
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return HostKey{}, fmt.Errorf("sshclient: probe aborted: %w", ctxErr)
		}
		return HostKey{}, fmt.Errorf("sshclient: probe failed: %w", err)
	}
	// The only expected error is the one the callback raised on purpose.
	return presented, nil
}

// zeroSensitiveBytes overwrites an SSH password slice in place.
func zeroSensitiveBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

// pamPasswordPromptPattern matches the exact OpenSSH/PAM password prompt
// that names the account and optionally the host, after lowercasing and
// trimming an optional trailing colon.
var pamPasswordPromptPattern = regexp.MustCompile(`^[a-z0-9._-]+(?:@[a-z0-9._:-]+)?'s password$`)

// allowedPasswordPrompt reports whether a keyboard-interactive question is one
// of the exact normalized password or passphrase prompts. It deliberately
// refuses substrings such as "one-time password", "new password",
// "password or PIN" or "verification code".
func allowedPasswordPrompt(question string) bool {
	normalized := strings.ToLower(strings.TrimSpace(question))
	if strings.HasSuffix(normalized, ":") {
		normalized = strings.TrimSpace(strings.TrimSuffix(normalized, ":"))
	}
	switch normalized {
	case "password", "enter password", "ssh password", "login password",
		"system password", "user password", "passphrase", "enter passphrase":
		return true
	}
	return pamPasswordPromptPattern.MatchString(normalized)
}

// Dial opens an authenticated connection whose host key must match the
// confirmed binding.
func Dial(ctx context.Context, cfg Config) (*Conn, error) {
	if len(cfg.Password) > 0 {
		defer zeroSensitiveBytes(cfg.Password)
	}
	if cfg.Expected == nil {
		return nil, ErrNoExpectedHostKey
	}
	if cfg.Signer == nil && len(cfg.Password) == 0 {
		return nil, errors.New("sshclient: no device credential was provided")
	}
	if cfg.Signer == nil && len(cfg.Password) > 0 && strings.TrimSpace(cfg.Username) == "" {
		return nil, errors.New("sshclient: a username is required for password authentication")
	}

	var presented HostKey
	var mismatch *MismatchError
	callback := func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		presented = HostKeyOf(key)
		if cfg.PinnedKey != nil {
			if err := ssh.FixedHostKey(cfg.PinnedKey)(hostname, remote, key); err != nil {
				mismatch = &MismatchError{Expected: *cfg.Expected, Presented: presented}
				return mismatch
			}
		}
		if !presented.Equal(*cfg.Expected) {
			mismatch = &MismatchError{Expected: *cfg.Expected, Presented: presented}
			return mismatch
		}
		return nil
	}
	var auth []ssh.AuthMethod
	passwordUsed := false
	if cfg.Signer != nil {
		auth = append(auth, ssh.PublicKeys(cfg.Signer))
	}
	if len(cfg.Password) > 0 {
		// The SSH library takes string credentials, so one copy is made here
		// and no further copies are created in the callbacks. The password
		// slice itself is still zeroed by the deferred call above.
		password := string(cfg.Password)
		auth = append(auth, ssh.PasswordCallback(func() (string, error) {
			passwordUsed = true
			return password, nil
		}))
		// Many macOS and Synology PAM configurations ask for the password
		// through keyboard-interactive instead of the password method.
		supplied := false
		auth = append(auth, ssh.KeyboardInteractive(func(_, _ string, questions []string, echos []bool) ([]string, error) {
			// The SSH password may only answer a single prompt whose
			// entire normalized text is on the strict password allowlist.
			// One-time passwords, new-password prompts, PIN or verification
			// questions and any other ambiguous challenge are refused.
			if supplied || len(questions) != 1 || len(echos) != 1 || echos[0] || !allowedPasswordPrompt(questions[0]) {
				return nil, ErrPasswordUnavailable
			}
			supplied = true
			passwordUsed = true
			return []string{password}, nil
		}))
	}
	clientConfig := &ssh.ClientConfig{
		User:            cfg.Username,
		Auth:            auth,
		HostKeyCallback: callback,
		Timeout:         cfg.timeout(),
	}

	raw, err := dialRaw(ctx, cfg)
	if err != nil {
		return nil, err
	}
	// The handshake only observes the context; the returned connection is
	// independent of it, because Run already handles a cancelled context.
	stop := closeOnCancel(ctx, raw)

	clientConn, chans, reqs, err := ssh.NewClientConn(raw, cfg.address(), clientConfig)
	stop()
	if err != nil {
		raw.Close()
		if mismatch != nil {
			return nil, mismatch
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("sshclient: connect aborted: %w", ctxErr)
		}
		if len(cfg.Password) > 0 && cfg.Signer == nil {
			if errors.Is(err, ErrPasswordUnavailable) {
				return nil, ErrPasswordUnavailable
			}
			// x/crypto/ssh reports exhausted methods as an untyped error.
			// Use the callback, not a remote banner or a list of method names,
			// to decide whether we actually supplied a password.
			if strings.Contains(err.Error(), "ssh: unable to authenticate, attempted methods ") {
				if passwordUsed {
					return nil, ErrPasswordRejected
				}
				return nil, ErrPasswordUnavailable
			}
		}
		return nil, fmt.Errorf("sshclient: connect failed: %w", err)
	}
	// A server accepting "none" did not verify the operator's password.
	if cfg.Signer == nil && len(cfg.Password) > 0 && !passwordUsed {
		_ = clientConn.Close()
		return nil, ErrPasswordUnavailable
	}
	return &Conn{client: ssh.NewClient(clientConn, chans, reqs), raw: raw, hostKey: presented}, nil
}

// closeOnCancel closes conn as soon as ctx is done, so a cancelled handshake
// does not wait for the transport timeout. The returned function stops the
// watcher and must be called once the handshake settled.
func closeOnCancel(ctx context.Context, conn net.Conn) func() {
	stop := make(chan struct{})
	settled := make(chan struct{})
	go func() {
		defer close(settled)
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-stop:
		}
	}()
	return func() {
		close(stop)
		<-settled
	}
}

func dialRaw(ctx context.Context, cfg Config) (net.Conn, error) {
	dialer := net.Dialer{Timeout: cfg.timeout()}
	conn, err := dialer.DialContext(ctx, "tcp", cfg.address())
	if err != nil {
		return nil, fmt.Errorf("sshclient: dial %s: %w", cfg.address(), err)
	}
	return conn, nil
}

// DefaultMaxOutput bounds the bytes a single read-only inspection command may
// return. A remote that answers with an endless stream can never exhaust the
// memory of the console.
const DefaultMaxOutput = 256 * 1024

// DefaultMaxStderr bounds the diagnostic bytes kept for one command.
const DefaultMaxStderr = 16 * 1024

// MaxAuthorizedKeysBytes is the generous cap for an authorized_keys read. A
// file beyond it is reported as truncated and must never be edited.
const MaxAuthorizedKeysBytes = 512 * 1024

// limitedBuffer collects at most max bytes and fails the write as soon as the
// limit is crossed, so a huge remote answer aborts the session instead of
// filling memory.
type limitedBuffer struct {
	buf        bytes.Buffer
	max        int
	exceeded   bool
	onOverflow func()
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.exceeded {
		return 0, ErrOutputTooLarge
	}
	if b.buf.Len()+len(p) > b.max {
		b.exceeded = true
		if b.onOverflow != nil {
			b.onOverflow()
		}
		return 0, ErrOutputTooLarge
	}
	return b.buf.Write(p)
}

// runSession opens a session, runs one command with bounded output and keeps
// the context active across both the session-open wait and the command.
func (c *Conn) runSession(ctx context.Context, command string, stdin []byte, maxOut, maxErr int, strictStderr bool) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if maxOut <= 0 {
		maxOut = DefaultMaxOutput
	}
	if maxErr <= 0 {
		maxErr = DefaultMaxStderr
	}
	stop := c.watchCancellation(ctx)
	defer stop()

	session, err := c.client.NewSession()
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, fmt.Errorf("%w: %w", ErrSessionOpen, err)
	}
	defer session.Close()

	out := &limitedBuffer{max: maxOut, onOverflow: c.closeTransport}
	errOut := &limitedBuffer{max: maxErr, onOverflow: c.closeTransport}
	session.Stdout = out
	session.Stderr = errOut
	if stdin != nil {
		session.Stdin = bytes.NewReader(stdin)
	}

	done := make(chan error, 1)
	go func() { done <- session.Run(command) }()

	select {
	case err := <-done:
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if out.exceeded || errOut.exceeded {
			return nil, ErrOutputTooLarge
		}
		if err != nil {
			return out.buf.Bytes(), fmt.Errorf("sshclient: command failed: %w: %s", err, truncate(errOut.buf.String()))
		}
		if strictStderr && errOut.buf.Len() > 0 {
			return nil, fmt.Errorf("sshclient: command wrote unexpected diagnostics: %s", truncate(errOut.buf.String()))
		}
		return out.buf.Bytes(), nil
	case <-ctx.Done():
		_ = session.Close()
		return nil, ctx.Err()
	}
}

// Run executes one command and returns its standard output.
//
// It is used for the read-only liveness probe and for the remote cleanup. The
// caller decides what may run; this package never builds a command from
// operator input. Output and diagnostics are bounded, unexpected diagnostics
// on an otherwise clean exit fail closed, and a cancelled context aborts the
// underlying connection even while the remote has not answered the channel
// open yet.
func (c *Conn) Run(ctx context.Context, command string, stdin []byte) ([]byte, error) {
	return c.runSession(ctx, command, stdin, DefaultMaxOutput, DefaultMaxStderr, true)
}

// RunWithStdin is the explicit name for Run when standard input is supplied.
func (c *Conn) RunWithStdin(ctx context.Context, command string, stdin []byte) ([]byte, error) {
	return c.Run(ctx, command, stdin)
}

// RunLimited executes one command and returns at most maxBytes of standard
// output.
//
// It is the read-only inspection entry point: the command is always a fixed
// string chosen by the caller, never something built from remote data, and the
// output is bounded.
func (c *Conn) RunLimited(ctx context.Context, command string, stdin []byte, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxOutput
	}
	return c.runSession(ctx, command, stdin, maxBytes, DefaultMaxStderr, false)
}

func truncate(value string) string {
	const limit = 200
	value = bytes.NewBufferString(value).String()
	if len(value) > limit {
		return value[:limit] + "..."
	}
	return value
}

// AuthorizedKeysSnapshot is one framed remote read of authorized_keys.
// Present distinguishes an existing empty file from a missing file.
type AuthorizedKeysSnapshot struct {
	Present bool
	Content []byte
	SHA256  string
}

// AuthorizedKeysSHA256 returns the lowercase hexadecimal SHA-256 digest of
// authorized_keys content, the same representation the framed protocol uses.
func AuthorizedKeysSHA256(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

const maxAuthorizedKeysFrameBytes = MaxAuthorizedKeysBytes*4/3 + 8192

func isLowerHex64(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func parseFramedAuthorizedKeys(out []byte) (AuthorizedKeysSnapshot, error) {
	begin := AuthorizedKeysFrameBegin + "\n"
	end := AuthorizedKeysFrameEnd + "\n"
	if !bytes.HasPrefix(out, []byte(begin)) || !bytes.HasSuffix(out, []byte(end)) {
		return AuthorizedKeysSnapshot{}, fmt.Errorf("%w: unexpected bytes outside the frame", ErrAuthorizedKeysProtocol)
	}
	if bytes.Contains(out, []byte("\r")) {
		return AuthorizedKeysSnapshot{}, fmt.Errorf("%w: the frame carries a carriage return", ErrAuthorizedKeysProtocol)
	}
	middle := string(out[len(begin) : len(out)-len(end)])
	lines := strings.Split(middle, "\n")
	if len(lines) != 4 || lines[3] != "" {
		return AuthorizedKeysSnapshot{}, fmt.Errorf("%w: unexpected frame field count", ErrAuthorizedKeysProtocol)
	}
	status, digest, payload := lines[0], lines[1], lines[2]
	switch status {
	case "MISSING":
		if digest != "-" || payload != "-" {
			return AuthorizedKeysSnapshot{}, fmt.Errorf("%w: malformed missing status", ErrAuthorizedKeysProtocol)
		}
		return AuthorizedKeysSnapshot{Present: false}, nil
	case "PRESENT":
		if !isLowerHex64(digest) {
			return AuthorizedKeysSnapshot{}, fmt.Errorf("%w: malformed digest", ErrAuthorizedKeysProtocol)
		}
		if strings.ContainsAny(payload, " \t\r\n") {
			return AuthorizedKeysSnapshot{}, fmt.Errorf("%w: whitespace in base64 payload", ErrAuthorizedKeysProtocol)
		}
		decoded, err := base64.StdEncoding.Strict().DecodeString(payload)
		if err != nil {
			return AuthorizedKeysSnapshot{}, fmt.Errorf("%w: invalid base64 payload: %v", ErrAuthorizedKeysProtocol, err)
		}
		if base64.StdEncoding.EncodeToString(decoded) != payload {
			return AuthorizedKeysSnapshot{}, fmt.Errorf("%w: non-canonical base64 payload", ErrAuthorizedKeysProtocol)
		}
		if len(decoded) > MaxAuthorizedKeysBytes {
			return AuthorizedKeysSnapshot{}, fmt.Errorf("sshclient: the remote authorized_keys read was truncated at %d bytes: %w", MaxAuthorizedKeysBytes, ErrOutputTooLarge)
		}
		if AuthorizedKeysSHA256(decoded) != digest {
			return AuthorizedKeysSnapshot{}, fmt.Errorf("%w: content digest does not match the declared digest", ErrAuthorizedKeysProtocol)
		}
		return AuthorizedKeysSnapshot{Present: true, Content: decoded, SHA256: digest}, nil
	default:
		return AuthorizedKeysSnapshot{}, fmt.Errorf("%w: unknown status", ErrAuthorizedKeysProtocol)
	}
}

func (c *Conn) readAuthorizedKeysSnapshot(ctx context.Context, command string) (AuthorizedKeysSnapshot, error) {
	out, err := c.runSession(ctx, command, nil, maxAuthorizedKeysFrameBytes, DefaultMaxStderr, true)
	if err != nil {
		if errors.Is(err, ErrOutputTooLarge) {
			return AuthorizedKeysSnapshot{}, fmt.Errorf("sshclient: the remote authorized_keys read was truncated at %d bytes: %w", MaxAuthorizedKeysBytes, ErrOutputTooLarge)
		}
		return AuthorizedKeysSnapshot{}, err
	}
	return parseFramedAuthorizedKeys(out)
}

// ReadAuthorizedKeysSnapshot returns a framed snapshot of the POSIX account
// file. It returns ErrAuthorizedKeysNotFound only when the framed status was
// explicitly MISSING.
func (c *Conn) ReadAuthorizedKeysSnapshot(ctx context.Context) (AuthorizedKeysSnapshot, error) {
	return c.readAuthorizedKeysSnapshot(ctx, POSIXReadAuthorizedKeysCommand)
}

// ReadWindowsAuthorizedKeysSnapshot returns a framed snapshot of the Windows
// account file.
func (c *Conn) ReadWindowsAuthorizedKeysSnapshot(ctx context.Context) (AuthorizedKeysSnapshot, error) {
	return c.readAuthorizedKeysSnapshot(ctx, WindowsReadAuthorizedKeysCommand)
}

// ReadAuthorizedKeys returns the content of the authorized_keys file of the
// restricted account, or ErrAuthorizedKeysNotFound when the remote helper
// explicitly verified that the file does not exist.
func (c *Conn) ReadAuthorizedKeys(ctx context.Context) ([]byte, error) {
	snapshot, err := c.ReadAuthorizedKeysSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	if !snapshot.Present {
		return nil, ErrAuthorizedKeysNotFound
	}
	return snapshot.Content, nil
}

// ReadWindowsAuthorizedKeys returns the content of the authorized_keys file
// of a Windows OpenSSH account, or ErrAuthorizedKeysNotFound when the remote
// helper explicitly verified that the file does not exist.
func (c *Conn) ReadWindowsAuthorizedKeys(ctx context.Context) ([]byte, error) {
	snapshot, err := c.ReadWindowsAuthorizedKeysSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	if !snapshot.Present {
		return nil, ErrAuthorizedKeysNotFound
	}
	return snapshot.Content, nil
}

func validCASExpectation(expectedPresent bool, expectedSHA256 string, content []byte, expectedNewLen int, expectedNewSHA256 string) error {
	if len(content) > MaxAuthorizedKeysBytes {
		return fmt.Errorf("sshclient: refusing to write an oversized authorized_keys file: %w", ErrOutputTooLarge)
	}
	if expectedPresent {
		if !isLowerHex64(expectedSHA256) {
			return fmt.Errorf("%w: a valid expected old digest is required", ErrAuthorizedKeysProtocol)
		}
	} else if expectedSHA256 != "" {
		return fmt.Errorf("%w: an absent file expects no old digest", ErrAuthorizedKeysProtocol)
	}
	if expectedNewLen != len(content) || expectedNewLen > MaxAuthorizedKeysBytes {
		return fmt.Errorf("%w: the expected new length does not match the content", ErrAuthorizedKeysProtocol)
	}
	if !isLowerHex64(expectedNewSHA256) || AuthorizedKeysSHA256(content) != expectedNewSHA256 {
		return fmt.Errorf("%w: the expected new digest does not match the content", ErrAuthorizedKeysProtocol)
	}
	return nil
}

func posixCASWriteCommand(expectedPresent bool, expectedSHA256 string, newLen int, newSHA256 string) string {
	return casCommand(AtomicWriteCommand, expectedPresent, expectedSHA256, newLen, newSHA256)
}

func casCommand(body string, expectedPresent bool, expectedSHA256 string, newLen int, newSHA256 string) string {
	present := 0
	old := "-"
	if expectedPresent {
		present = 1
		old = expectedSHA256
	}
	return fmt.Sprintf("%s present=%d old=%s len=%d new=%s\nHOMETOWER_EXPECT_PRESENT=%d\nHOMETOWER_EXPECT_SHA=%s\nHOMETOWER_EXPECT_NEW_LEN=%d\nHOMETOWER_EXPECT_NEW_SHA=%s\n%s",
		AuthorizedKeysCASMarker, present, old, newLen, newSHA256,
		present, old, newLen, newSHA256, body)
}

func windowsCASWriteCommand(expectedPresent bool, expectedSHA256 string, newLen int, newSHA256 string) string {
	present := "$false"
	presentN := 0
	old := "-"
	if expectedPresent {
		present = "$true"
		presentN = 1
		old = expectedSHA256
	}
	meta := fmt.Sprintf("%s present=%d old=%s len=%d new=%s", AuthorizedKeysCASMarker, presentN, old, newLen, newSHA256)
	return fmt.Sprintf("%s$expectPresent = %s; $expectSha = '%s'; $expectNewLen = %d; $expectNewSha = '%s'; %s; # %s\"",
		WindowsAtomicWriteCommandPrefix, present, old, newLen, newSHA256, WindowsAtomicWriteCommand, meta)
}

func (c *Conn) writeAuthorizedKeysCAS(ctx context.Context, command string, content []byte) error {
	_, err := c.runSession(ctx, command, content, DefaultMaxOutput, DefaultMaxStderr, true)
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrOutputTooLarge) {
		return err
	}
	if strings.Contains(err.Error(), AuthorizedKeysConflictMarker) {
		return fmt.Errorf("%w: %v", ErrAuthorizedKeysChanged, err)
	}
	return err
}

// WriteAuthorizedKeysCAS replaces the POSIX account file only when its
// current state still matches the snapshot that was read before, the staged
// temporary file matches the expected length and digest, and the account
// scoped lock could be acquired.
func (c *Conn) WriteAuthorizedKeysCAS(ctx context.Context, expectedPresent bool, expectedSHA256 string, content []byte, expectedNewLen int, expectedNewSHA256 string) error {
	if err := validCASExpectation(expectedPresent, expectedSHA256, content, expectedNewLen, expectedNewSHA256); err != nil {
		return err
	}
	return c.writeAuthorizedKeysCAS(ctx, posixCASWriteCommand(expectedPresent, expectedSHA256, expectedNewLen, expectedNewSHA256), content)
}

// WriteWindowsAuthorizedKeysCAS replaces the Windows account file with the
// same compare-and-swap and staged verification guarantees.
func (c *Conn) WriteWindowsAuthorizedKeysCAS(ctx context.Context, expectedPresent bool, expectedSHA256 string, content []byte, expectedNewLen int, expectedNewSHA256 string) error {
	if err := validCASExpectation(expectedPresent, expectedSHA256, content, expectedNewLen, expectedNewSHA256); err != nil {
		return err
	}
	return c.writeAuthorizedKeysCAS(ctx, windowsCASWriteCommand(expectedPresent, expectedSHA256, expectedNewLen, expectedNewSHA256), content)
}

// WriteAuthorizedKeys replaces the POSIX account file with content, reading
// the current state first so the compare-and-swap write can never lose a
// concurrent edit.
func (c *Conn) WriteAuthorizedKeys(ctx context.Context, content []byte) error {
	if len(content) > MaxAuthorizedKeysBytes {
		return fmt.Errorf("sshclient: refusing to write an oversized authorized_keys file: %w", ErrOutputTooLarge)
	}
	snapshot, err := c.ReadAuthorizedKeysSnapshot(ctx)
	if errors.Is(err, ErrAuthorizedKeysNotFound) {
		snapshot = AuthorizedKeysSnapshot{}
	} else if err != nil {
		return err
	}
	return c.WriteAuthorizedKeysCAS(ctx, snapshot.Present, snapshot.SHA256, content, len(content), AuthorizedKeysSHA256(content))
}

// WriteWindowsAuthorizedKeys replaces the Windows account file with content,
// reading the current state first so the compare-and-swap write can never
// lose a concurrent edit.
func (c *Conn) WriteWindowsAuthorizedKeys(ctx context.Context, content []byte) error {
	if len(content) > MaxAuthorizedKeysBytes {
		return fmt.Errorf("sshclient: refusing to write an oversized authorized_keys file: %w", ErrOutputTooLarge)
	}
	snapshot, err := c.ReadWindowsAuthorizedKeysSnapshot(ctx)
	if errors.Is(err, ErrAuthorizedKeysNotFound) {
		snapshot = AuthorizedKeysSnapshot{}
	} else if err != nil {
		return err
	}
	return c.WriteWindowsAuthorizedKeysCAS(ctx, snapshot.Present, snapshot.SHA256, content, len(content), AuthorizedKeysSHA256(content))
}
