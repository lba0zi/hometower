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
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"
)

// DefaultTimeout bounds a dial and a probe.
const DefaultTimeout = 10 * time.Second

// AuthorizedKeysPath is the file of the restricted account that HomeTower reads
// and rewrites during a precise remote cleanup.
const AuthorizedKeysPath = "~/.ssh/authorized_keys"

// AtomicWriteCommand replaces the authorized_keys file of the restricted
// account in one step.
//
// The new content is written to a 0600 temporary file in the same directory and
// only then renamed over the target. The account file is therefore never
// truncated in place: a dropped connection, a full disk or a failing command
// leaves every other key of the account exactly as it was.
const AtomicWriteCommand = "umask 077 && tmp=$(mktemp ~/.ssh/.hometower-ak.XXXXXX) && " +
	"cat > \"$tmp\" && chmod 600 \"$tmp\" && mv \"$tmp\" " + AuthorizedKeysPath

// WindowsAuthorizedKeysPath is the account file of a Windows OpenSSH target,
// relative to the profile of the account HomeTower connects with.
const WindowsAuthorizedKeysPath = ".ssh\\authorized_keys"

// WindowsReadAuthorizedKeysCommand returns the account file of a Windows
// OpenSSH target.
//
// The bytes are written to standard output unchanged, so the caller sees
// exactly what the file holds. An account without the file prints nothing and
// exits cleanly: there is no key to remove, which is not an error.
const WindowsReadAuthorizedKeysCommand = "powershell -NoProfile -NonInteractive -Command \"[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); $p=Join-Path $env:USERPROFILE '.ssh\\authorized_keys'; if (Test-Path -LiteralPath $p) { $b=[System.IO.File]::ReadAllBytes($p); $o=[Console]::OpenStandardOutput(); $o.Write($b,0,$b.Length) }\""

// WindowsAtomicWriteCommand replaces the account file of a Windows OpenSSH
// target in one step.
//
// The content is read from standard input as raw bytes, written to a
// temporary file next to the target and only then moved over it, so the
// account is never truncated in place: a dropped connection or a full disk
// leaves every other key of the account exactly as it was.
const WindowsAtomicWriteCommand = "powershell -NoProfile -NonInteractive -Command \"$d=Join-Path $env:USERPROFILE '.ssh'; $p=Join-Path $d 'authorized_keys'; $tmp=Join-Path $d ('.hometower-ak.' + [Guid]::NewGuid().ToString('N')); $i=[Console]::OpenStandardInput(); $ms=New-Object System.IO.MemoryStream; $i.CopyTo($ms); [System.IO.File]::WriteAllBytes($tmp,$ms.ToArray()); Move-Item -LiteralPath $tmp -Destination $p -Force\""

// probeUsername is the placeholder account a probe offers. A probe never
// authenticates, so the real restricted username is deliberately not sent to a
// host the operator has not confirmed yet.
const probeUsername = "hometower-probe"

// Errors returned by this package.
var (
	// ErrNoExpectedHostKey means a real connection was asked for without a
	// confirmed host key binding.
	ErrNoExpectedHostKey = errors.New("sshclient: refusing to connect without a confirmed host key binding")
	// ErrProbeStopped is the internal signal that ends a probe handshake.
	errProbeStopped = errors.New("sshclient: probe finished")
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
	hostKey HostKey
}

// HostKey returns the key the remote presented on this connection.
func (c *Conn) HostKey() HostKey { return c.hostKey }

// Close closes the connection.
func (c *Conn) Close() error {
	if c == nil || c.client == nil {
		return nil
	}
	return c.client.Close()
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

// Dial opens an authenticated connection whose host key must match the
// confirmed binding.
func Dial(ctx context.Context, cfg Config) (*Conn, error) {
	if cfg.Expected == nil {
		return nil, ErrNoExpectedHostKey
	}
	if cfg.Signer == nil {
		return nil, errors.New("sshclient: no device credential was provided")
	}

	var presented HostKey
	var mismatch *MismatchError
	callback := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		presented = HostKeyOf(key)
		if !presented.Equal(*cfg.Expected) {
			mismatch = &MismatchError{Expected: *cfg.Expected, Presented: presented}
			return mismatch
		}
		return nil
	}
	clientConfig := &ssh.ClientConfig{
		User:            cfg.Username,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(cfg.Signer)},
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
		return nil, fmt.Errorf("sshclient: connect failed: %w", err)
	}
	return &Conn{client: ssh.NewClient(clientConn, chans, reqs), hostKey: presented}, nil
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

// Run executes one command and returns its standard output.
//
// It is used for the read-only liveness probe and for the remote cleanup. The
// caller decides what may run; this package never builds a command from
// operator input.
func (c *Conn) Run(ctx context.Context, command string, stdin []byte) ([]byte, error) {
	session, err := c.client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("sshclient: open session: %w", err)
	}
	defer session.Close()

	var out, errOut bytes.Buffer
	session.Stdout = &out
	session.Stderr = &errOut
	if stdin != nil {
		session.Stdin = bytes.NewReader(stdin)
	}

	done := make(chan error, 1)
	go func() { done <- session.Run(command) }()

	select {
	case err := <-done:
		if err != nil {
			return out.Bytes(), fmt.Errorf("sshclient: command failed: %w: %s", err, truncate(errOut.String()))
		}
		return out.Bytes(), nil
	case <-ctx.Done():
		_ = session.Close()
		return nil, ctx.Err()
	}
}

// DefaultMaxOutput bounds the bytes a single read-only inspection command may
// return. A remote that answers with an endless stream can never exhaust the
// memory of the console.
const DefaultMaxOutput = 256 * 1024

// ErrOutputTooLarge is returned when a command produced more than the caller
// allowed.
var ErrOutputTooLarge = errors.New("sshclient: the remote output exceeded the allowed size")

// limitedBuffer collects at most max bytes and fails the write as soon as the
// limit is crossed, so a huge remote answer aborts the session instead of
// filling memory.
type limitedBuffer struct {
	buf      bytes.Buffer
	max      int
	exceeded bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.exceeded {
		return 0, ErrOutputTooLarge
	}
	if b.buf.Len()+len(p) > b.max {
		b.exceeded = true
		return 0, ErrOutputTooLarge
	}
	return b.buf.Write(p)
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
	session, err := c.client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("sshclient: open session: %w", err)
	}
	defer session.Close()

	out := &limitedBuffer{max: maxBytes}
	errOut := &limitedBuffer{max: 4096}
	session.Stdout = out
	session.Stderr = errOut
	if stdin != nil {
		session.Stdin = bytes.NewReader(stdin)
	}

	done := make(chan error, 1)
	go func() { done <- session.Run(command) }()

	select {
	case err := <-done:
		if out.exceeded {
			return nil, ErrOutputTooLarge
		}
		if err != nil {
			return out.buf.Bytes(), fmt.Errorf("sshclient: command failed: %w: %s", err, truncate(errOut.buf.String()))
		}
		return out.buf.Bytes(), nil
	case <-ctx.Done():
		_ = session.Close()
		return nil, ctx.Err()
	}
}

func truncate(value string) string {
	const limit = 200
	value = bytes.NewBufferString(value).String()
	if len(value) > limit {
		return value[:limit] + "..."
	}
	return value
}

// ReadAuthorizedKeys returns the content of the authorized_keys file of the
// restricted account.
func (c *Conn) ReadAuthorizedKeys(ctx context.Context) ([]byte, error) {
	return c.Run(ctx, "cat "+AuthorizedKeysPath, nil)
}

// WriteAuthorizedKeys replaces the authorized_keys file of the restricted
// account with content.
//
// The replacement is atomic: content lands in a 0600 temporary file next to
// the target and is renamed over it, so the account never loses its other keys
// because a connection dropped or a disk filled up mid write.
func (c *Conn) WriteAuthorizedKeys(ctx context.Context, content []byte) error {
	_, err := c.Run(ctx, AtomicWriteCommand, content)
	return err
}

// ReadWindowsAuthorizedKeys returns the content of the authorized_keys file
// of a Windows OpenSSH account.
func (c *Conn) ReadWindowsAuthorizedKeys(ctx context.Context) ([]byte, error) {
	return c.Run(ctx, WindowsReadAuthorizedKeysCommand, nil)
}

// WriteWindowsAuthorizedKeys replaces the authorized_keys file of a Windows
// OpenSSH account with content, atomically.
func (c *Conn) WriteWindowsAuthorizedKeys(ctx context.Context, content []byte) error {
	_, err := c.Run(ctx, WindowsAtomicWriteCommand, content)
	return err
}
