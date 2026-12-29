package adbclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ADB command constants (little endian ASCII four character codes).
const (
	cmdCNXN uint32 = 0x4e584e43 // CNXN
	cmdAUTH uint32 = 0x48545541 // AUTH
	cmdOPEN uint32 = 0x4e45504f // OPEN
	cmdOKAY uint32 = 0x59414b4f // OKAY
	cmdCLSE uint32 = 0x45534c43 // CLSE
	cmdWRTE uint32 = 0x45545257 // WRTE
	cmdSTLS uint32 = 0x534c5453 // STLS

	adbVersion    uint32 = 0x01000000
	adbVersionTLS uint32 = 0x01000001
	adbMaxData    uint32 = 256 * 1024
	stlsVersion   uint32 = 0x01000000
	adbHeaderLen         = 24

	authToken        uint32 = 1
	authSignature    uint32 = 2
	authRSAPublicKey uint32 = 3

	// maxPacketPayload bounds every accepted or written packet so a hostile
	// peer can never make HomeTower allocate an unbounded buffer.
	maxPacketPayload = 1024 * 1024

	// DefaultMaxOutput bounds one shell command answer.
	DefaultMaxOutput = 256 * 1024
	// DefaultTimeout bounds a probe or dial handshake.
	DefaultTimeout = 10 * time.Second
)

// HostKey algorithm names and the explicit plaintext observation of adb-tcp.
const (
	// adbd can reissue its certificate on each connection. New registrations
	// pin the certificate public key. Existing full-certificate pins stay exact.
	TLSHostKeyAlgorithm       = "x509-spki-sha256"
	LegacyTLSHostKeyAlgorithm = "x509-sha256"
	TCPHostKeyAlgorithm       = "adb-tcp-plaintext"
	TCPHostKeyFingerprint     = "PLAINTEXT-LAN-ONLY"
)

// Errors returned by this package.
var (
	// ErrNoExpectedHostKey means a real connection was asked for without a
	// confirmed binding.
	ErrNoExpectedHostKey = errors.New("adbclient: refusing to connect without a confirmed host key binding")
	// ErrNoIdentity means no per-device ADB key was handed in.
	ErrNoIdentity = errors.New("adbclient: no per-device ADB identity was provided")
	// ErrHostKeyMismatch is matched by errors.Is for a refused connection.
	ErrHostKeyMismatch = errors.New("adbclient: the remote presented a different host key, the connection was aborted")
	// ErrOutputTooLarge means a shell answer exceeded the caller's bound.
	ErrOutputTooLarge = errors.New("adbclient: the remote output exceeded the allowed size")
	// ErrInterrupted means Close tore down a call while it was running.
	ErrInterrupted = errors.New("adbclient: the call was interrupted, the remote outcome is unknown")
	// ErrAuthRejected means the device did not accept the ADB credential.
	ErrAuthRejected = errors.New("adbclient: the device rejected the ADB credential")
	// ErrMalformedPacket means the remote framing was invalid.
	ErrMalformedPacket = errors.New("adbclient: malformed ADB packet")
)

// HostKey is a presented or confirmed Android endpoint identity.
type HostKey struct {
	Algorithm   string
	Fingerprint string
}

// String renders the key for an operator to compare out of band.
func (h HostKey) String() string { return h.Algorithm + " " + h.Fingerprint }

// Equal reports whether two host keys are the same binding.
func (h HostKey) Equal(other HostKey) bool {
	return h.Algorithm == other.Algorithm && h.Fingerprint == other.Fingerprint
}

// PlaintextHostKey is the explicit observation of an adb-tcp endpoint.
func PlaintextHostKey() HostKey {
	return HostKey{Algorithm: TCPHostKeyAlgorithm, Fingerprint: TCPHostKeyFingerprint}
}

// MismatchError reports that the peer presented a different key or endpoint
// class than the one the operator confirmed.
type MismatchError struct {
	Expected  HostKey
	Presented HostKey
}

func (e *MismatchError) Error() string {
	return fmt.Sprintf("%s: expected %s, presented %s", ErrHostKeyMismatch.Error(), e.Expected, e.Presented)
}

// Unwrap lets errors.Is match ErrHostKeyMismatch.
func (e *MismatchError) Unwrap() error { return ErrHostKeyMismatch }

// Config describes one ADB connection attempt.
type Config struct {
	Address  string
	Port     int
	Timeout  time.Duration
	Identity *Identity
	// Expected is the confirmed host key binding. A probe leaves it nil.
	Expected *HostKey
}

func (c Config) address() string {
	port := c.Port
	if port <= 0 {
		port = 5555
	}
	return net.JoinHostPort(c.Address, strconv.Itoa(port))
}

func (c Config) timeout() time.Duration {
	if c.Timeout <= 0 {
		return DefaultTimeout
	}
	return c.Timeout
}

// Packet is one ADB wire packet.
type Packet struct {
	Command uint32
	Arg0    uint32
	Arg1    uint32
	Payload []byte
}

func packetChecksum(payload []byte) uint32 {
	var sum uint32
	for _, b := range payload {
		sum += uint32(b)
	}
	return sum
}

func writePacket(w io.Writer, p Packet) error {
	if len(p.Payload) > maxPacketPayload {
		return fmt.Errorf("%w: payload of %d bytes exceeds the bound", ErrMalformedPacket, len(p.Payload))
	}
	var header [adbHeaderLen]byte
	binary.LittleEndian.PutUint32(header[0:4], p.Command)
	binary.LittleEndian.PutUint32(header[4:8], p.Arg0)
	binary.LittleEndian.PutUint32(header[8:12], p.Arg1)
	binary.LittleEndian.PutUint32(header[12:16], uint32(len(p.Payload)))
	binary.LittleEndian.PutUint32(header[16:20], packetChecksum(p.Payload))
	binary.LittleEndian.PutUint32(header[20:24], p.Command^0xffffffff)
	buf := make([]byte, 0, adbHeaderLen+len(p.Payload))
	buf = append(buf, header[:]...)
	buf = append(buf, p.Payload...)
	_, err := w.Write(buf)
	return err
}

func readPacket(r io.Reader) (Packet, error) {
	var header [adbHeaderLen]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return Packet{}, err
	}
	command := binary.LittleEndian.Uint32(header[0:4])
	arg0 := binary.LittleEndian.Uint32(header[4:8])
	arg1 := binary.LittleEndian.Uint32(header[8:12])
	length := binary.LittleEndian.Uint32(header[12:16])
	checksum := binary.LittleEndian.Uint32(header[16:20])
	magic := binary.LittleEndian.Uint32(header[20:24])
	if magic != command^0xffffffff {
		return Packet{}, fmt.Errorf("%w: bad magic", ErrMalformedPacket)
	}
	if length > maxPacketPayload {
		return Packet{}, fmt.Errorf("%w: payload of %d bytes exceeds the bound", ErrMalformedPacket, length)
	}
	payload := make([]byte, int(length))
	if length > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return Packet{}, err
		}
		if checksum != 0 && checksum != packetChecksum(payload) {
			return Packet{}, fmt.Errorf("%w: bad checksum", ErrMalformedPacket)
		}
	}
	return Packet{Command: command, Arg0: arg0, Arg1: arg1, Payload: payload}, nil
}

// Conn is an authenticated ADB connection with a pinned endpoint identity.
type Conn struct {
	raw      net.Conn
	hostKey  HostKey
	writeMu  sync.Mutex
	closed   chan struct{}
	closeOne sync.Once
	userStop atomic.Bool
	nextID   atomic.Uint32
}

// HostKey returns the endpoint identity of this connection.
func (c *Conn) HostKey() HostKey { return c.hostKey }

// Close immediately tears down the underlying connection. A running
// RunLimited call returns ErrInterrupted.
func (c *Conn) Close() error {
	if c == nil {
		return nil
	}
	c.userStop.Store(true)
	c.closeRaw()
	return nil
}

func (c *Conn) closeRaw() {
	c.closeOne.Do(func() {
		if c.closed != nil {
			close(c.closed)
		}
		if c.raw != nil {
			_ = c.raw.Close()
		}
	})
}

func (c *Conn) write(p Packet) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return writePacket(c.raw, p)
}

func (c *Conn) interrupted(err error) error {
	if c.userStop.Load() {
		return ErrInterrupted
	}
	if err == nil {
		return ErrInterrupted
	}
	return err
}

func probeConnDeadline(ctx context.Context, timeout time.Duration) time.Time {
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	return deadline
}

func dialEndpoint(ctx context.Context, cfg Config) (net.Conn, error) {
	dialer := net.Dialer{Timeout: cfg.timeout()}
	conn, err := dialer.DialContext(ctx, "tcp", cfg.address())
	if err != nil {
		return nil, fmt.Errorf("adbclient: dial %s: %w", cfg.address(), err)
	}
	if err := conn.SetDeadline(probeConnDeadline(ctx, cfg.timeout())); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("adbclient: set the connection deadline: %w", err)
	}
	return conn, nil
}

func tlsHostKey(der []byte, algorithm string) (HostKey, error) {
	if algorithm == LegacyTLSHostKeyAlgorithm {
		return HostKey{Algorithm: algorithm, Fingerprint: CertificateFingerprint(der)}, nil
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return HostKey{}, err
	}
	return HostKey{Algorithm: TLSHostKeyAlgorithm, Fingerprint: CertificateFingerprint(leaf.RawSubjectPublicKeyInfo)}, nil
}

// ProbeTLS negotiates the AOSP Android 11+ wireless debugging handshake
// (CNXN -> server STLS -> client STLS echo) and TLS 1.3 far enough to observe
// the server certificate public key fingerprint, then aborts the handshake. Nothing is
// authenticated and no command runs.
func ProbeTLS(ctx context.Context, addr string, port int) (HostKey, error) {
	return ProbeTLSForPin(ctx, addr, port, TLSHostKeyAlgorithm)
}

// ProbeTLSForPin preserves the operator's choice of pin format across re-probes.
func ProbeTLSForPin(ctx context.Context, addr string, port int, algorithm string) (HostKey, error) {
	cfg := Config{Address: addr, Port: port}
	raw, err := dialEndpoint(ctx, cfg)
	if err != nil {
		return HostKey{}, err
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()

	if err := writePacket(raw, Packet{
		Command: cmdCNXN, Arg0: adbVersionTLS, Arg1: adbMaxData, Payload: []byte("host::hometower\x00"),
	}); err != nil {
		return HostKey{}, fmt.Errorf("adbclient: send CNXN: %w", err)
	}
	upgrade, err := readPacket(raw)
	if err != nil {
		return HostKey{}, fmt.Errorf("adbclient: read the STLS offer: %w", err)
	}
	if upgrade.Command != cmdSTLS {
		return HostKey{}, fmt.Errorf("%w: expected an STLS offer from the device, got %#x", ErrMalformedPacket, upgrade.Command)
	}
	if err := writePacket(raw, Packet{Command: cmdSTLS, Arg0: stlsVersion}); err != nil {
		return HostKey{}, fmt.Errorf("adbclient: send STLS: %w", err)
	}

	var presented HostKey
	var captured bool
	stopErr := errors.New("adbclient: probe finished")
	tlsConfig := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // pinned below and aborted after capturing
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("adbclient: the peer presented no certificate")
			}
			observed, err := tlsHostKey(rawCerts[0], algorithm)
			if err != nil {
				return err
			}
			presented = observed
			captured = true
			return stopErr
		},
	}
	tlsConn := tls.Client(raw, tlsConfig)
	handshakeErr := tlsConn.HandshakeContext(ctx)
	if captured {
		return presented, nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return HostKey{}, fmt.Errorf("adbclient: TLS probe aborted: %w", ctxErr)
	}
	if handshakeErr == nil {
		return HostKey{}, errors.New("adbclient: the peer presented no certificate")
	}
	return HostKey{}, fmt.Errorf("adbclient: TLS probe failed: %w", handshakeErr)
}

// ProbeTCP verifies TCP reachability without sending any ADB or shell
// command and returns the explicit plaintext LAN observation.
func ProbeTCP(ctx context.Context, addr string, port int) (HostKey, error) {
	cfg := Config{Address: addr, Port: port}
	raw, err := dialEndpoint(ctx, cfg)
	if err != nil {
		return HostKey{}, err
	}
	_ = raw.Close()
	return PlaintextHostKey(), nil
}

// DialTLS connects to an Android 11+ wireless debugging endpoint: the AOSP
// CNXN -> STLS -> STLS upgrade, TLS 1.3 with the pinned server certificate
// and the per-device client certificate, then the server's CNXN packet inside
// the tunnel (mutual TLS replaces the AUTH challenge).
func DialTLS(ctx context.Context, cfg Config) (*Conn, error) {
	if cfg.Expected == nil {
		return nil, ErrNoExpectedHostKey
	}
	if cfg.Identity == nil {
		return nil, ErrNoIdentity
	}
	raw, err := dialEndpoint(ctx, cfg)
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			_ = raw.Close()
		}
	}()

	if err := writePacket(raw, Packet{
		Command: cmdCNXN, Arg0: adbVersionTLS, Arg1: adbMaxData, Payload: []byte("host::hometower\x00"),
	}); err != nil {
		return nil, fmt.Errorf("adbclient: send CNXN: %w", err)
	}
	upgrade, err := readPacket(raw)
	if err != nil {
		return nil, fmt.Errorf("adbclient: read the STLS offer: %w", err)
	}
	if upgrade.Command != cmdSTLS {
		return nil, fmt.Errorf("%w: expected an STLS offer from the device, got %#x", ErrMalformedPacket, upgrade.Command)
	}
	if err := writePacket(raw, Packet{Command: cmdSTLS, Arg0: stlsVersion}); err != nil {
		return nil, fmt.Errorf("adbclient: send STLS: %w", err)
	}

	var presented HostKey
	var mismatch *MismatchError
	tlsConfig := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // the SHA-256 pin below is the verification
		// Android may advertise ADB key identifiers as acceptable CAs. Our
		// isolated self-signed certificate has no such issuer. Offer only
		// this device's key after TLS has checked the server pin.
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &cfg.Identity.Certificate, nil
		},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("adbclient: the peer presented no certificate")
			}
			observed, err := tlsHostKey(rawCerts[0], cfg.Expected.Algorithm)
			if err != nil {
				return err
			}
			presented = observed
			if !presented.Equal(*cfg.Expected) {
				mismatch = &MismatchError{Expected: *cfg.Expected, Presented: presented}
				return mismatch
			}
			return nil
		},
	}
	tlsConn := tls.Client(raw, tlsConfig)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		if mismatch != nil {
			return nil, mismatch
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("adbclient: TLS connect aborted: %w", ctxErr)
		}
		return nil, fmt.Errorf("adbclient: TLS connect failed: %w", err)
	}
	conn := &Conn{raw: tlsConn, hostKey: presented, closed: make(chan struct{})}
	// Inside the mTLS tunnel the device opens with its CNXN packet; there is
	// no plaintext-style AUTH challenge after a verified client certificate.
	hello, err := readPacket(tlsConn)
	if err != nil {
		return nil, fmt.Errorf("adbclient: read the device CNXN: %w", err)
	}
	if hello.Command != cmdCNXN {
		return nil, fmt.Errorf("%w: expected CNXN inside the TLS tunnel, got %#x", ErrMalformedPacket, hello.Command)
	}
	if err := tlsConn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	success = true
	return conn, nil
}

// DialTCP connects to a legacy adb-tcp endpoint (:5555), verifies the
// explicit plaintext binding and performs the CNXN/AUTH handshake, signing
// the token with the per-device RSA key and offering its AOSP public key
// when the device does not know it yet.
func DialTCP(ctx context.Context, cfg Config) (*Conn, error) {
	if cfg.Expected == nil {
		return nil, ErrNoExpectedHostKey
	}
	if cfg.Identity == nil {
		return nil, ErrNoIdentity
	}
	plain := PlaintextHostKey()
	if !cfg.Expected.Equal(plain) {
		return nil, &MismatchError{Expected: *cfg.Expected, Presented: plain}
	}
	raw, err := dialEndpoint(ctx, cfg)
	if err != nil {
		return nil, err
	}
	conn := &Conn{raw: raw, hostKey: plain, closed: make(chan struct{})}
	if err := handshake(conn, cfg.Identity); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if err := raw.SetDeadline(time.Time{}); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return conn, nil
}

// handshake sends CNXN and answers the device's AUTH challenge until it
// replies with CNXN. Every step is bounded so a hostile peer cannot keep the
// handshake alive forever.
func handshake(conn *Conn, identity *Identity) error {
	if err := conn.write(Packet{Command: cmdCNXN, Arg0: adbVersion, Arg1: adbMaxData, Payload: []byte("host::hometower\x00")}); err != nil {
		return fmt.Errorf("adbclient: send CNXN: %w", err)
	}
	sentSignature := false
	sentPublicKey := false
	for attempt := 0; attempt < 8; attempt++ {
		pkt, err := readPacket(conn.raw)
		if err != nil {
			return fmt.Errorf("adbclient: ADB handshake failed: %w", err)
		}
		switch pkt.Command {
		case cmdCNXN:
			return nil
		case cmdAUTH:
			if pkt.Arg0 != authToken {
				return fmt.Errorf("%w: unexpected AUTH type %d", ErrAuthRejected, pkt.Arg0)
			}
			if !sentSignature {
				signature, err := identity.SignToken(pkt.Payload)
				if err != nil {
					return err
				}
				if err := conn.write(Packet{Command: cmdAUTH, Arg0: authSignature, Payload: signature}); err != nil {
					return fmt.Errorf("adbclient: send the AUTH signature: %w", err)
				}
				sentSignature = true
				continue
			}
			if !sentPublicKey {
				payload := []byte(identity.PublicKeyLine + "\x00")
				if err := conn.write(Packet{Command: cmdAUTH, Arg0: authRSAPublicKey, Payload: payload}); err != nil {
					return fmt.Errorf("adbclient: send the AUTH public key: %w", err)
				}
				sentPublicKey = true
				continue
			}
			return ErrAuthRejected
		default:
			return fmt.Errorf("%w: unexpected handshake packet %#x", ErrMalformedPacket, pkt.Command)
		}
	}
	return fmt.Errorf("%w: too many handshake rounds", ErrAuthRejected)
}

// RunLimited opens a shell stream, reads WRTE chunks up to maxBytes and
// acknowledges them with OKAY, then closes the stream cleanly. The context
// deadline and cancellation are enforced; Close interrupts it immediately.
func (c *Conn) RunLimited(ctx context.Context, command string, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxOutput
	}
	if strings.ContainsRune(command, '\x00') {
		return nil, fmt.Errorf("adbclient: the command holds a NUL byte")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	localID := c.nextID.Add(1)
	if err := c.write(Packet{
		Command: cmdOPEN,
		Arg0:    localID,
		Arg1:    0,
		Payload: []byte("shell:" + command + "\x00"),
	}); err != nil {
		return nil, c.interrupted(err)
	}

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			c.closeRaw()
		case <-done:
		}
	}()
	defer close(done)

	var out bytes.Buffer
	var remoteID uint32
	opened := false
	for {
		pkt, err := readPacket(c.raw)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil && !c.userStop.Load() {
				return nil, ctxErr
			}
			return nil, c.interrupted(err)
		}
		switch pkt.Command {
		case cmdOKAY:
			if pkt.Arg1 != localID {
				continue
			}
			if !opened {
				remoteID = pkt.Arg0
				opened = true
			}
		case cmdWRTE:
			if pkt.Arg1 != localID {
				continue
			}
			if !opened {
				remoteID = pkt.Arg0
				opened = true
			}
			if out.Len()+len(pkt.Payload) > maxBytes {
				_ = c.write(Packet{Command: cmdCLSE, Arg0: localID, Arg1: remoteID})
				return nil, ErrOutputTooLarge
			}
			_, _ = out.Write(pkt.Payload)
			if err := c.write(Packet{Command: cmdOKAY, Arg0: localID, Arg1: remoteID}); err != nil {
				if ctxErr := ctx.Err(); ctxErr != nil && !c.userStop.Load() {
					return nil, ctxErr
				}
				return nil, c.interrupted(err)
			}
		case cmdCLSE:
			if pkt.Arg1 != localID && opened {
				continue
			}
			if !opened {
				return nil, fmt.Errorf("%w: the device refused the shell stream", ErrMalformedPacket)
			}
			_ = c.write(Packet{Command: cmdCLSE, Arg0: localID, Arg1: remoteID})
			return out.Bytes(), nil
		default:
			continue
		}
	}
}
