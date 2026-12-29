// Package testadb provides an isolated loopback ADB server for the HomeTower
// tests.
//
// The server binds a loopback address with an ephemeral port and speaks both
// Android 11+ wireless debugging (STLS + TLS 1.3 with a client certificate
// check) and legacy adb-tcp (CNXN/AUTH with RSA signature verification and
// optional auto-trust of the offered AOSP public key). It answers exactly the
// fixed read-only Android commands. It exists so the real ADB path can be
// exercised end to end without touching a real device, a real network or the
// system adb daemon.
package testadb

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lba0zi/hometower/internal/executor"
)

const (
	cmdCNXN uint32 = 0x4e584e43
	cmdAUTH uint32 = 0x48545541
	cmdOPEN uint32 = 0x4e45504f
	cmdOKAY uint32 = 0x59414b4f
	cmdCLSE uint32 = 0x45534c43
	cmdWRTE uint32 = 0x45545257
	cmdSTLS uint32 = 0x534c5453

	adbVersion  uint32 = 0x01000000
	adbMaxData  uint32 = 256 * 1024
	stlsVersion uint32 = 0x01000000

	authToken        uint32 = 1
	authSignature    uint32 = 2
	authRSAPublicKey uint32 = 3

	adbHeaderLen     = 24
	maxPacketPayload = 1024 * 1024
	chunkSize        = 4096
)

// DefaultAndroidDiskUsage is the built-in answer of the fixed Android df -k
// command: Toybox prints 1024 byte blocks.
const DefaultAndroidDiskUsage = "Filesystem     1K-blocks    Used Available Use% Mounted on\n" +
	"/dev/block/dm-6  104857600 52428800  52428800  50% /data\n" +
	"/dev/block/dm-4    1048576   104858    943718  10% /storage/emulated\n" +
	"/dev/block/dm-2    2097152  1048576   1048576  50% /\n"

func defaultAndroidServiceOutput(name string) string {
	return "ACTIVITY MANAGER SERVICES (dumpsys activity services)\n" +
		"\n  * ServiceRecord{8f6e1a3 u0 " + name + "/.Service}\n" +
		"    intent={cmp=" + name + "/.Service}\n" +
		"    packageName=" + name + "\n" +
		"    processName=" + name + "\n" +
		"    app=ProcessRecord{2b1c4d5 4321:" + name + "/u0a123}\n" +
		"    isForeground=true\n"
}

// Options configures a Server.
type Options struct {
	// TLS selects adb-tls (STLS + TLS 1.3 + client certificate check)
	// instead of legacy adb-tcp.
	TLS bool
	// AndroidRelease and AndroidModel are what the fixed probe reports.
	AndroidRelease string
	AndroidModel   string
	// DiskUsageOutput overrides the answer of the fixed df -k command.
	DiskUsageOutput string
	// ServiceOutputs overrides the answer of the fixed dumpsys command per
	// service identifier.
	ServiceOutputs map[string]string
	// AutoTrust accepts the first unknown AOSP public key offered through
	// AUTH_RSAPUBLICKEY, standing in for the on-screen "Allow USB debugging"
	// prompt. Without it an unknown key is refused.
	AutoTrust bool
	// Timeout bounds a handshake.
	Timeout time.Duration
}

// Server is an isolated loopback ADB server.
type Server struct {
	mu               sync.Mutex
	opts             Options
	addr             string
	listener         net.Listener
	conns            map[net.Conn]struct{}
	closed           bool
	execTotal        int
	execByCmd        map[string]int
	outputs          map[string]string
	delays           map[string]time.Duration
	authTokens       int
	authSignatures   int
	publicKeyOffers  int
	streamID         uint32
	serverCert       tls.Certificate
	trustedClientKey *rsa.PublicKey
	trustedKeys      map[string]*rsa.PublicKey
}

// New builds a server and binds a loopback listener on an ephemeral port.
func New(opts Options) (*Server, error) {
	if opts.AndroidRelease == "" {
		opts.AndroidRelease = "14"
	}
	if opts.AndroidModel == "" {
		opts.AndroidModel = "Pixel"
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	server := &Server{
		opts:        opts,
		conns:       map[net.Conn]struct{}{},
		execByCmd:   map[string]int{},
		outputs:     map[string]string{},
		delays:      map[string]time.Duration{},
		trustedKeys: map[string]*rsa.PublicKey{},
	}
	if opts.TLS {
		certificate, err := newServerCertificate()
		if err != nil {
			return nil, err
		}
		server.serverCert = certificate
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("testadb: listen: %w", err)
	}
	server.listener = listener
	server.addr = listener.Addr().String()
	go server.acceptLoop(listener)
	return server, nil
}

// Addr returns the bound address.
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addr
}

// Host returns the loopback host and the port.
func (s *Server) Host() (string, int) {
	s.mu.Lock()
	addr := s.addr
	s.mu.Unlock()
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return "127.0.0.1", 0
	}
	port, _ := strconv.Atoi(portText)
	return host, port
}

// ServerFingerprint returns the SHA-256 fingerprint of the currently
// presented TLS server public key.
func (s *Server) ServerFingerprint() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.serverCert.Certificate) == 0 {
		return ""
	}
	sum := sha256.Sum256(s.serverCert.Leaf.RawSubjectPublicKeyInfo)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// CertificateFingerprint returns the legacy, entire-certificate fingerprint.
func (s *Server) CertificateFingerprint() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	sum := sha256.Sum256(s.serverCert.Certificate[0])
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// RenewCertificate models adbd reissuing a leaf with the same key.
func (s *Server) RenewCertificate() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cert, err := issueCertificate(s.serverCert.PrivateKey.(*rsa.PrivateKey))
	if err == nil {
		s.serverCert = cert
	}
	return err
}

// RotateCertificate replaces the presented TLS server public key. It takes
// effect on the next connection, which is how a changed endpoint identity is
// simulated.
func (s *Server) RotateCertificate() error {
	certificate, err := newServerCertificate()
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.serverCert = certificate
	s.mu.Unlock()
	return nil
}

// TrustClientKey pins the RSA key (in AOSP public key line form) of the only
// client certificate the TLS side accepts.
func (s *Server) TrustClientKey(line string) error {
	pub, err := parseAOSPLine(line)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.trustedClientKey = pub
	s.mu.Unlock()
	return nil
}

// TrustPublicKeyLine adds one trusted AOSP public key for adb-tcp AUTH.
func (s *Server) TrustPublicKeyLine(line string) error {
	pub, err := parseAOSPLine(line)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.trustedKeys[keyID(pub)] = pub
	s.mu.Unlock()
	return nil
}

// ExecCount returns how many commands the server executed in total.
func (s *Server) ExecCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.execTotal
}

// ExecCountFor returns how many times one exact command was executed.
func (s *Server) ExecCountFor(command string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.execByCmd[strings.TrimSpace(command)]
}

// DiskUsageExecCount returns how many times the fixed Android df command ran.
func (s *Server) DiskUsageExecCount() int {
	return s.ExecCountFor(executor.AndroidDiskUsageCommand)
}

// ServiceExecCount returns how many times the fixed dumpsys command ran.
func (s *Server) ServiceExecCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := 0
	for command, count := range s.execByCmd {
		if strings.HasPrefix(command, executor.AndroidServiceCommandPrefix) {
			total += count
		}
	}
	return total
}

// ProbeExecCount returns how many times the fixed Android probe ran.
func (s *Server) ProbeExecCount() int {
	return s.ExecCountFor(executor.AndroidProbeCommand)
}

// AuthTokenCount returns how many AUTH token challenges were sent.
func (s *Server) AuthTokenCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authTokens
}

// AuthSignatureCount returns how many AUTH signatures were received.
func (s *Server) AuthSignatureCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authSignatures
}

// PublicKeyOfferCount returns how many AUTH_RSAPUBLICKEY packets were
// received.
func (s *Server) PublicKeyOfferCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.publicKeyOffers
}

// SetOutput overrides the standard output of one exact command.
func (s *Server) SetOutput(command, stdout string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.outputs[strings.TrimSpace(command)] = stdout
}

// SetDelay makes one exact command answer slowly.
func (s *Server) SetDelay(command string, delay time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delays[strings.TrimSpace(command)] = delay
}

// Close stops the server and drops every open connection.
func (s *Server) Close() {
	s.mu.Lock()
	listener := s.listener
	s.listener = nil
	s.closed = true
	conns := make([]net.Conn, 0, len(s.conns))
	for conn := range s.conns {
		conns = append(conns, conn)
	}
	s.conns = map[net.Conn]struct{}{}
	s.mu.Unlock()

	if listener != nil {
		_ = listener.Close()
	}
	for _, conn := range conns {
		_ = conn.Close()
	}
}

// Restart binds the same address again after a Close.
func (s *Server) Restart() error {
	s.mu.Lock()
	addr := s.addr
	s.closed = false
	s.mu.Unlock()

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("testadb: restart on %s: %w", addr, err)
	}
	s.mu.Lock()
	s.listener = listener
	s.mu.Unlock()
	go s.acceptLoop(listener)
	return nil
}

func (s *Server) acceptLoop(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		go s.serve(conn)
	}
}

func (s *Server) serve(conn net.Conn) {
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		_ = conn.Close()
	}()

	var secure net.Conn
	var ok bool
	if s.opts.TLS {
		secure, ok = s.acceptTLS(conn)
	} else {
		secure, ok = s.acceptTCPAuth(conn)
	}
	if !ok {
		return
	}
	s.serveStreams(secure)
}

// acceptTLS performs the AOSP wireless debugging handshake: the client sends
// CNXN, the server offers STLS, the client echoes STLS, both upgrade to TLS
// 1.3 with a client certificate check, and the server sends its CNXN inside
// the tunnel.
func (s *Server) acceptTLS(conn net.Conn) (net.Conn, bool) {
	hello, err := readAPacket(conn)
	if err != nil || hello.command != cmdCNXN {
		return nil, false
	}
	if err := writeAPacket(conn, apacket{command: cmdSTLS, arg0: stlsVersion}); err != nil {
		return nil, false
	}
	ack, err := readAPacket(conn)
	if err != nil || ack.command != cmdSTLS {
		return nil, false
	}

	s.mu.Lock()
	certificate := s.serverCert
	trustedClient := s.trustedClientKey
	s.mu.Unlock()

	// Advertise a nonmatching CA hint like Android. Trust is by key.
	issuers := x509.NewCertPool()
	issuers.AddCert(certificate.Leaf)
	config := &tls.Config{
		ClientCAs:    issuers,
		Certificates: []tls.Certificate{certificate},
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAnyClientCert,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("testadb: a client certificate is required")
			}
			leaf, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			if err := leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature); err != nil {
				return errors.New("testadb: the client certificate is not validly self signed")
			}
			pub, ok := leaf.PublicKey.(*rsa.PublicKey)
			if !ok {
				return errors.New("testadb: the client certificate does not carry an RSA key")
			}
			if trustedClient != nil && (pub.N.Cmp(trustedClient.N) != 0 || pub.E != trustedClient.E) {
				return errors.New("testadb: the client key is not trusted")
			}
			return nil
		},
	}
	tlsConn := tls.Server(conn, config)
	if err := tlsConn.Handshake(); err != nil {
		return nil, false
	}
	if err := s.writeCNXN(tlsConn); err != nil {
		return nil, false
	}
	return tlsConn, true
}

// acceptTCPAuth performs the legacy adb-tcp CNXN/AUTH exchange.
func (s *Server) acceptTCPAuth(conn net.Conn) (net.Conn, bool) {
	first, err := readAPacket(conn)
	if err != nil || first.command != cmdCNXN {
		return nil, false
	}
	for round := 0; round < 8; round++ {
		token := make([]byte, 20)
		if _, err := rand.Read(token); err != nil {
			return nil, false
		}
		s.mu.Lock()
		s.authTokens++
		s.mu.Unlock()
		if err := writeAPacket(conn, apacket{command: cmdAUTH, arg0: authToken, payload: token}); err != nil {
			return nil, false
		}
		reply, err := readAPacket(conn)
		if err != nil || reply.command != cmdAUTH {
			return nil, false
		}
		switch reply.arg0 {
		case authSignature:
			s.mu.Lock()
			s.authSignatures++
			s.mu.Unlock()
			if s.verifySignature(token, reply.payload) {
				if err := s.writeCNXN(conn); err != nil {
					return nil, false
				}
				return conn, true
			}
		case authRSAPublicKey:
			s.mu.Lock()
			s.publicKeyOffers++
			autoTrust := s.opts.AutoTrust
			s.mu.Unlock()
			line := strings.TrimRight(string(reply.payload), "\x00")
			pub, err := parseAOSPLine(line)
			if err != nil {
				return nil, false
			}
			if autoTrust {
				s.mu.Lock()
				s.trustedKeys[keyID(pub)] = pub
				s.mu.Unlock()
				if err := s.writeCNXN(conn); err != nil {
					return nil, false
				}
				return conn, true
			}
			// Refuse an unknown key: one more AUTH challenge makes the
			// client report ErrAuthRejected instead of waiting forever.
			s.mu.Lock()
			s.authTokens++
			s.mu.Unlock()
			_ = writeAPacket(conn, apacket{command: cmdAUTH, arg0: authToken, payload: token})
			return nil, false
		default:
			return nil, false
		}
	}
	return nil, false
}

func (s *Server) writeCNXN(conn net.Conn) error {
	banner := "device::ro.product.model=" + s.opts.AndroidModel +
		";ro.build.version.release=" + s.opts.AndroidRelease + "\x00"
	return writeAPacket(conn, apacket{
		command: cmdCNXN, arg0: adbVersion, arg1: adbMaxData, payload: []byte(banner),
	})
}

func (s *Server) verifySignature(token, signature []byte) bool {
	s.mu.Lock()
	keys := make([]*rsa.PublicKey, 0, len(s.trustedKeys))
	for _, key := range s.trustedKeys {
		keys = append(keys, key)
	}
	s.mu.Unlock()
	digest := token
	if len(digest) != sha1.Size {
		return false
	}
	for _, key := range keys {
		if rsa.VerifyPKCS1v15(key, crypto.SHA1, digest, signature) == nil {
			return true
		}
	}
	return false
}

func (s *Server) serveStreams(conn net.Conn) {
	for {
		pkt, err := readAPacket(conn)
		if err != nil {
			return
		}
		switch pkt.command {
		case cmdOPEN:
			if len(pkt.payload) == 0 {
				continue
			}
			destination := strings.TrimRight(string(pkt.payload), "\x00")
			if !strings.HasPrefix(destination, "shell:") {
				_ = writeAPacket(conn, apacket{command: cmdCLSE})
				continue
			}
			command := strings.TrimSpace(strings.TrimPrefix(destination, "shell:"))
			remoteID := s.nextRemoteID()
			if err := writeAPacket(conn, apacket{command: cmdOKAY, arg0: remoteID, arg1: pkt.arg0}); err != nil {
				return
			}
			output := s.runCommand(command)
			for offset := 0; offset < len(output); offset += chunkSize {
				end := offset + chunkSize
				if end > len(output) {
					end = len(output)
				}
				if err := writeAPacket(conn, apacket{
					command: cmdWRTE, arg0: remoteID, arg1: pkt.arg0,
					payload: []byte(output[offset:end]),
				}); err != nil {
					return
				}
			}
			if err := writeAPacket(conn, apacket{command: cmdCLSE, arg0: remoteID, arg1: pkt.arg0}); err != nil {
				return
			}
		default:
			// Client OKAY acknowledgements and CLSE are accepted and ignored.
		}
	}
}

func (s *Server) nextRemoteID() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.streamID++
	return s.streamID
}

func (s *Server) runCommand(command string) string {
	s.mu.Lock()
	s.execTotal++
	s.execByCmd[command]++
	delay := s.delays[command]
	s.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	if out, ok := s.outputFor(command); ok {
		return out
	}
	switch command {
	case executor.AndroidProbeCommand:
		return s.opts.AndroidRelease + "\n" + s.opts.AndroidModel + "\n"
	case executor.AndroidDiskUsageCommand:
		if s.opts.DiskUsageOutput != "" {
			return s.opts.DiskUsageOutput
		}
		return DefaultAndroidDiskUsage
	}
	if strings.HasPrefix(command, executor.AndroidServiceCommandPrefix) {
		name := strings.TrimPrefix(command, executor.AndroidServiceCommandPrefix)
		s.mu.Lock()
		outputs := s.opts.ServiceOutputs
		s.mu.Unlock()
		if outputs != nil {
			if out, ok := outputs[name]; ok {
				return out
			}
		}
		return defaultAndroidServiceOutput(name)
	}
	return ""
}

func (s *Server) outputFor(command string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out, ok := s.outputs[command]
	return out, ok
}

// --------------------------------------------------------------------------
// wire framing (independent from the client implementation on purpose)
// --------------------------------------------------------------------------

type apacket struct {
	command uint32
	arg0    uint32
	arg1    uint32
	payload []byte
}

func checksum(payload []byte) uint32 {
	var sum uint32
	for _, b := range payload {
		sum += uint32(b)
	}
	return sum
}

func writeAPacket(w io.Writer, p apacket) error {
	if len(p.payload) > maxPacketPayload {
		return errors.New("testadb: payload too large")
	}
	var header [adbHeaderLen]byte
	binary.LittleEndian.PutUint32(header[0:4], p.command)
	binary.LittleEndian.PutUint32(header[4:8], p.arg0)
	binary.LittleEndian.PutUint32(header[8:12], p.arg1)
	binary.LittleEndian.PutUint32(header[12:16], uint32(len(p.payload)))
	binary.LittleEndian.PutUint32(header[16:20], checksum(p.payload))
	binary.LittleEndian.PutUint32(header[20:24], p.command^0xffffffff)
	buf := make([]byte, 0, adbHeaderLen+len(p.payload))
	buf = append(buf, header[:]...)
	buf = append(buf, p.payload...)
	for len(buf) > 0 {
		n, err := w.Write(buf)
		if err != nil {
			return err
		}
		buf = buf[n:]
	}
	return nil
}

func readAPacket(r io.Reader) (apacket, error) {
	var header [adbHeaderLen]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return apacket{}, err
	}
	command := binary.LittleEndian.Uint32(header[0:4])
	arg0 := binary.LittleEndian.Uint32(header[4:8])
	arg1 := binary.LittleEndian.Uint32(header[8:12])
	length := binary.LittleEndian.Uint32(header[12:16])
	wireChecksum := binary.LittleEndian.Uint32(header[16:20])
	magic := binary.LittleEndian.Uint32(header[20:24])
	if magic != command^0xffffffff {
		return apacket{}, errors.New("testadb: bad packet magic")
	}
	if length > maxPacketPayload {
		return apacket{}, errors.New("testadb: packet payload too large")
	}
	payload := make([]byte, int(length))
	if length > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return apacket{}, err
		}
		if wireChecksum != 0 && wireChecksum != checksum(payload) {
			return apacket{}, errors.New("testadb: bad packet checksum")
		}
	}
	return apacket{command: command, arg0: arg0, arg1: arg1, payload: payload}, nil
}

// --------------------------------------------------------------------------
// AOSP public key parsing and server certificate
// --------------------------------------------------------------------------

func parseAOSPLine(line string) (*rsa.PublicKey, error) {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) == 0 {
		return nil, errors.New("testadb: empty ADB public key")
	}
	blob, err := base64.StdEncoding.DecodeString(fields[0])
	if err != nil {
		return nil, fmt.Errorf("testadb: decode the ADB public key: %w", err)
	}
	if len(blob) != 524 {
		return nil, fmt.Errorf("testadb: expected a 524 byte AOSP public key, got %d", len(blob))
	}
	if words := binary.LittleEndian.Uint32(blob[0:4]); words != 64 {
		return nil, fmt.Errorf("testadb: unexpected modulus size %d", words)
	}
	modulusLE := blob[8 : 8+256]
	modulusBE := make([]byte, len(modulusLE))
	for i := range modulusLE {
		modulusBE[len(modulusLE)-1-i] = modulusLE[i]
	}
	exponent := binary.LittleEndian.Uint32(blob[8+512 : 524])
	if exponent == 0 {
		return nil, errors.New("testadb: zero RSA exponent")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(modulusBE), E: int(exponent)}, nil
}

func keyID(pub *rsa.PublicKey) string {
	return pub.N.Text(16) + ":" + strconv.Itoa(pub.E)
}

func newServerCertificate() (tls.Certificate, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("testadb: generate the server key: %w", err)
	}
	return issueCertificate(key)
}

func issueCertificate(key *rsa.PrivateKey) (tls.Certificate, error) {
	serialBytes := make([]byte, 16)
	if _, err := rand.Read(serialBytes); err != nil {
		return tls.Certificate{}, fmt.Errorf("testadb: generate the serial: %w", err)
	}
	serial := new(big.Int).SetBytes(serialBytes)
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "hometower-test-adb"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("testadb: create the server certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("testadb: parse the server certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}
