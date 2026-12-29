// Package testssh provides an isolated SSH server for the HomeTower tests.
//
// The server binds a loopback address with an ephemeral port, generates its
// host key at runtime and answers exactly the three commands the takeover
// flow needs. It exists so the real SSH path can be exercised end to end
// without touching a real device, a real network or a personal key.
package testssh

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/sshclient"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// Command strings the server understands.
const (
	CommandProbe = "uname -srm"

	// windowsProbeMarker identifies the fixed Windows probe command without
	// importing the package that defines it.
	windowsProbeMarker = "Win32_OperatingSystem"
)

// CommandReadKeys is the fixed POSIX authorized_keys read helper.
var CommandReadKeys = sshclient.POSIXReadAuthorizedKeysCommand

// CommandReadFile is the fixed small registered text file read helper.
var CommandReadFile = sshclient.FileReadCommand

// CAS metadata is embedded in every compare-and-swap write command.
var casMetaPattern = regexp.MustCompile(`# HOMETOWER_AK_CAS_V1 present=([01]) old=([0-9a-f]{64}|-) len=([0-9]+) new=([0-9a-f]{64})`)

type casMeta struct {
	Present bool
	OldSHA  string
	NewSHA  string
	NewLen  int
}

func parseCASMeta(command string) (casMeta, bool) {
	match := casMetaPattern.FindStringSubmatch(command)
	if len(match) != 5 {
		return casMeta{}, false
	}
	length, err := strconv.Atoi(match[3])
	if err != nil {
		return casMeta{}, false
	}
	old := match[2]
	if old == "-" {
		old = ""
	}
	return casMeta{Present: match[1] == "1", OldSHA: old, NewSHA: match[4], NewLen: length}, true
}

// DefaultWindowsPlatform is the built-in answer of the fixed Windows probe.
const DefaultWindowsPlatform = "Windows 10.0.20348 AMD64"

// DefaultWindowsDiskUsage is the built-in answer of the fixed Windows disk
// command: one "DeviceID|FileSystem|Size|FreeSpace" line per fixed disk.
const DefaultWindowsDiskUsage = "C:|NTFS|107374182400|53687091200\r\n" +
	"D:|ReFS|2147483648|1073741824\r\n"

// defaultWindowsServiceOutput renders the built-in answer of the fixed
// Windows service command.
func defaultWindowsServiceOutput(name string) string {
	return "Name=" + name + "\r\n" +
		"State=Running\r\n" +
		"StartMode=Auto\r\n" +
		"DisplayName=Isolated test service\r\n"
}

// CommandWindowsReadKeys and CommandWindowsWriteKeys are the fixed Windows
// OpenSSH commands the real client runs against a Windows target.
var (
	CommandWindowsReadKeys  = sshclient.WindowsReadAuthorizedKeysCommand
	CommandWindowsWriteKeys = sshclient.WindowsAtomicWriteCommand
)

// CommandWriteKeys is the atomic replacement command the real client runs.
//
// The server implements it with the same semantics as the shell pipeline: the
// content lands in a 0600 temporary file next to the target and is renamed
// over it. A truncating write such as "cat > ~/.ssh/authorized_keys" is
// deliberately not supported, so a test fails if the client ever regresses to
// writing the account file in place.
var CommandWriteKeys = sshclient.AtomicWriteCommand

// Options configures a Server.
type Options struct {
	// OpenWrt simulates a Dropbear server with a separate root file.
	OpenWrt bool
	// AuthorizedKeysPath is the file that plays the role of the restricted
	// account's authorized_keys. It lives in a temporary directory.
	AuthorizedKeysPath string
	// Username is the only account the server accepts.
	Username string
	// Password enables password authentication for this isolated test
	// account. It is only ever used by tests and never by production code.
	Password string
	// PasswordViaKeyboardInteractive makes the server accept the password
	// only through keyboard-interactive, the way some PAM configurations do.
	PasswordViaKeyboardInteractive bool
	// KeyboardQuestions and KeyboardEchos override the challenge sent through
	// keyboard-interactive. KeyboardRounds repeats the challenge the given
	// number of times, which simulates a second factor prompt.
	KeyboardQuestions []string
	KeyboardEchos     []bool
	KeyboardRounds    int
	// Platform is what the read-only probe reports.
	Platform string
	// HostKey is the host key to present. A new one is generated when nil.
	HostKey ssh.Signer
	// Timeout bounds a handshake.
	Timeout time.Duration
	// FailWriteBeforeReplace makes the atomic replace fail after the temporary
	// file was written but before it is renamed over the account file. It is
	// how a dropped connection or a full disk is simulated.
	FailWriteBeforeReplace bool
	// StaleReadAfterWrite makes the next read of the account file return the
	// content from before the last replace. It simulates a device that
	// accepted the command but did not apply it, which is exactly what a read
	// back after the rewrite has to catch.
	StaleReadAfterWrite bool
	// FailReadKeys makes every authorized_keys read command fail with a real
	// command error, as opposed to a missing account file.
	FailReadKeys bool
	// ReadKeysStderr overrides the diagnostic printed when FailReadKeys is
	// set. It lets a test simulate unrelated shell warnings mixed with a real
	// read failure.
	ReadKeysStderr string
	// ReadKeysOversized makes the POSIX read helper emit more than the
	// authorized_keys output cap so the truncation refusal can be exercised.
	ReadKeysOversized bool
	// DiskUsageOutput overrides the answer of the fixed read-only inspection
	// command. An empty value uses a small built-in fixture.
	DiskUsageOutput string
	// MacOSDiskUsageOutput overrides the answer of the fixed macOS df command.
	// An empty value uses a small built-in fixture.
	MacOSDiskUsageOutput string
	// WindowsPlatform is what the fixed Windows probe command reports. An
	// empty value uses a small built-in fixture.
	WindowsPlatform string
	// WindowsDiskUsageOutput overrides the answer of the fixed Windows disk
	// command. An empty value uses a small built-in fixture.
	WindowsDiskUsageOutput string
	// ServiceOutputs overrides the answer of the fixed service status command
	// per service identifier.
	ServiceOutputs map[string]string
	// SSHUnsearchable makes the mock .ssh directory behave as an existing but
	// unreadable or unsearchable directory.
	SSHUnsearchable bool
	// ReadKeysBanner is written to standard output before the framed read
	// answer, modelling a login banner or MOTD on an exit-0 command.
	ReadKeysBanner string
	// TruncateWriteStdin drops one byte from the staged content before the
	// compare-and-swap helper verifies its length and digest.
	TruncateWriteStdin bool
}

// Server is an isolated loopback SSH server.
type Server struct {
	denyPTY      bool
	files        *sftp.Handlers
	fileRoot     string
	writeHandler func(ssh.Channel) int
	mu           sync.Mutex
	opts         Options
	addr         string
	listener     net.Listener
	hostSigner   ssh.Signer
	conns        map[net.Conn]struct{}
	closed       bool
	atomicWrites int
	staleContent []byte
	stalePresent bool
	staleRead    bool
	execTotal    int
	logins       int
	execByCmd    map[string]int
	outputs      map[string]string
	delays       map[string]time.Duration
}

// NewHostSigner generates a fresh Ed25519 host key.
func NewHostSigner() (ssh.Signer, error) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("testssh: generate host key: %w", err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		return nil, fmt.Errorf("testssh: host signer: %w", err)
	}
	return signer, nil
}

// New builds a server and binds a loopback listener on an ephemeral port.
func New(opts Options) (*Server, error) {
	if strings.TrimSpace(opts.AuthorizedKeysPath) == "" {
		return nil, errors.New("testssh: an authorized_keys path is required")
	}
	if strings.TrimSpace(opts.Username) == "" {
		return nil, errors.New("testssh: a username is required")
	}
	if opts.Platform == "" {
		opts.Platform = "Linux 6.0.0-test x86_64"
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	signer := opts.HostKey
	if signer == nil {
		generated, err := NewHostSigner()
		if err != nil {
			return nil, err
		}
		signer = generated
	}
	server := &Server{
		opts:       opts,
		hostSigner: signer,
		conns:      map[net.Conn]struct{}{},
		execByCmd:  map[string]int{},
		outputs:    map[string]string{},
		delays:     map[string]time.Duration{},
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("testssh: listen: %w", err)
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

// HostKey returns the public host key currently presented.
func (s *Server) HostKey() ssh.PublicKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hostSigner.PublicKey()
}

// SetHostKey replaces the presented host key. It takes effect on the next
// connection, which is how a man in the middle is simulated.
func (s *Server) SetHostKey(signer ssh.Signer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hostSigner = signer
}

// AuthorizedKeysPath returns the file backing the restricted account.
func (s *Server) AuthorizedKeysPath() string { return s.opts.AuthorizedKeysPath }

// AtomicWrites reports how many times the account file was replaced by an
// atomic rename.
func (s *Server) AtomicWrites() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.atomicWrites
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

// ServiceExecCount returns how many times the fixed service status command
// ran, whatever the service identifier was.
func (s *Server) ServiceExecCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := 0
	for command, count := range s.execByCmd {
		if strings.HasPrefix(command, executor.ServiceCommandPrefix) {
			total += count
		}
	}
	return total
}

// DiskUsageExecCount returns how many times the fixed df command ran.
func (s *Server) DiskUsageExecCount() int { return s.ExecCountFor(executor.DiskUsageCommand) }

// MacOSDiskUsageExecCount returns how many times the fixed macOS df command
// ran. It is deliberately separate from DiskUsageExecCount, so a test can
// prove that a macOS device was never inspected with the Linux command.
func (s *Server) MacOSDiskUsageExecCount() int {
	return s.ExecCountFor(executor.MacOSDiskUsageCommand)
}

// WindowsDiskUsageExecCount returns how many times the fixed Windows disk
// command ran.
func (s *Server) WindowsDiskUsageExecCount() int {
	return s.ExecCountFor(executor.WindowsDiskUsageCommand)
}

// WindowsServiceExecCount returns how many times the fixed Windows service
// command ran, whatever the service identifier was.
func (s *Server) WindowsServiceExecCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := 0
	for command, count := range s.execByCmd {
		if strings.HasPrefix(command, executor.WindowsServiceCommandPrefix) {
			total += count
		}
	}
	return total
}

// WindowsProbeExecCount returns how many times the fixed Windows probe ran.
//
// The probe command itself belongs to the onboarding package, which this
// fixture deliberately does not import; it is recognized by the WMI class it
// queries.
func (s *Server) WindowsProbeExecCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := 0
	for command, count := range s.execByCmd {
		if strings.Contains(command, windowsProbeMarker) {
			total += count
		}
	}
	return total
}

// MacOSServiceExecCount returns how many times the fixed macOS launchctl
// command ran, whatever the service identifier was.
func (s *Server) MacOSServiceExecCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := 0
	for command, count := range s.execByCmd {
		if strings.HasPrefix(command, executor.MacOSServiceCommandPrefix) {
			total += count
		}
	}
	return total
}

// SetOutput overrides the standard output of one exact command.
func (s *Server) SetOutput(command, stdout string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.outputs[strings.TrimSpace(command)] = stdout
}

// SetDelay makes one exact command answer slowly. It is how a running call is
// still in flight when the emergency stop fires.
func (s *Server) SetDelay(command string, delay time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delays[strings.TrimSpace(command)] = delay
}

func (s *Server) recordExec(command string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.execTotal++
	s.execByCmd[command]++
	if class := commandClass(command); class != command {
		s.execByCmd[class]++
	}
}

func (s *Server) delayFor(command string) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if delay, ok := s.delays[command]; ok {
		return delay
	}
	if class := commandClass(command); class != command {
		if delay, ok := s.delays[class]; ok {
			return delay
		}
	}
	return 0
}

func commandClass(command string) string {
	if strings.Contains(command, sshclient.AuthorizedKeysCASMarker) {
		if strings.Contains(command, "powershell") || strings.Contains(command, sshclient.WindowsAtomicWriteCommand) {
			return sshclient.WindowsAtomicWriteCommand
		}
		return sshclient.AtomicWriteCommand
	}
	return command
}

func (s *Server) outputFor(command string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out, ok := s.outputs[command]
	return out, ok
}

func (s *Server) serviceOutputFor(name string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.opts.ServiceOutputs == nil {
		return "", false
	}
	out, ok := s.opts.ServiceOutputs[name]
	return out, ok
}

// SetFailWriteBeforeReplace switches the injected write failure on or off.
func (s *Server) SetFailWriteBeforeReplace(fail bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.opts.FailWriteBeforeReplace = fail
}

// SetFailReadKeys switches the injected authorized_keys read failure on or off.
func (s *Server) SetFailReadKeys(fail bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.opts.FailReadKeys = fail
}

func (s *Server) failReadKeys() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.opts.FailReadKeys
}

func (s *Server) readKeysFailureText() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.opts.ReadKeysStderr != "" {
		return s.opts.ReadKeysStderr
	}
	return "read failed\n"
}

// SetReadKeysStderr changes the diagnostic used when FailReadKeys is set.
func (s *Server) SetReadKeysStderr(text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.opts.ReadKeysStderr = text
}

// SetReadKeysOversized switches the oversized read response on or off.
func (s *Server) SetReadKeysOversized(oversized bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.opts.ReadKeysOversized = oversized
}

// SetStaleReadAfterWrite switches the injected stale read back on or off.
func (s *Server) SetStaleReadAfterWrite(stale bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.opts.StaleReadAfterWrite = stale
	s.staleRead = false
	s.staleContent = nil
	s.stalePresent = false
}

// SetSSHUnsearchable switches the injected inaccessible .ssh dir simulation.
func (s *Server) SetSSHUnsearchable(unsearchable bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.opts.SSHUnsearchable = unsearchable
}

// SetReadKeysBanner sets stdout text written before the framed read answer.
func (s *Server) SetReadKeysBanner(banner string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.opts.ReadKeysBanner = banner
}

// SetTruncateWriteStdin switches the injected truncated stdin simulation.
func (s *Server) SetTruncateWriteStdin(truncate bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.opts.TruncateWriteStdin = truncate
}

func (s *Server) sshUnsearchable() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.opts.SSHUnsearchable
}

func (s *Server) readKeysBanner() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.opts.ReadKeysBanner
}

func (s *Server) truncateWriteStdin() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.opts.TruncateWriteStdin
}

// takeStaleRead returns the content a stale read has to serve, once.
func (s *Server) takeStaleRead() ([]byte, bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.staleRead {
		return nil, false, false
	}
	s.staleRead = false
	content := s.staleContent
	present := s.stalePresent
	s.staleContent = nil
	s.stalePresent = false
	return content, present, true
}

func (s *Server) failWriteBeforeReplace() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.opts.FailWriteBeforeReplace
}

// ReadAuthorizedKeys returns the current content of the account file.
func (s *Server) ReadAuthorizedKeys() ([]byte, error) {
	data, err := os.ReadFile(s.opts.AuthorizedKeysPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("testssh: read authorized keys: %w", err)
	}
	return data, nil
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

// Restart binds the same address again after a Close, which is how a device
// coming back online is simulated.
func (s *Server) Restart() error {
	s.mu.Lock()
	addr := s.addr
	s.closed = false
	s.mu.Unlock()

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("testssh: restart on %s: %w", addr, err)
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

// Logins counts successful SSH handshakes, independent of session count.
func (s *Server) Logins() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.logins
}

func (s *Server) serve(conn net.Conn) {
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		_ = conn.Close()
	}()

	s.mu.Lock()
	signer := s.hostSigner
	s.mu.Unlock()

	var version string
	if s.opts.OpenWrt {
		version = "SSH-2.0-dropbear_2022.82"
	}
	config := &ssh.ServerConfig{
		ServerVersion: version,
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if meta.User() != s.opts.Username {
				return nil, fmt.Errorf("testssh: unknown user %q", meta.User())
			}
			if s.authorized(key) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("testssh: public key rejected")
		},
	}
	if s.opts.Password != "" {
		if !s.opts.PasswordViaKeyboardInteractive {
			config.PasswordCallback = func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
				if meta.User() != s.opts.Username {
					return nil, fmt.Errorf("testssh: unknown user %q", meta.User())
				}
				if subtle.ConstantTimeCompare(password, []byte(s.opts.Password)) == 1 {
					return &ssh.Permissions{}, nil
				}
				return nil, errors.New("testssh: password rejected")
			}
		}
		config.KeyboardInteractiveCallback = func(meta ssh.ConnMetadata, client ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			if meta.User() != s.opts.Username {
				return nil, fmt.Errorf("testssh: unknown user %q", meta.User())
			}
			questions := s.opts.KeyboardQuestions
			if len(questions) == 0 {
				questions = []string{"Password: "}
			}
			echos := s.opts.KeyboardEchos
			if len(echos) == 0 {
				echos = make([]bool, len(questions))
			}
			rounds := s.opts.KeyboardRounds
			if rounds <= 0 {
				rounds = 1
			}
			for round := 0; round < rounds; round++ {
				answers, err := client("", "Password: ", questions, echos)
				if err != nil {
					return nil, err
				}
				if len(answers) != len(questions) || len(answers) == 0 {
					return nil, errors.New("testssh: password rejected")
				}
				for _, answer := range answers {
					if subtle.ConstantTimeCompare([]byte(answer), []byte(s.opts.Password)) != 1 {
						return nil, errors.New("testssh: password rejected")
					}
				}
			}
			return &ssh.Permissions{}, nil
		}
	}
	config.AddHostKey(signer)

	serverConn, chans, reqs, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	defer serverConn.Close()
	s.mu.Lock()
	s.logins++
	s.mu.Unlock()
	go ssh.DiscardRequests(reqs)

	for newChannel := range chans {
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(ssh.UnknownChannelType, "only sessions are supported")
			continue
		}
		channel, requests, err := newChannel.Accept()
		if err != nil {
			return
		}
		go s.handleSession(channel, requests)
	}
}

func (s *Server) authorized(key ssh.PublicKey) bool {
	data, err := os.ReadFile(s.opts.AuthorizedKeysPath)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			continue
		}
		if string(parsed.Marshal()) == string(key.Marshal()) {
			return true
		}
	}
	return false
}

// EnableSFTP creates an isolated, memory-only file tree shared by this test server's sessions.
func (s *Server) EnableSFTP() { s.enableSFTP(false) }

// EnablePrivateSFTP simulates an SSH home with a private umask. The stock
// in-memory server ignores chmod and always reports 0644 for regular files.
func (s *Server) EnablePrivateSFTP() { s.enableSFTP(true) }

func (s *Server) enableSFTP(private bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := sftp.InMemHandler()
	if private {
		h.FileList = privateLister{h.FileList.(sftp.LstatFileLister)}
	}
	for _, dir := range []string{"/home", "/config", "/settings"} {
		if err := h.FileCmd.Filecmd(sftp.NewRequest("Mkdir", dir)); err != nil {
			panic(err)
		}
	}
	s.files = &h
}

func (s *Server) DenyPTY() { s.mu.Lock(); defer s.mu.Unlock(); s.denyPTY = true }

func (s *Server) handleSession(channel ssh.Channel, requests <-chan *ssh.Request) {
	defer channel.Close()
	for request := range requests {
		switch request.Type {
		case "shell":
			_ = request.Reply(true, nil)
			go func() {
				for req := range requests {
					if req.WantReply {
						_ = req.Reply(req.Type == "window-change", nil)
					}
				}
			}()
			_, _ = channel.Write([]byte("HT-TEST> "))
			_, _ = io.Copy(channel, channel)
			return
		case "subsystem":
			s.mu.Lock()
			h := s.files
			s.mu.Unlock()
			if h == nil || parseString(request.Payload) != "sftp" {
				_ = request.Reply(false, nil)
				return
			}
			_ = request.Reply(true, nil)
			server := sftp.NewRequestServer(channel, *h, sftp.WithStartDirectory("/home"))
			defer server.Close()
			_ = server.Serve()
			return
		case "exec":
			command := parseString(request.Payload)
			if request.WantReply {
				_ = request.Reply(true, nil)
			}
			status := s.run(channel, command)
			_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(status)}))
			return
		case "pty-req":
			s.mu.Lock()
			deny := s.denyPTY
			s.mu.Unlock()
			_ = request.Reply(!deny, nil)
		case "env", "window-change":
			if request.WantReply {
				_ = request.Reply(true, nil)
			}
		default:
			if request.WantReply {
				_ = request.Reply(false, nil)
			}
		}
	}
}

// DefaultDiskUsage is the built-in answer of the fixed df command.
const DefaultDiskUsage = "Filesystem     1B-blocks       Used  Available Capacity Mounted on\n" +
	"/dev/root    10737418240  5368709120  5368709120      50% /\n" +
	"/dev/sdb1    21474836480 10737418240 10737418240      50% /var\n" +
	"tmpfs         1073741824   107374182   966367642      10% /run\n"

// defaultServiceOutput renders the built-in answer of the fixed service
// status command.
func defaultServiceOutput(name string) string {
	return "Id=" + name + ".service\n" +
		"ActiveState=active\n" +
		"UnitFileState=enabled\n" +
		"Description=Isolated test unit\n"
}

// DefaultMacOSDiskUsage is the built-in answer of the fixed macOS df command.
//
// The BSD df of macOS has no -B1, so the sizes are printed in 1024 byte
// blocks; the executor converts them to bytes. The capacity column of a zero
// sized mount is a dash, exactly as macOS prints it.
const DefaultMacOSDiskUsage = "Filesystem   1024-blocks      Used Available Capacity Mounted on\n" +
	"/dev/disk3s1s1   976490568  22345678 954144890      3% /\n" +
	"/dev/disk3s5     976490568 123456789 853033779     13% /System/Volumes/Data\n" +
	"devfs                  0         0         0     -   /dev\n"

// defaultLaunchdOutput renders the built-in answer of "launchctl print
// system/<label>". Only the bounded fields the executor reads are meaningful;
// the rest is there because a real launchctl answer carries it too.
func defaultLaunchdOutput(name string) string {
	return "system/" + name + " = {\n" +
		"\tactive count = 1\n" +
		"\tpath = /Library/LaunchDaemons/" + name + ".plist\n" +
		"\ttype = LaunchDaemon\n" +
		"\tstate = running\n" +
		"\tprogram = /usr/local/bin/" + name + "\n" +
		"}\n"
}

// SetWriteHandler enables only an explicitly installed isolated fixture.
func (s *Server) SetWriteHandler(h func(ssh.Channel) int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writeHandler = h
}
func (s *Server) run(channel ssh.Channel, raw string) int {
	command := strings.TrimSpace(raw)
	s.recordExec(command)
	if delay := s.delayFor(command); delay > 0 {
		time.Sleep(delay)
	}
	if meta, ok := parseCASMeta(command); ok {
		if s.opts.OpenWrt != strings.Contains(command, "d=/etc/dropbear;") {
			return 1
		}
		return s.casWriteAuthorizedKeys(channel, meta)
	}
	if command == sshclient.FileWriteCommand {
		s.mu.Lock()
		handler := s.writeHandler
		s.mu.Unlock()
		if handler == nil {
			return 1
		}
		return handler(channel)
	}
	if command == CommandReadFile {
		return s.serveReadFile(channel)
	}
	if out, ok := s.outputFor(command); ok {
		_, _ = io.WriteString(channel, out)
		return 0
	}
	if strings.HasPrefix(command, executor.ServiceCommandPrefix) {
		name := strings.TrimPrefix(command, executor.ServiceCommandPrefix)
		if out, ok := s.serviceOutputFor(name); ok {
			_, _ = io.WriteString(channel, out)
			return 0
		}
		_, _ = io.WriteString(channel, defaultServiceOutput(name))
		return 0
	}
	if strings.HasPrefix(command, executor.MacOSServiceCommandPrefix) {
		name := strings.TrimPrefix(command, executor.MacOSServiceCommandPrefix)
		if out, ok := s.serviceOutputFor(name); ok {
			_, _ = io.WriteString(channel, out)
			return 0
		}
		_, _ = io.WriteString(channel, defaultLaunchdOutput(name))
		return 0
	}
	// The fixed Windows commands of a Windows OpenSSH target.
	if strings.Contains(command, windowsProbeMarker) {
		platform := s.opts.WindowsPlatform
		if platform == "" {
			platform = DefaultWindowsPlatform
		}
		_, _ = io.WriteString(channel, platform+"\n")
		return 0
	}
	if strings.HasPrefix(command, executor.WindowsServiceCommandPrefix) &&
		strings.HasSuffix(command, executor.WindowsServiceCommandSuffix) {
		name := strings.TrimSuffix(
			strings.TrimPrefix(command, executor.WindowsServiceCommandPrefix),
			executor.WindowsServiceCommandSuffix,
		)
		if out, ok := s.serviceOutputFor(name); ok {
			_, _ = io.WriteString(channel, out)
			return 0
		}
		_, _ = io.WriteString(channel, defaultWindowsServiceOutput(name))
		return 0
	}

	switch command {
	case executor.WindowsDiskUsageCommand:
		out := s.opts.WindowsDiskUsageOutput
		if out == "" {
			out = DefaultWindowsDiskUsage
		}
		_, _ = io.WriteString(channel, out)
		return 0
	case CommandWindowsReadKeys:
		return s.serveReadFramed(channel)
	case CommandWindowsWriteKeys:
		return s.replaceAuthorizedKeys(channel)
	case executor.DiskUsageCommand:
		out := s.opts.DiskUsageOutput
		if out == "" {
			out = DefaultDiskUsage
		}
		_, _ = io.WriteString(channel, out)
		return 0
	case executor.MacOSDiskUsageCommand:
		out := s.opts.MacOSDiskUsageOutput
		if out == "" {
			out = DefaultMacOSDiskUsage
		}
		_, _ = io.WriteString(channel, out)
		return 0
	case sshclient.OpenWrtReadKeysCommand:
		if !s.opts.OpenWrt || s.failReadKeys() {
			return 1
		}
		b, err := os.ReadFile(s.opts.AuthorizedKeysPath)
		if os.IsNotExist(err) {
			_, _ = io.WriteString(channel, "HT_AK_ABSENT\n")
			return 0
		}
		if err != nil {
			return 1
		}
		_, _ = fmt.Fprintf(channel, "HT_AK_RAW\n%s\n%s\nHT_AK_END\n", sshclient.AuthorizedKeysSHA256(b), b)
		return 0
	case CommandReadKeys:
		if s.opts.OpenWrt {
			return 1
		}
		return s.serveReadFramed(channel)
	case CommandWriteKeys:
		// Legacy fixed command key: treat it as an unconditional staged
		// replace for direct callers, never as the CAS path.
		return s.replaceAuthorizedKeys(channel)
	case CommandWriteKeys:
		return s.replaceAuthorizedKeys(channel)
	case CommandProbe:
		_, _ = io.WriteString(channel, s.opts.Platform+"\n")
		return 0
	default:
		_, _ = io.WriteString(channel.Stderr(), "unsupported command\n")
		return 127
	}
}

// replaceAuthorizedKeys implements the atomic replace command: the content is
// written to a 0600 temporary file in the same directory and only then renamed
// over the account file. When the injected failure is on, the rename never
// happens and the previous content stays intact.
func (s *Server) replaceAuthorizedKeys(channel ssh.Channel) int {
	content, err := io.ReadAll(channel)
	if err != nil {
		_, _ = io.WriteString(channel.Stderr(), "write failed\n")
		return 1
	}
	dir := filepath.Dir(s.opts.AuthorizedKeysPath)
	tmp, err := os.CreateTemp(dir, ".hometower-ak.*")
	if err != nil {
		_, _ = io.WriteString(channel.Stderr(), "temporary file failed\n")
		return 1
	}
	name := tmp.Name()
	cleanup := func() {
		tmp.Close()
		os.Remove(name)
	}
	if s.failWriteBeforeReplace() {
		cleanup()
		_, _ = io.WriteString(channel.Stderr(), "write failed before the replace\n")
		return 1
	}
	if _, err := tmp.Write(content); err != nil {
		cleanup()
		_, _ = io.WriteString(channel.Stderr(), "write failed\n")
		return 1
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		_, _ = io.WriteString(channel.Stderr(), "chmod failed\n")
		return 1
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		_, _ = io.WriteString(channel.Stderr(), "write failed\n")
		return 1
	}
	previous, _ := os.ReadFile(s.opts.AuthorizedKeysPath)
	if err := os.Rename(name, s.opts.AuthorizedKeysPath); err != nil {
		os.Remove(name)
		_, _ = io.WriteString(channel.Stderr(), "replace failed\n")
		return 1
	}
	s.mu.Lock()
	s.atomicWrites++
	if s.opts.StaleReadAfterWrite {
		s.staleContent = previous
		s.staleRead = true
	}
	s.mu.Unlock()
	return 0
}

func (s *Server) writeFramedKeys(channel ssh.Channel, present bool, data []byte) error {
	out := []byte(s.readKeysBanner())
	if present {
		sum := sha256.Sum256(data)
		out = append(out, []byte(sshclient.AuthorizedKeysFrameBegin+"\nPRESENT\n"+hex.EncodeToString(sum[:])+"\n"+base64.StdEncoding.EncodeToString(data)+"\n"+sshclient.AuthorizedKeysFrameEnd+"\n")...)
	} else {
		out = append(out, []byte(sshclient.AuthorizedKeysFrameBegin+"\nMISSING\n-\n-\n"+sshclient.AuthorizedKeysFrameEnd+"\n")...)
	}
	_, err := channel.Write(out)
	return err
}

// SetFileRoot maps synthetic Linux fixture paths to the controller OS.
func (s *Server) SetFileRoot(dir string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fileRoot = dir
}

func (s *Server) serveReadFile(channel ssh.Channel) int {
	raw, _ := io.ReadAll(io.LimitReader(channel, 4096))
	requested := string(raw)
	if index := strings.IndexByte(requested, '\n'); index >= 0 {
		requested = requested[:index]
	}
	requested = strings.TrimSuffix(requested, "\r")
	filePath, err := sshclient.ValidateRegisteredPath(requested)
	if err != nil {
		_, _ = io.WriteString(channel.Stderr(), "HOMETOWER_FILE_NOT_FOUND\n")
		return 11
	}
	s.mu.Lock()
	root := s.fileRoot
	s.mu.Unlock()
	if root != "" {
		rel := strings.TrimPrefix(filePath, "/fixture/")
		if rel == filePath || !filepath.IsLocal(rel) || strings.ContainsAny(rel, "\\:") {
			return 11
		}
		filePath = filepath.Join(root, rel)
	}
	info, err := os.Lstat(filePath)
	if err != nil {
		_, _ = io.WriteString(channel.Stderr(), "HOMETOWER_FILE_NOT_FOUND\n")
		return 12
	}
	if info.Mode()&os.ModeSymlink != 0 {
		_, _ = io.WriteString(channel.Stderr(), "HOMETOWER_FILE_SYMLINK\n")
		return 13
	}
	if !info.Mode().IsRegular() {
		_, _ = io.WriteString(channel.Stderr(), "HOMETOWER_FILE_NOT_REGULAR\n")
		return 14
	}
	resolved, err := filepath.EvalSymlinks(filePath)
	if err != nil || resolved != filePath {
		_, _ = io.WriteString(channel.Stderr(), "HOMETOWER_FILE_SYMLINK\n")
		return 13
	}
	if info.Size() > int64(sshclient.MaxRegisteredFileBytes) {
		_, _ = io.WriteString(channel.Stderr(), "HOMETOWER_FILE_TOO_LARGE\n")
		return 16
	}
	content, err := os.ReadFile(filePath)
	if err != nil {
		_, _ = io.WriteString(channel.Stderr(), "HOMETOWER_FILE_UNREADABLE\n")
		return 15
	}
	if len(content) > sshclient.MaxRegisteredFileBytes {
		_, _ = io.WriteString(channel.Stderr(), "HOMETOWER_FILE_TOO_LARGE\n")
		return 16
	}
	if err := sshclient.ValidateTextContent(content); err != nil {
		_, _ = io.WriteString(channel.Stderr(), "HOMETOWER_FILE_INVALID_TEXT\n")
		return 17
	}
	sum := sha256.Sum256(content)
	digest := hex.EncodeToString(sum[:])
	frame := "BEGIN_HOMETOWER_FILE_V1\nOK\n" + strconv.Itoa(len(content)) + "\n" + digest + "\n" +
		base64.StdEncoding.EncodeToString(content) + "\nEND_HOMETOWER_FILE_V1\n"
	if _, err := io.WriteString(channel, frame); err != nil {
		return 1
	}
	return 0
}

func (s *Server) serveReadFramed(channel ssh.Channel) int {
	if s.failReadKeys() {
		_, _ = io.WriteString(channel.Stderr(), s.readKeysFailureText())
		return 1
	}
	if s.sshUnsearchable() {
		_, _ = io.WriteString(channel.Stderr(), "hometower: the .ssh directory is not an accessible directory\n")
		return 1
	}
	dir := filepath.Dir(s.opts.AuthorizedKeysPath)
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		_, _ = io.WriteString(channel.Stderr(), "hometower: the .ssh directory is not an accessible directory\n")
		return 1
	}
	if _, err := os.ReadDir(dir); err != nil {
		_, _ = io.WriteString(channel.Stderr(), "hometower: the .ssh directory is not an accessible directory\n")
		return 1
	}
	if stale, present, ok := s.takeStaleRead(); ok {
		_ = s.writeFramedKeys(channel, present, stale)
		return 0
	}
	if s.opts.ReadKeysOversized {
		chunk := strings.Repeat("x", 64*1024)
		for i := 0; i < 12; i++ {
			if _, err := io.WriteString(channel, chunk); err != nil {
				return 1
			}
		}
		return 0
	}
	info, err := os.Lstat(s.opts.AuthorizedKeysPath)
	if errors.Is(err, os.ErrNotExist) {
		_ = s.writeFramedKeys(channel, false, nil)
		return 0
	}
	if err != nil {
		_, _ = io.WriteString(channel.Stderr(), "hometower: cannot stat authorized_keys\n")
		return 1
	}
	if !info.Mode().IsRegular() {
		_, _ = io.WriteString(channel.Stderr(), "hometower: authorized_keys is not a regular file\n")
		return 1
	}
	data, err := os.ReadFile(s.opts.AuthorizedKeysPath)
	if err != nil {
		_, _ = io.WriteString(channel.Stderr(), "hometower: cannot read authorized_keys\n")
		return 1
	}
	if err := s.writeFramedKeys(channel, true, data); err != nil {
		return 1
	}
	return 0
}

func (s *Server) casWriteAuthorizedKeys(channel ssh.Channel, meta casMeta) int {
	if s.sshUnsearchable() {
		_, _ = io.WriteString(channel.Stderr(), "hometower: the .ssh directory is not an accessible directory\n")
		return 1
	}
	dir := filepath.Dir(s.opts.AuthorizedKeysPath)
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		_, _ = io.WriteString(channel.Stderr(), "hometower: the .ssh directory is not an accessible directory\n")
		return 1
	}
	if _, err := os.ReadDir(dir); err != nil {
		_, _ = io.WriteString(channel.Stderr(), "hometower: the .ssh directory is not an accessible directory\n")
		return 1
	}
	// Stage and validate stdin before the final compare-and-swap check, the
	// same order as the shipped POSIX and Windows helpers.
	content, err := io.ReadAll(channel)
	if err != nil {
		_, _ = io.WriteString(channel.Stderr(), "write failed\n")
		return 1
	}
	if s.truncateWriteStdin() && len(content) > 0 {
		content = content[:len(content)-1]
	}
	if len(content) != meta.NewLen {
		_, _ = io.WriteString(channel.Stderr(), "hometower: staged content length mismatch\n")
		return 1
	}
	if sshclient.AuthorizedKeysSHA256(content) != meta.NewSHA {
		_, _ = io.WriteString(channel.Stderr(), "hometower: staged content digest mismatch\n")
		return 1
	}
	var (
		curPresent bool
		cur        []byte
	)
	info, err := os.Lstat(s.opts.AuthorizedKeysPath)
	if err == nil {
		if !info.Mode().IsRegular() {
			_, _ = io.WriteString(channel.Stderr(), sshclient.AuthorizedKeysConflictMarker+": authorized_keys is not a regular file\n")
			return 1
		}
		curPresent = true
		cur, err = os.ReadFile(s.opts.AuthorizedKeysPath)
		if err != nil {
			_, _ = io.WriteString(channel.Stderr(), "hometower: cannot read authorized_keys\n")
			return 1
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		_, _ = io.WriteString(channel.Stderr(), "hometower: cannot stat authorized_keys\n")
		return 1
	}
	if meta.Present {
		if !curPresent || sshclient.AuthorizedKeysSHA256(cur) != meta.OldSHA {
			_, _ = io.WriteString(channel.Stderr(), sshclient.AuthorizedKeysConflictMarker+": authorized_keys changed concurrently\n")
			return 1
		}
	} else if curPresent {
		_, _ = io.WriteString(channel.Stderr(), sshclient.AuthorizedKeysConflictMarker+": authorized_keys appeared concurrently\n")
		return 1
	}
	if s.failWriteBeforeReplace() {
		_, _ = io.WriteString(channel.Stderr(), "write failed before the replace\n")
		return 1
	}
	return s.atomicReplaceContent(channel, content)
}

func (s *Server) atomicReplaceContent(channel ssh.Channel, content []byte) int {
	dir := filepath.Dir(s.opts.AuthorizedKeysPath)
	tmp, err := os.CreateTemp(dir, ".hometower-ak.*")
	if err != nil {
		_, _ = io.WriteString(channel.Stderr(), "temporary file failed\n")
		return 1
	}
	name := tmp.Name()
	cleanup := func() {
		tmp.Close()
		os.Remove(name)
	}
	if _, err := tmp.Write(content); err != nil {
		cleanup()
		_, _ = io.WriteString(channel.Stderr(), "write failed\n")
		return 1
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		_, _ = io.WriteString(channel.Stderr(), "chmod failed\n")
		return 1
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		_, _ = io.WriteString(channel.Stderr(), "write failed\n")
		return 1
	}
	previous, prevErr := os.ReadFile(s.opts.AuthorizedKeysPath)
	previousPresent := prevErr == nil
	if err := os.Rename(name, s.opts.AuthorizedKeysPath); err != nil {
		os.Remove(name)
		_, _ = io.WriteString(channel.Stderr(), "replace failed\n")
		return 1
	}
	s.mu.Lock()
	s.atomicWrites++
	if s.opts.StaleReadAfterWrite {
		s.staleContent = previous
		s.stalePresent = previousPresent
		s.staleRead = true
	}
	s.mu.Unlock()
	return 0
}

func parseString(payload []byte) string {
	if len(payload) < 4 {
		return ""
	}
	length := int(payload[0])<<24 | int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	if length < 0 || 4+length > len(payload) {
		return ""
	}
	return string(payload[4 : 4+length])
}
