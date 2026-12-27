package sshclient_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/sshclient"
	"github.com/lba0zi/hometower/internal/testssh"
	"golang.org/x/crypto/ssh"
)

func TestWindowsKeyHelpersEnforceStopAndCheckACLResults(t *testing.T) {
	for _, command := range []string{sshclient.WindowsReadAuthorizedKeysCommand, sshclient.WindowsAtomicWriteCommand} {
		if !strings.Contains(command, "$ErrorActionPreference = 'Stop'") {
			t.Fatalf("Windows helper must stop on every error: %q", command)
		}
	}
	read := sshclient.WindowsReadAuthorizedKeysCommand
	for _, needle := range []string{"Test-Path -LiteralPath $p", "'MISSING'", sshclient.AuthorizedKeysFrameBegin, "$ErrorActionPreference = 'Stop'"} {
		if !strings.Contains(read, needle) {
			t.Fatalf("Windows read helper must emit an explicit framed missing status, missing %q: %q", needle, read)
		}
	}
	write := sshclient.WindowsAtomicWriteCommand
	for _, needle := range []string{"icacls", "$LASTEXITCODE", "throw", "Move-Item"} {
		if !strings.Contains(write, needle) {
			t.Fatalf("Windows write helper must check ACL results and fail closed, missing %q: %q", needle, write)
		}
	}
}

func TestReadAuthorizedKeysMissingFileUsesExplicitSentinel(t *testing.T) {
	device := newSigner(t)
	seed := string(ssh.MarshalAuthorizedKey(device.PublicKey())) + " hometower-device-dev-1\n"
	server, host, port := startServer(t, seed)
	conn := dialForKeys(t, server, host, port, device)
	if err := os.Remove(server.AuthorizedKeysPath()); err != nil {
		t.Fatalf("remove keys: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := conn.ReadAuthorizedKeys(ctx); !errors.Is(err, sshclient.ErrAuthorizedKeysNotFound) {
		t.Fatalf("expected ErrAuthorizedKeysNotFound, got %v", err)
	}
}

func TestReadAuthorizedKeysMixedDiagnosticFailsClosed(t *testing.T) {
	device := newSigner(t)
	initial := string(ssh.MarshalAuthorizedKey(device.PublicKey())) + " hometower-device-dev-1\n" +
		"ssh-ed25519 AAAAkept someone-else\n"
	server, host, port := startServer(t, initial)
	conn := dialForKeys(t, server, host, port, device)

	server.SetFailReadKeys(true)
	server.SetReadKeysStderr("profile: /etc/foo: No such file or directory\ncat: permission denied\n")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := conn.ReadAuthorizedKeys(ctx)
	if err == nil {
		t.Fatal("a mixed diagnostic read failure must fail closed")
	}
	if errors.Is(err, sshclient.ErrAuthorizedKeysNotFound) {
		t.Fatal("arbitrary no-such-file text must never be classified as a missing account file")
	}
	stored, readErr := server.ReadAuthorizedKeys()
	if readErr != nil || string(stored) != initial {
		t.Fatalf("the existing account file must stay untouched: %q %v", stored, readErr)
	}
}

func TestReadAuthorizedKeysOversizedFailsWithTruncationError(t *testing.T) {
	device := newSigner(t)
	seed := string(ssh.MarshalAuthorizedKey(device.PublicKey())) + " hometower-device-dev-1\n"
	server, host, port := startServer(t, seed)
	conn := dialForKeys(t, server, host, port, device)
	server.SetReadKeysOversized(true)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := conn.ReadAuthorizedKeys(ctx)
	if !errors.Is(err, sshclient.ErrOutputTooLarge) {
		t.Fatalf("an oversized read must return ErrOutputTooLarge, got %v", err)
	}
	if len(out) != 0 {
		t.Fatalf("no truncated content may be returned, got %d bytes", len(out))
	}
}

func startKeyboardServer(t *testing.T, password string, opts testssh.Options) (*testssh.Server, string, int) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "authorized_keys")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatalf("seed keys: %v", err)
	}
	opts.AuthorizedKeysPath = path
	opts.Username = "hometower"
	opts.Password = password
	opts.PasswordViaKeyboardInteractive = true
	srv, err := testssh.New(opts)
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	t.Cleanup(srv.Close)
	host, port := srv.Host()
	return srv, host, port
}

func dialPassword(t *testing.T, srv *testssh.Server, host string, port int, password string) error {
	t.Helper()
	expected := sshclient.HostKeyOf(srv.HostKey())
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := sshclient.Dial(ctx, sshclient.Config{
		Address: host, Port: port, Username: "hometower",
		Password: []byte(password), Expected: &expected, Timeout: 2 * time.Second,
	})
	if err == nil {
		_ = conn.Close()
	}
	return err
}

func TestKeyboardInteractiveRejectsEchoedMultiQuestionAndRepeatedPrompts(t *testing.T) {
	const password = "OneTime-Pass-42"

	srv, host, port := startKeyboardServer(t, password, testssh.Options{})
	if err := dialPassword(t, srv, host, port, password); err != nil {
		t.Fatalf("the single non-echo password prompt must succeed: %v", err)
	}

	echoed, host, port := startKeyboardServer(t, password, testssh.Options{
		KeyboardQuestions: []string{"Password: "}, KeyboardEchos: []bool{true},
	})
	if err := dialPassword(t, echoed, host, port, password); !errors.Is(err, sshclient.ErrPasswordUnavailable) {
		t.Fatal("an echoed password prompt must be refused")
	}

	multi, host, port := startKeyboardServer(t, password, testssh.Options{
		KeyboardQuestions: []string{"Password: ", "OTP: "}, KeyboardEchos: []bool{false, false},
	})
	if err := dialPassword(t, multi, host, port, password); !errors.Is(err, sshclient.ErrPasswordUnavailable) {
		t.Fatal("a multi-question prompt must be refused")
	}

	repeated, host, port := startKeyboardServer(t, password, testssh.Options{KeyboardRounds: 2})
	if err := dialPassword(t, repeated, host, port, password); !errors.Is(err, sshclient.ErrPasswordUnavailable) {
		t.Fatal("a repeated second-factor prompt must be refused")
	}
}

func TestKeyboardInteractiveOnlyAnswersPasswordPrompts(t *testing.T) {
	const password = "OneTime-Pass-42"

	passwordPrompt, host, port := startKeyboardServer(t, password, testssh.Options{
		KeyboardQuestions: []string{"Password: "}, KeyboardEchos: []bool{false},
	})
	if err := dialPassword(t, passwordPrompt, host, port, password); err != nil {
		t.Fatalf("a single non-echo Password prompt must be accepted: %v", err)
	}

	for _, question := range []string{"Verification code: ", "OTP: ", "One-time password token: ", "Authenticator code: ", "2FA code: "} {
		rejected, host, port := startKeyboardServer(t, password, testssh.Options{
			KeyboardQuestions: []string{question}, KeyboardEchos: []bool{false},
		})
		if err := dialPassword(t, rejected, host, port, password); err == nil {
			t.Fatalf("the non-password prompt %q must be refused without sending the password", question)
		}
	}
}

func TestRound3KeyboardInteractiveStrictPasswordPromptAllowlist(t *testing.T) {
	const password = "One-Time-Pass-42"
	allowed := []string{
		"Password:", "Password: ", "Enter password:", "ssh password:",
		"Login password:", "System password:", "User password:",
		"Passphrase:", "Enter passphrase:",
		"alice's password:", "alice@host.example's password:",
		"ALICE@HOST.EXAMPLE'S PASSWORD :",
	}
	for _, prompt := range allowed {
		srv, host, port := startKeyboardServer(t, password, testssh.Options{
			KeyboardQuestions: []string{prompt}, KeyboardEchos: []bool{false},
		})
		if err := dialPassword(t, srv, host, port, password); err != nil {
			t.Fatalf("allowed password prompt %q must be accepted: %v", prompt, err)
		}
	}
	refused := []string{
		"One-time password:", "New password:", "Retype new password:",
		"Password or PIN:", "Verification code:", "OTP:",
		"One-time password token:", "Authenticator code:", "2FA code:",
		"Password token:", "Enter your password:", "Passphrase again:",
	}
	for _, prompt := range refused {
		srv, host, port := startKeyboardServer(t, password, testssh.Options{
			KeyboardQuestions: []string{prompt}, KeyboardEchos: []bool{false},
		})
		if err := dialPassword(t, srv, host, port, password); err == nil {
			t.Fatalf("non-password prompt %q must be refused without sending the password", prompt)
		}
	}
}

func TestSilentChannelOpenRespectsContextTimeout(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}
	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(hostSigner)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				serverConn, chans, reqs, err := ssh.NewServerConn(conn, config)
				if err != nil {
					return
				}
				defer serverConn.Close()
				go ssh.DiscardRequests(reqs)
				// Accept auth, then deliberately never answer a session open.
				for range chans {
				}
			}(raw)
		}
	}()

	host, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	port := 0
	for _, r := range portText {
		port = port*10 + int(r-'0')
	}
	expected := sshclient.HostKeyOf(hostSigner.PublicKey())
	dialCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := sshclient.Dial(dialCtx, sshclient.Config{
		Address: host, Port: port, Username: "hometower",
		Signer: newSigner(t), Expected: &expected, Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	ctx, cancelCall := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancelCall()
	start := time.Now()
	_, err = conn.Run(ctx, testssh.CommandProbe, nil)
	if err == nil {
		t.Fatal("a silent channel-open must fail with the context deadline")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the context error must be visible, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("the call must stop with the context, took %s", elapsed)
	}
}
