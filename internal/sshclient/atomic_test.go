package sshclient_test

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/sshclient"
	"github.com/lba0zi/hometower/internal/testssh"
	"golang.org/x/crypto/ssh"
)

func dialForKeys(t *testing.T, server *testssh.Server, host string, port int, signer ssh.Signer) *sshclient.Conn {
	t.Helper()
	expected := sshclient.HostKeyOf(server.HostKey())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	conn, err := sshclient.Dial(ctx, sshclient.Config{
		Address: host, Port: port, Username: "hometower",
		Signer: signer, Expected: &expected,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// The account file must be replaced by a rename, never truncated in place.
func TestWriteAuthorizedKeysReplacesTheFileAtomically(t *testing.T) {
	device := newSigner(t)
	initial := string(ssh.MarshalAuthorizedKey(device.PublicKey())) + " hometower-device-dev-1\n"
	server, host, port := startServer(t, initial)
	conn := dialForKeys(t, server, host, port, device)

	replacement := "ssh-ed25519 AAAAkept someone-else\n"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := conn.WriteAuthorizedKeys(ctx, []byte(replacement)); err != nil {
		t.Fatalf("write keys: %v", err)
	}

	if server.AtomicWrites() != 1 {
		t.Fatalf("the file must be replaced by exactly one atomic rename, got %d", server.AtomicWrites())
	}
	stored, err := server.ReadAuthorizedKeys()
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if string(stored) != replacement {
		t.Fatalf("unexpected stored content %q", stored)
	}
	info, err := os.Stat(server.AuthorizedKeysPath())
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("the account file must be 0600, got %v", info.Mode().Perm())
	}
	entries, err := os.ReadDir(filepath.Dir(server.AuthorizedKeysPath()))
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".hometower-ak.") {
			t.Fatalf("the temporary file %s must not survive the replace", entry.Name())
		}
	}
}

// A write that fails before the rename must leave every key of the account
// exactly as it was.
func TestWriteAuthorizedKeysFailureKeepsThePreviousContent(t *testing.T) {
	device := newSigner(t)
	initial := string(ssh.MarshalAuthorizedKey(device.PublicKey())) + " hometower-device-dev-1\n"
	server, host, port := startServer(t, initial)
	conn := dialForKeys(t, server, host, port, device)

	server.SetFailWriteBeforeReplace(true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := conn.WriteAuthorizedKeys(ctx, []byte("ssh-ed25519 AAAAnew someone-else\n")); err == nil {
		t.Fatal("a failing replace must be reported")
	}

	stored, err := server.ReadAuthorizedKeys()
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if string(stored) != initial {
		t.Fatalf("the previous content must survive a failed replace, got %q", stored)
	}
	if server.AtomicWrites() != 0 {
		t.Fatalf("no replace may be counted for a failed write, got %d", server.AtomicWrites())
	}
}

// A probe never authenticates and never sends the real account name, so it
// returns the presented host key whatever username the caller passes.
func TestProbeDoesNotDependOnTheAccountName(t *testing.T) {
	server, host, port := startServer(t, "")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	for _, username := range []string{"", "hometower", "someone-else"} {
		presented, err := sshclient.Probe(ctx, sshclient.Config{Address: host, Port: port, Username: username})
		if err != nil {
			t.Fatalf("probe with username %q: %v", username, err)
		}
		if !presented.Equal(sshclient.HostKeyOf(server.HostKey())) {
			t.Fatalf("probe with username %q returned %s", username, presented)
		}
	}
}

// A cancelled context must interrupt a handshake instead of waiting for the
// transport timeout.
func TestHandshakeStopsWhenTheContextIsCancelled(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			// A black hole: the connection is accepted and never answered.
			_ = conn
		}
	}()
	host, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("port: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err = sshclient.Probe(ctx, sshclient.Config{Address: host, Port: port, Username: "hometower", Timeout: 30 * time.Second})
	if err == nil {
		t.Fatal("a handshake against a silent host must fail")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the context error must be visible, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("the handshake must stop with the context, took %s", elapsed)
	}

	expected := sshclient.HostKey{Algorithm: "ssh-ed25519", Fingerprint: "SHA256:whatever"}
	start = time.Now()
	_, err = sshclient.Dial(ctx, sshclient.Config{
		Address: host, Port: port, Username: "hometower",
		Signer: newSigner(t), Expected: &expected, Timeout: 30 * time.Second,
	})
	if err == nil {
		t.Fatal("a dial against a silent host must fail")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("the dial must stop with the context, took %s", elapsed)
	}
}
