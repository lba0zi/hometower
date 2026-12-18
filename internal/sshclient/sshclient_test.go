package sshclient_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/sshclient"
	"github.com/lba0zi/hometower/internal/testssh"
	"golang.org/x/crypto/ssh"
)

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	return signer
}

func startServer(t *testing.T, keys string) (*testssh.Server, string, int) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "authorized_keys")
	if err := os.WriteFile(path, []byte(keys), 0o600); err != nil {
		t.Fatalf("write keys: %v", err)
	}
	server, err := testssh.New(testssh.Options{
		AuthorizedKeysPath: path,
		Username:           "hometower",
	})
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	t.Cleanup(server.Close)
	host, port := server.Host()
	return server, host, port
}

func TestProbeReturnsThePresentedHostKeyWithoutAuthenticating(t *testing.T) {
	server, host, port := startServer(t, "")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	presented, err := sshclient.Probe(ctx, sshclient.Config{Address: host, Port: port, Username: "hometower"})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	want := sshclient.HostKeyOf(server.HostKey())
	if !presented.Equal(want) {
		t.Fatalf("probe returned %s, the server presents %s", presented, want)
	}
	if !strings.HasPrefix(presented.Fingerprint, "SHA256:") {
		t.Fatalf("the fingerprint must be a SHA-256 fingerprint, got %q", presented.Fingerprint)
	}
}

func TestDialRefusesWithoutAConfirmedBinding(t *testing.T) {
	_, host, port := startServer(t, "")
	if _, err := sshclient.Dial(context.Background(), sshclient.Config{
		Address: host, Port: port, Username: "hometower", Signer: newSigner(t),
	}); !errors.Is(err, sshclient.ErrNoExpectedHostKey) {
		t.Fatalf("expected ErrNoExpectedHostKey, got %v", err)
	}
}

func TestDialAbortsOnAHostKeyMismatch(t *testing.T) {
	_, host, port := startServer(t, "")
	expected := sshclient.HostKey{Algorithm: "ssh-ed25519", Fingerprint: "SHA256:this-is-not-the-real-key"}

	_, err := sshclient.Dial(context.Background(), sshclient.Config{
		Address: host, Port: port, Username: "hometower",
		Signer: newSigner(t), Expected: &expected,
	})
	var mismatch *sshclient.MismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("expected a mismatch error, got %v", err)
	}
	diff := mismatch.Diff()
	if diff["expectedFingerprint"] != expected.Fingerprint {
		t.Fatalf("the diff must carry the expected fingerprint: %v", diff)
	}
	if diff["presentedFingerprint"] == "" || diff["presentedFingerprint"] == expected.Fingerprint {
		t.Fatalf("the diff must carry the presented fingerprint: %v", diff)
	}
}

func TestDialRunsReadOnlyCommandsAndRewritesTheAccountFile(t *testing.T) {
	device := newSigner(t)
	other := newSigner(t)
	initial := string(ssh.MarshalAuthorizedKey(other.PublicKey())) + " someone-else\n" +
		string(ssh.MarshalAuthorizedKey(device.PublicKey())) + " hometower-device-dev-1\n"

	server, host, port := startServer(t, initial)
	expected := sshclient.HostKeyOf(server.HostKey())

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	conn, err := sshclient.Dial(ctx, sshclient.Config{
		Address: host, Port: port, Username: "hometower",
		Signer: device, Expected: &expected,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	if !conn.HostKey().Equal(expected) {
		t.Fatalf("the connection must report the verified host key, got %s", conn.HostKey())
	}

	out, err := conn.Run(ctx, testssh.CommandProbe, nil)
	if err != nil {
		t.Fatalf("probe command: %v", err)
	}
	if !strings.Contains(string(out), "Linux") {
		t.Fatalf("unexpected probe output %q", out)
	}

	content, err := conn.ReadAuthorizedKeys(ctx)
	if err != nil {
		t.Fatalf("read keys: %v", err)
	}
	if !strings.Contains(string(content), "someone-else") {
		t.Fatalf("the account file must be readable: %q", content)
	}

	replacement := "ssh-ed25519 AAAAkept someone-else\n"
	if err := conn.WriteAuthorizedKeys(ctx, []byte(replacement)); err != nil {
		t.Fatalf("write keys: %v", err)
	}
	stored, err := server.ReadAuthorizedKeys()
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if string(stored) != replacement {
		t.Fatalf("unexpected stored content %q", stored)
	}
}

func TestDialRefusesAnUnknownCredential(t *testing.T) {
	server, host, port := startServer(t, "")
	expected := sshclient.HostKeyOf(server.HostKey())

	if _, err := sshclient.Dial(context.Background(), sshclient.Config{
		Address: host, Port: port, Username: "hometower",
		Signer: newSigner(t), Expected: &expected,
	}); err == nil {
		t.Fatal("a key that is not in the account file must not authenticate")
	}
}
