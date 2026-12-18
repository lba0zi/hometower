package sshclient_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/sshclient"
	"github.com/lba0zi/hometower/internal/testssh"
	"golang.org/x/crypto/ssh"
)

func TestAuthorizedKeysCASRefusesAConcurrentExternalEdit(t *testing.T) {
	device := newSigner(t)
	initial := string(ssh.MarshalAuthorizedKey(device.PublicKey())) + " hometower-device-dev-1\n"
	server, host, port := startServer(t, initial)
	conn := dialForKeys(t, server, host, port, device)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	snapshot, err := conn.ReadAuthorizedKeysSnapshot(ctx)
	if err != nil || !snapshot.Present {
		t.Fatalf("read snapshot: %+v %v", snapshot, err)
	}

	// An external editor appends a key between the read and the write.
	external := initial + "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexternal someone-else\n"
	if err := os.WriteFile(server.AuthorizedKeysPath(), []byte(external), 0o600); err != nil {
		t.Fatalf("external edit: %v", err)
	}

	replacement := []byte(initial + "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAInew new-key\n")
	err = conn.WriteAuthorizedKeysCAS(ctx, snapshot.Present, snapshot.SHA256, replacement, len(replacement), sshclient.AuthorizedKeysSHA256(replacement))
	if !errors.Is(err, sshclient.ErrAuthorizedKeysChanged) {
		t.Fatalf("a concurrent external edit must fail closed with ErrAuthorizedKeysChanged, got %v", err)
	}
	after, readErr := server.ReadAuthorizedKeys()
	if readErr != nil {
		t.Fatalf("read back: %v", readErr)
	}
	if !strings.Contains(string(after), "external") {
		t.Fatalf("the external editor's key must be preserved, got %q", after)
	}
	if server.AtomicWrites() != 0 {
		t.Fatalf("no replace may happen on a CAS conflict, got %d", server.AtomicWrites())
	}
}

func TestAuthorizedKeysCASRejectsTruncatedStdin(t *testing.T) {
	device := newSigner(t)
	initial := string(ssh.MarshalAuthorizedKey(device.PublicKey())) + " hometower-device-dev-1\n"
	server, host, port := startServer(t, initial)
	conn := dialForKeys(t, server, host, port, device)
	server.SetTruncateWriteStdin(true)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	snapshot, err := conn.ReadAuthorizedKeysSnapshot(ctx)
	if err != nil || !snapshot.Present {
		t.Fatalf("read snapshot: %+v %v", snapshot, err)
	}
	replacement := []byte(initial + "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAInew new-key\n")
	err = conn.WriteAuthorizedKeysCAS(ctx, snapshot.Present, snapshot.SHA256, replacement, len(replacement), sshclient.AuthorizedKeysSHA256(replacement))
	if err == nil {
		t.Fatal("truncated stdin must be rejected before the replace")
	}
	after, _ := server.ReadAuthorizedKeys()
	if string(after) != initial {
		t.Fatalf("the account file must stay untouched, got %q", after)
	}
	if server.AtomicWrites() != 0 {
		t.Fatalf("truncated content must never reach the rename, got %d writes", server.AtomicWrites())
	}
}

func TestAuthorizedKeysReadRejectsStdoutBanner(t *testing.T) {
	device := newSigner(t)
	initial := string(ssh.MarshalAuthorizedKey(device.PublicKey())) + " hometower-device-dev-1\n"
	server, host, port := startServer(t, initial)
	conn := dialForKeys(t, server, host, port, device)
	server.SetReadKeysBanner("Welcome to the restricted account\nprofile banner\n")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	content, err := conn.ReadAuthorizedKeys(ctx)
	if err == nil {
		t.Fatal("a banner outside the frame must fail closed")
	}
	if errors.Is(err, sshclient.ErrAuthorizedKeysNotFound) {
		t.Fatal("a banner must never be classified as a missing account file")
	}
	if len(content) != 0 {
		t.Fatalf("banner bytes must never be returned as key data: %q", content)
	}
}

func TestAuthorizedKeysUnsearchableDirFailsClosedWithoutOverwrite(t *testing.T) {
	device := newSigner(t)
	initial := string(ssh.MarshalAuthorizedKey(device.PublicKey())) + " hometower-device-dev-1\n"
	server, host, port := startServer(t, initial)
	conn := dialForKeys(t, server, host, port, device)
	server.SetSSHUnsearchable(true)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := conn.ReadAuthorizedKeys(ctx); err == nil {
		t.Fatal("an inaccessible .ssh directory must fail closed")
	} else if errors.Is(err, sshclient.ErrAuthorizedKeysNotFound) {
		t.Fatal("an inaccessible .ssh directory must never be reported as a missing file")
	}
	snapshot := sshclient.AuthorizedKeysSnapshot{Present: true, SHA256: sshclient.AuthorizedKeysSHA256([]byte(initial))}
	replacement := []byte(initial + "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAInew new-key\n")
	if err := conn.WriteAuthorizedKeysCAS(ctx, snapshot.Present, snapshot.SHA256, replacement, len(replacement), sshclient.AuthorizedKeysSHA256(replacement)); err == nil {
		t.Fatal("a write into an existing inaccessible .ssh directory must fail closed")
	}
	after, _ := server.ReadAuthorizedKeys()
	if string(after) != initial {
		t.Fatalf("the inaccessible account file must stay untouched, got %q", after)
	}
	if server.AtomicWrites() != 0 {
		t.Fatalf("no replace may happen while .ssh is inaccessible, got %d", server.AtomicWrites())
	}
}

var _ = testssh.CommandReadKeys
