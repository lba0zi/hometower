package sshclient_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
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

func requirePOSIXShell(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the generated POSIX authorized_keys helper is only runnable on POSIX")
	}
	if _, err := exec.LookPath("/bin/sh"); err != nil {
		t.Skipf("/bin/sh is not available: %v", err)
	}
}

func TestRound2POSIXAtomicWriteStagesBeforeCASCheck(t *testing.T) {
	requirePOSIXShell(t)
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir .ssh: %v", err)
	}
	initial := []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIinitial someone-else\n")
	keysPath := filepath.Join(sshDir, "authorized_keys")
	if err := os.WriteFile(keysPath, initial, 0o600); err != nil {
		t.Fatalf("seed authorized_keys: %v", err)
	}
	replacement := []byte(string(initial) + "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIreplacement new-key\n")
	cmd := exec.Command("/bin/sh", "-c", sshclient.AtomicWriteCommand)
	cmd.Env = append(os.Environ(),
		"HOME="+home,
		"HOMETOWER_EXPECT_PRESENT=1",
		"HOMETOWER_EXPECT_SHA="+sshclient.AuthorizedKeysSHA256(initial),
		"HOMETOWER_EXPECT_NEW_LEN="+strconv.Itoa(len(replacement)),
		"HOMETOWER_EXPECT_NEW_SHA="+sshclient.AuthorizedKeysSHA256(replacement),
	)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	staged := false
	for time.Now().Before(deadline) {
		entries, _ := os.ReadDir(sshDir)
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), ".hometower-ak.") && entry.Name() != ".hometower-ak.lock" {
				staged = true
				break
			}
		}
		if staged {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !staged {
		_ = stdin.Close()
		_ = cmd.Wait()
		t.Fatalf("the staged temporary file never appeared: %s", stderr.String())
	}
	// An external editor changes authorized_keys while stdin is still open.
	external := append(append([]byte{}, initial...), []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIindependent editor\n")...)
	if err := os.WriteFile(keysPath, external, 0o600); err != nil {
		t.Fatalf("external edit: %v", err)
	}
	if _, err := stdin.Write(replacement); err != nil {
		t.Fatalf("write replacement: %v", err)
	}
	if err := stdin.Close(); err != nil {
		t.Fatalf("close stdin: %v", err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("an edit made after staging must fail the compare-and-swap check")
	}
	if !strings.Contains(stderr.String(), sshclient.AuthorizedKeysConflictMarker) {
		t.Fatalf("the conflict marker must be reported, got %q", stderr.String())
	}
	after, err := os.ReadFile(keysPath)
	if err != nil {
		t.Fatalf("read back authorized_keys: %v", err)
	}
	if string(after) != string(external) {
		t.Fatalf("the independent edit must be preserved, got %q", after)
	}
}

func TestRound2POSIXAuthorizedKeysRefusesSymlinkedSSHDirectory(t *testing.T) {
	requirePOSIXShell(t)
	home := t.TempDir()
	target := t.TempDir()
	if err := os.Symlink(target, filepath.Join(home, ".ssh")); err != nil {
		t.Fatalf("symlink .ssh: %v", err)
	}
	initial := []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIunrelated someone-else\n")
	keysPath := filepath.Join(target, "authorized_keys")
	if err := os.WriteFile(keysPath, initial, 0o600); err != nil {
		t.Fatalf("seed target authorized_keys: %v", err)
	}

	read := exec.Command("/bin/sh", "-c", sshclient.POSIXReadAuthorizedKeysCommand)
	read.Env = append(os.Environ(), "HOME="+home)
	readOut, err := read.CombinedOutput()
	if err == nil {
		t.Fatalf("a symlinked .ssh directory must refuse the read: %s", readOut)
	}
	if bytes.Contains(readOut, []byte(sshclient.AuthorizedKeysFrameBegin)) ||
		bytes.Contains(readOut, []byte("PRESENT")) || bytes.Contains(readOut, []byte("MISSING")) {
		t.Fatalf("a symlinked .ssh directory must not emit a snapshot frame: %s", readOut)
	}

	replacement := []byte(string(initial) + "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIreplacement new-key\n")
	write := exec.Command("/bin/sh", "-c", sshclient.AtomicWriteCommand)
	write.Env = append(os.Environ(),
		"HOME="+home,
		"HOMETOWER_EXPECT_PRESENT=1",
		"HOMETOWER_EXPECT_SHA="+sshclient.AuthorizedKeysSHA256(initial),
		"HOMETOWER_EXPECT_NEW_LEN="+strconv.Itoa(len(replacement)),
		"HOMETOWER_EXPECT_NEW_SHA="+sshclient.AuthorizedKeysSHA256(replacement),
	)
	write.Stdin = bytes.NewReader(replacement)
	writeOut, err := write.CombinedOutput()
	if err == nil {
		t.Fatalf("a symlinked .ssh directory must refuse the write: %s", writeOut)
	}
	after, err := os.ReadFile(keysPath)
	if err != nil {
		t.Fatalf("read target authorized_keys: %v", err)
	}
	if string(after) != string(initial) {
		t.Fatalf("the symlink target must stay untouched, got %q", after)
	}
	entries, err := os.ReadDir(target)
	if err != nil {
		t.Fatalf("read target dir: %v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".hometower-ak.") {
			t.Fatalf("no staged temporary file may be created in the symlink target, found %s", entry.Name())
		}
	}
}

func TestRound2WindowsAuthorizedKeysCommandsCheckReparseParentAndStageFirst(t *testing.T) {
	read := sshclient.WindowsReadAuthorizedKeysCommand
	if !strings.Contains(read, "[System.IO.File]::GetAttributes($d)") || !strings.Contains(read, "ReparsePoint") {
		t.Fatalf("Windows read helper must check the .ssh parent for ReparsePoint: %q", read)
	}
	write := sshclient.WindowsAtomicWriteCommand
	if strings.Count(write, "[System.IO.File]::GetAttributes($d)") < 2 {
		t.Fatalf("Windows write helper must check the .ssh parent for ReparsePoint before access and inside the lock: %q", write)
	}
	stage := strings.Index(write, "[System.IO.File]::WriteAllBytes($tmp")
	acl := strings.Index(write, "icacls $tmp")
	lock := strings.Index(write, "[System.IO.File]::Open($lockPath")
	cas := strings.Index(write, "$curHash -ne $expectSha")
	move := strings.Index(write, "Move-Item -LiteralPath $tmp")
	if stage < 0 || acl < 0 || lock < 0 || cas < 0 || move < 0 {
		t.Fatalf("Windows write helper is missing staging, ACL, lock, CAS or move: %q", write)
	}
	if !(stage < acl && acl < lock && lock < cas && cas < move) {
		t.Fatalf("Windows write helper must stage, ACL-check and then lock before the final CAS and move")
	}
}

var _ = testssh.CommandReadKeys
