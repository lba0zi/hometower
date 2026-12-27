package onboarding

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/sshkey"
	"github.com/lba0zi/hometower/internal/testssh"
	"golang.org/x/crypto/ssh"
)

func TestProfileIsOneUseAndPlatformIsVerified(t *testing.T) {
	ctx := context.Background()
	m, _, ledger := newTestManager(t)
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	m.sshDirectory = root
	write := func(name string, b []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	maintenance, err := sshkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	original := ssh.MarshalAuthorizedKey(maintenance.Public)
	write("authorized_keys", original)
	s, err := testssh.New(testssh.Options{Username: "fixture", Platform: "Linux 6.0 x86_64", AuthorizedKeysPath: filepath.Join(root, "authorized_keys")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	host, port := s.Host()
	d, err := m.AddDevice(AddRequest{Alias: "surface-test", Address: host, Port: port, Username: "fixture", OSFamily: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.SSHProfiles(d.ID); err == nil {
		t.Fatal("listed before host confirmation")
	}
	if _, err = m.CorrectPlatform(ctx, d.ID, domain.OSFamilyWindows, domain.OSFamilyAndroid, ""); err == nil {
		t.Fatal("SSH converted to ADB")
	}
	if _, err = m.CorrectPlatform(ctx, d.ID, domain.OSFamilyWindows, domain.OSFamilyLinux, ""); err != nil {
		t.Fatal(err)
	}
	if _, err = m.CorrectPlatform(ctx, d.ID, domain.OSFamilyWindows, domain.OSFamilyMacOS, ""); err == nil {
		t.Fatal("stale correction")
	}
	observed, err := m.Probe(ctx, d.ID)
	if err != nil {
		t.Fatal(err)
	}
	w, err := m.ConfirmHostKey(ctx, d.ID, observed.Algorithm, observed.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	cfg := fmt.Sprintf("Host studio\n  HostName %s\n  Port %d\n  User fixture\n  IdentityFile ~/.ssh/key_local\n  StrictHostKeyChecking no\n", host, port)
	known := []byte(fmt.Sprintf("[%s]:%d %s", host, port, ssh.MarshalAuthorizedKey(s.HostKey())))
	write("config", []byte(cfg))
	write("known_hosts", known)
	loaded, err := m.load(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !matchesKnownHost(known, loaded) {
		t.Fatal("known host not matched")
	}
	if len(matchingProfiles([]byte(cfg), loaded)) != 1 {
		t.Fatal("config not matched")
	}
	names, err := m.SSHProfiles(d.ID)
	if err != nil || len(names) != 1 || names[0] != "studio" {
		t.Fatalf("could not list without opening identity: %v %v", names, err)
	}
	raw, err := sshkey.MarshalPrivate(maintenance)
	if err != nil {
		t.Fatal(err)
	}
	write("key_local", raw)
	for _, bad := range []string{"", "../key_local", "studio x", "other"} {
		if _, err = m.InstallWithProfile(ctx, d.ID, bad, w.HostKeyFingerprint); err == nil {
			t.Fatalf("profile %q accepted", bad)
		}
	}
	if _, err = m.InstallWithProfile(ctx, d.ID, "studio", "wrong"); err == nil {
		t.Fatal("stale fingerprint")
	}
	write("known_hosts", []byte(fmt.Sprintf("[%s]:%d %s", host, port, original)))
	if _, err = m.InstallWithProfile(ctx, d.ID, "studio", w.HostKeyFingerprint); err == nil || s.ExecCount() != 0 {
		t.Fatal("personal pin not enforced before SSH")
	}
	write("known_hosts", known)
	if _, err = m.CorrectPlatform(ctx, d.ID, domain.OSFamilyLinux, domain.OSFamilyMacOS, w.HostKeyFingerprint); err != nil {
		t.Fatal(err)
	}
	if _, err = m.InstallWithProfile(ctx, d.ID, "studio", w.HostKeyFingerprint); err == nil || s.AtomicWrites() != 0 {
		t.Fatal("mismatched OS must stop before writes")
	}
	if _, err = m.CorrectPlatform(ctx, d.ID, domain.OSFamilyMacOS, domain.OSFamilyLinux, w.HostKeyFingerprint); err != nil {
		t.Fatal(err)
	}
	result, err := m.InstallWithProfile(ctx, d.ID, "studio", w.HostKeyFingerprint)
	if err != nil || !result.Online || result.Device.Adoption != domain.AdoptionManaged || s.AtomicWrites() != 1 {
		t.Fatalf("install %v", err)
	}
	now, err := s.ReadAuthorizedKeys()
	if err != nil || !bytes.Equal(now, appendAuthorizedLine(original, w.AuthorizedKeyLine)) {
		t.Fatal("existing access or key restrictions changed")
	}
	if _, err = m.SSHProfiles(d.ID); err == nil {
		t.Fatal("offered maintenance credentials after setup")
	}
	write("key_local", []byte("no longer available"))
	if result, err = m.Reconnect(ctx, d.ID); err != nil || !result.Online {
		t.Fatalf("must use independent device key: %v", err)
	}
	if _, err = m.CorrectPlatform(ctx, d.ID, domain.OSFamilyLinux, domain.OSFamilyMacOS, w.HostKeyFingerprint); err == nil {
		t.Fatal("managed hint overrode probe")
	}
	// Simulate a managed ledger from before hostname inference was corrected.
	stale, err := m.load(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	stale.OSFamily = domain.OSFamilyWindows
	if err := m.save(stale); err != nil {
		t.Fatal(err)
	}
	s.SetOutput(windowsProbeCommand, "unknown")
	if result, err = m.Reconnect(ctx, d.ID); err != nil || !result.Online || result.Device.OSFamily != domain.OSFamilyLinux {
		t.Fatalf("did not correct the stale Windows hint: %v", err)
	}
	final, err := ledger.Device(d.ID)
	if err != nil || final.OSFamily != domain.OSFamilyLinux || final.HostKeyFingerprint != w.HostKeyFingerprint {
		t.Fatal("lost platform or pin")
	}
	events, _ := ledger.AuditEvents(100)
	for _, e := range events {
		if strings.Contains(e.Note, "studio") || strings.Contains(e.Note, "key_local") {
			t.Fatal("profile data exposed")
		}
	}
}

func TestDirectProfilesOnly(t *testing.T) {
	d := domain.OnboardDevice{Address: "192.0.2.10", Port: 22, Username: "workshop"}
	cfg := "Host single\n HostName 192.0.2.10\n User workshop\n IdentityFile ~/.ssh/fixture\n"
	if matchingProfiles([]byte(cfg), d)["single"] != "fixture" {
		t.Fatal("direct profile not found")
	}
	for _, bad := range []string{
		cfg + cfg, "Include extra\n" + cfg, "Match exec check\n" + cfg,
		cfg + " ProxyCommand command\n", cfg + " LocalCommand command\n", cfg + " Port 2200\n",
		strings.Replace(cfg, "~/.ssh/fixture", "~/.ssh/../other", 1), strings.Replace(cfg, "single", "*", 1),
		strings.Replace(cfg, "workshop", "user", 1), strings.Replace(cfg, "192.0.2.10", "192.0.2.11", 1),
	} {
		if len(matchingProfiles([]byte(bad), d)) > 0 {
			t.Fatal("unsafe or mismatched entry")
		}
	}
	path := t.TempDir()
	if err := os.Symlink("config", filepath.Join(path, "identity")); err != nil {
		t.Skip("symlinks unavailable")
	}
	if err := os.WriteFile(filepath.Join(path, "config"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, err := profileFile(root, "identity", true); err == nil {
		t.Fatal("accepted symlink")
	}
}
