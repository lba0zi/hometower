package onboarding

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/discovery"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/testssh"
	"golang.org/x/crypto/ssh"
)

func TestIdentityBootstrap(t *testing.T) {
	for _, pass := range []string{"", "sample-passphrase"} {
		ctx := context.Background()
		m, ring, ledger := newTestManager(t)
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		sshpub, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "authorized_keys")
		if err = os.WriteFile(path, ssh.MarshalAuthorizedKey(sshpub), 0600); err != nil {
			t.Fatal(err)
		}
		s, err := testssh.New(testssh.Options{Username: "fixture", Platform: "Linux 6.0 x86_64", AuthorizedKeysPath: path})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		host, port := s.Host()
		d, err := m.AddDevice(AddRequest{Alias: "fixture", Address: host, Port: port, Username: "fixture"})
		if err != nil {
			t.Fatal(err)
		}
		observed, err := m.Probe(ctx, d.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = m.ConfirmHostKey(ctx, d.ID, observed.Algorithm, observed.Fingerprint); err != nil {
			t.Fatal(err)
		}
		var block *pem.Block
		if pass == "" {
			block, err = ssh.MarshalPrivateKey(key, "fixture")
		} else {
			block, err = ssh.MarshalPrivateKeyWithPassphrase(key, "fixture", []byte(pass))
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err = m.InstallWithIdentity(ctx, d.ID, "stale", pem.EncodeToMemory(block), []byte(pass)); err == nil {
			t.Fatal("wrong fingerprint accepted")
		}
		if _, err = m.InstallWithIdentity(ctx, d.ID, observed.Fingerprint, pem.EncodeToMemory(block), []byte("wrong")); err == nil {
			t.Fatal("bad secret accepted")
		}
		if pass == "" {
			// A key with the wrong public half must never reach the server.
			entry, err := m.Device(d.ID)
			if err != nil {
				t.Fatal(err)
			}
			saved, err := ring.Get(ctx, entry.KeyRef)
			if err != nil {
				t.Fatal(err)
			}
			if err = ring.Put(ctx, entry.KeyRef, pem.EncodeToMemory(block)); err != nil {
				t.Fatal(err)
			}
			if _, err = m.InstallWithIdentity(ctx, d.ID, observed.Fingerprint, pem.EncodeToMemory(block), nil); !errors.Is(err, ErrNoCredential) {
				t.Fatal("installed a mismatched device key", err)
			}
			if err = ring.Put(ctx, entry.KeyRef, saved); err != nil {
				t.Fatal(err)
			}
			if _, err = m.InstallWithIdentity(ctx, d.ID, observed.Fingerprint, bytes.Clone(saved), nil); !errors.Is(err, ErrNoCredential) {
				t.Fatal("accepted managed key as one-time identity", err)
			}
			_, wrongKey, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			bad, err := ssh.MarshalPrivateKey(wrongKey, "fixture")
			if err != nil {
				t.Fatal(err)
			}
			rejected, err := m.InstallWithIdentity(ctx, d.ID, observed.Fingerprint, pem.EncodeToMemory(bad), nil)
			if err == nil || rejected.Failure == nil || rejected.Failure.Code != "ssh_key_rejected" || rejected.Device.LastFailure == nil || rejected.Device.LastFailure.Code != "ssh_key_rejected" || s.ExecCount() != 0 {
				t.Fatal("failed key login misclassified or executed commands", err)
			}
		}
		raw, pw := pem.EncodeToMemory(block), []byte(pass)
		result, err := m.InstallWithIdentity(ctx, d.ID, observed.Fingerprint, raw, pw)
		if err != nil || !result.Online {
			t.Fatal("install failed", err)
		}
		for _, v := range append(raw, pw...) {
			if v != 0 {
				t.Fatal("identity buffer not cleared")
			}
		}
		if _, err = m.InstallWithIdentity(ctx, d.ID, observed.Fingerprint, pem.EncodeToMemory(block), []byte(pass)); err == nil {
			t.Fatal("managed device accepted import")
		}
		before, err := m.Device(d.ID)
		if err != nil {
			t.Fatal(err)
		}
		rotate := func() error { return m.RotateKey(ctx, d.ID, before.HostKeyFingerprint, before.PublicKey) }
		ledger.SetAuditFault(os.ErrPermission)
		if rotate() == nil {
			t.Fatal("unaudited key rotation")
		}
		ledger.SetAuditFault(nil)
		s.SetStaleReadAfterWrite(true)
		if rotate() == nil || !m.rotationPending(before) {
			t.Fatal("accepted failed readback")
		}
		s.SetStaleReadAfterWrite(false)
		if _, err = m.UpdateAddress(d.ID, "host.example", 2222); err == nil {
			t.Fatal("changed endpoint during rotation")
		}
		m, err = New(Config{Store: ledger, Keyring: ring})
		if err != nil {
			t.Fatal(err)
		}
		if pass == "" {
			revoked, err := m.Revoke(ctx, d.ID)
			if err != nil || !revoked.Cleaned || len(ring.Refs()) != 0 {
				t.Fatal("revoke interrupted rotation", err)
			}
			remaining, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(remaining, ssh.MarshalAuthorizedKey(sshpub)) {
				t.Fatal("unrelated key changed or rotation not cleaned", err)
			}
			continue
		}
		ring.SetDeleteError(os.ErrPermission)
		if rotate() == nil {
			t.Fatal("ignored stale keyring cleanup")
		}
		after, err := m.Device(d.ID)
		if err != nil || after.KeyRef == before.KeyRef || after.PublicKey == before.PublicKey || !m.rotationPending(after) {
			t.Fatal("state not recoverable", err)
		}
		if rotate() == nil {
			t.Fatal("stale request replayed")
		}
		ring.SetDeleteError(nil)
		if err = m.RotateKey(ctx, d.ID, after.HostKeyFingerprint, after.PublicKey); err != nil || len(ring.Refs()) != 1 || m.rotationPending(after) {
			t.Fatal("failed cleanup", err)
		}
		if _, err = m.PauseAccess(d.ID, ""); err != nil {
			t.Fatal(err)
		}
		if m.RotateKey(ctx, d.ID, after.HostKeyFingerprint, after.PublicKey) == nil {
			t.Fatal("rotated paused device")
		}
		if _, err = m.ResumeAccess(d.ID); err != nil {
			t.Fatal(err)
		}
		if _, err = m.Reconnect(ctx, d.ID); err != nil {
			t.Fatal("new key failed", err)
		}
		remaining, err := os.ReadFile(path)
		if err != nil || !bytes.HasPrefix(remaining, ssh.MarshalAuthorizedKey(sshpub)) || !managedLine(remaining, after.PublicKey) || bytes.Contains(remaining, []byte(before.PublicKey)) {
			t.Fatal("unexpected file after rotation", err)
		}

	}
}

func TestRestoreAndCadence(t *testing.T) {
	m, _, store := newTestManager(t)
	m.discovery = discovery.NewService(&discovery.LAN{})
	updates := m.DiscoveryIntervals()
	sec := 29
	if m.SetDiscoveryScope("", "", &sec) == nil {
		t.Fatal("short interval")
	}
	sec = 90
	if err := m.SetDiscoveryScope("", "", &sec); err != nil {
		t.Fatal(err)
	}
	select {
	case delay := <-updates:
		if delay != 90*time.Second {
			t.Fatal(delay)
		}
	default:
		t.Fatal("missing interval")
	}
	m.SetDiscovery(true)
	if m.SetDiscoveryScope("", "", &sec) == nil {
		t.Fatal("changed while enabled")
	}
	m.SetDiscovery(false)
	lead := domain.DiscoveryLead{ID: "candidate", State: domain.LeadIgnored, Alias: "kept", Address: "192.0.2.123"}
	if err := store.SaveLead(lead); err != nil {
		t.Fatal(err)
	}
	got, err := m.RestoreLead(lead.ID)
	if err != nil || got.State != domain.LeadPending || got.Alias != lead.Alias {
		t.Fatal(got, err)
	}
	if _, err = m.RestoreLead(lead.ID); err == nil {
		t.Fatal("replayed restore")
	}
	lead.State = domain.LeadAdopted
	if err := store.SaveLead(lead); err != nil {
		t.Fatal(err)
	}
	if _, err = m.IgnoreLead(lead.ID); err == nil {
		t.Fatal("hid adopted")
	}
}

func TestAtomicRegistration(t *testing.T) {
	m, _, ledger := newTestManager(t)
	rows := []Registration{{Alias: "a", Address: "lab.local", Port: 22, User: "operator", OS: "linux"}, {Alias: "b", Address: "LAB.LOCAL.", Port: 22, User: "other", OS: "windows"}}
	reject := func() {
		t.Helper()
		if m.ImportSSH(rows) == nil {
			t.Fatal("unexpected registration")
		}
		if devices, err := ledger.Devices(); err != nil || len(devices) != 0 {
			t.Fatal("partial registration", err)
		}
	}
	reject()
	rows[1].Address = "user:credential@target"
	reject()
	rows[1].Address = "station.local"
	ledger.SetAuditFault(os.ErrPermission)
	reject()
	ledger.SetAuditFault(nil)
	if err := m.ImportSSH(rows); err != nil {
		t.Fatal(err)
	}
	if m.ImportSSH(rows) == nil {
		t.Fatal("duplicate import")
	}
	devices, err := ledger.Devices()
	if err != nil || len(devices) != 2 {
		t.Fatal(err)
	}
	for _, d := range devices {
		if d.Adoption != domain.AdoptionPendingVerify || d.Bound() || d.KeyRef != "" || d.Reachability != domain.ReachabilityUnknown {
			t.Fatal("unexpected trust")
		}
	}
}

func TestPausedDiscoveryScopeAndImportRemainPassive(t *testing.T) {
	m, _, _ := newTestManager(t)
	link := &net.IPNet{IP: net.IPv4(10, 1, 1, 3), Mask: net.CIDRMask(24, 32)}
	l := &discovery.LAN{LocalNetworks: func() ([]*net.IPNet, []net.IP) { return []*net.IPNet{link}, nil }}
	m.discovery = discovery.NewService(l)
	m.SetDiscovery(true)
	m.SetDiscovery(false)
	subnet := net.IPv4(10, 1, 1, 128).String() + "/25"
	for _, interval := range []int{120, 60, 30} {
		if err := m.SetDiscoveryScope(link.String(), subnet, &interval); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.ImportSSH([]Registration{{Alias: "Lab", Address: "fixture.example", User: "fixture", Port: 22, OS: "linux"}}); err != nil {
		t.Fatal(err)
	}
	_, scope, _, err := m.DiscoverySnapshot()
	if err != nil || scope.Selected != link.String() || scope.Subnet != subnet || scope.IntervalSeconds != 30 || m.DiscoveryEnabled() || l.Enabled() {
		t.Fatal("scope or import enabled discovery or lost selection", err)
	}
	if _, err = m.Scan(context.Background()); !errors.Is(err, discovery.ErrDisabled) {
		t.Fatal("scan not refused", err)
	}
	select {
	case delay := <-m.DiscoveryIntervals():
		if delay != 30*time.Second {
			t.Fatal("stale interval", delay)
		}
	default:
		t.Fatal("latest interval missing")
	}
}

func TestSSHKeyRefBoundToDevice(t *testing.T) {
	m, ring, _ := newTestManager(t)
	ctx := context.Background()
	base := keyring.DeviceRef("fixture")
	for _, ref := range []string{keyring.DeviceRef("other"), base + ":", base + ":unrecognized", base + ":1122334455667788:extra"} {
		device := domain.OnboardDevice{ID: "fixture", Protocol: domain.ProtocolSSH, KeyRef: ref, PublicKey: "fixture"}
		if err := ring.Put(ctx, ref, []byte("sentinel")); err != nil {
			t.Fatal(err)
		}
		if _, err := m.signer(ctx, device); !errors.Is(err, ErrNoCredential) {
			t.Fatal("foreign key lookup", err)
		}
		if err := m.deleteCredential(ctx, device); !errors.Is(err, ErrCredentialDeleteFailed) {
			t.Fatal("foreign key removal", err)
		}
		if _, err := ring.Get(ctx, ref); err != nil {
			t.Fatal("lost unrelated credential", err)
		}
	}
}
