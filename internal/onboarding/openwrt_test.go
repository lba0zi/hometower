package onboarding

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/sshclient"
	"github.com/lba0zi/hometower/internal/sshkey"
	"github.com/lba0zi/hometower/internal/testssh"
)

func routerFixture(t *testing.T, dropbear bool) (*Manager, *testssh.Server, Wizard) {
	t.Helper()
	m, _, db := newTestManager(t)
	s, err := testssh.New(testssh.Options{OpenWrt: dropbear, Username: "root", Password: "fixture-only", AuthorizedKeysPath: filepath.Join(t.TempDir(), "authorized_keys")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	host, port := s.Host()
	lead := domain.DiscoveryLead{ID: "router-demo", DeviceName: "iStoreOS", Address: host, Port: 80, State: domain.LeadPending, OSHint: domain.OSFamilyLinux, ProtocolHint: domain.ProtocolSSH}
	if err = db.SaveLead(lead); err != nil {
		t.Fatal(err)
	}
	d, err := m.AdoptLeadWithSSH(lead.ID, "root", "gateway", "openwrt", port)
	if err != nil || d.Port != port {
		t.Fatal("adopt", err)
	}
	saved, err := db.Lead(lead.ID)
	if err != nil || saved.Port != 80 {
		t.Fatal("observed port changed", err)
	}
	ctx := context.Background()
	if _, err = m.InstallKeyWithPassword(ctx, d.ID, []byte("fixture-only")); !errors.Is(err, ErrNotBound) {
		t.Fatal(err)
	}
	p, err := m.Probe(ctx, d.ID)
	if err != nil {
		t.Fatal(err)
	}
	w, err := m.ConfirmHostKey(ctx, d.ID, p.Algorithm, p.Fingerprint)
	if err != nil || w.SSHProfile != "openwrt" || !strings.Contains(w.SetupHint, "/etc/dropbear/authorized_keys") || w.InstallCommand != "" || w.RemovalCommand != "" || !strings.HasPrefix(w.AuthorizedKeyLine, sshkey.RestrictedOptions+" ") {
		t.Fatal("wrong guide", err)
	}
	return m, s, w
}

func TestOpenWrtLifecycle(t *testing.T) {
	m, s, w := routerFixture(t, true)
	original := []byte("# preserve existing entries\r\n")
	if err := os.WriteFile(s.AuthorizedKeysPath(), original, 0600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	pass := []byte("fixture-only")
	v, err := m.InstallKeyWithPassword(ctx, w.DeviceID, pass)
	if err != nil || !v.Online || s.AtomicWrites() != 1 || !bytes.Equal(pass, make([]byte, len(pass))) {
		t.Fatalf("install %v %v", v.Online, err)
	}
	if data, err := s.ReadAuthorizedKeys(); err != nil || string(data) != string(original)+w.AuthorizedKeyLine+"\n" {
		t.Fatal("unexpected installation", err)
	}
	if r, err := m.Reconnect(ctx, w.DeviceID); err != nil || !r.Online {
		t.Fatal("reconnect", err)
	}
	r, err := m.Revoke(ctx, w.DeviceID)
	if err != nil || !r.Cleaned || r.RemoteCleanupPending || s.AtomicWrites() != 2 {
		t.Fatal("revoke", err, r.Detail)
	}
	if data, err := s.ReadAuthorizedKeys(); err != nil || !bytes.Equal(data, original) {
		t.Fatal("other keys changed", err)
	}
	if s.ExecCountFor(sshclient.POSIXReadAuthorizedKeysCommand) != 0 {
		t.Fatal("unexpected POSIX fallback")
	}
}

func TestOpenWrtRefusals(t *testing.T) {
	for _, test := range []string{"server", "read", "host", "manual"} {
		t.Run(test, func(t *testing.T) {
			m, s, w := routerFixture(t, test != "server")
			ctx := context.Background()
			switch test {
			case "read":
				s.SetFailReadKeys(true)
			case "host":
				newHost, err := testssh.NewHostSigner()
				if err != nil {
					t.Fatal(err)
				}
				s.SetHostKey(newHost)
			case "manual":
				plain := strings.TrimPrefix(w.AuthorizedKeyLine, sshkey.RestrictedOptions+" ")
				if err := os.WriteFile(s.AuthorizedKeysPath(), []byte(plain+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
				if v, err := m.Verify(ctx, w.DeviceID); err == nil || v.Online {
					t.Fatal("unrestricted key accepted")
				}
			}
			if _, err := m.InstallKeyWithPassword(ctx, w.DeviceID, []byte("fixture-only")); err == nil || s.AtomicWrites() != 0 || s.ExecCountFor(sshclient.POSIXReadAuthorizedKeysCommand) != 0 {
				t.Fatal("unsafe installation", err)
			}
		})
	}
}

func TestOpenWrtOnlyByExplicitChoice(t *testing.T) {
	m, _, _ := newTestManager(t)
	req := AddRequest{Alias: "OpenWrt", Address: "router.example", Username: "root"}
	d, err := m.AddDevice(req)
	if err != nil || d.SSHProfile != "" {
		t.Fatal("inferred a privileged profile")
	}
	for _, c := range []struct{ profile, os, user string }{{"openwrt", "linux", "ordinary"}, {"openwrt", "windows", "root"}, {"openwrt", "macos", "root"}, {"openwrt", "android", "root"}, {"/arbitrary", "linux", "root"}} {
		req.SSHProfile, req.OSFamily, req.Username = c.profile, c.os, c.user
		if _, err = m.AddDevice(req); !errors.Is(err, ErrInvalidInput) {
			t.Fatal("accepted invalid profile", c)
		}
	}
}

func TestDropbearRootNeverGuessesKeyFile(t *testing.T) {
	m, _, _ := newTestManager(t)
	s, err := testssh.New(testssh.Options{OpenWrt: true, Username: "root", Password: "fixture-only", AuthorizedKeysPath: filepath.Join(t.TempDir(), "authorized_keys")})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	host, port := s.Host()
	d, err := m.AddDevice(AddRequest{Alias: "router", Address: host, Port: port, Username: "root"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	p, err := m.Probe(ctx, d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.ConfirmHostKey(ctx, d.ID, p.Algorithm, p.Fingerprint); err != nil {
		t.Fatal(err)
	}
	if _, err = m.InstallKeyWithPassword(ctx, d.ID, []byte("fixture-only")); !errors.Is(err, ErrInvalidState) || s.ExecCount() != 0 {
		t.Fatal("unexpected default Dropbear root installation", err)
	}
}

func TestOpenWrtManualAndPendingCleanup(t *testing.T) {
	m, s, w := routerFixture(t, true)
	if err := os.WriteFile(s.AuthorizedKeysPath(), []byte(w.AuthorizedKeyLine+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if v, err := m.Verify(ctx, w.DeviceID); err != nil || !v.Online {
		t.Fatal("manual key was not verified", err)
	}
	s.SetFailReadKeys(true)
	r, err := m.Revoke(ctx, w.DeviceID)
	if err != nil || r.Cleaned || !r.RemoteCleanupPending || r.Device.Adoption != domain.AdoptionRevoked {
		t.Fatal("unproven removal was reported as success", err)
	}
}
