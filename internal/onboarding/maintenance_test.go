package onboarding

import (
	"bytes"
	"context"
	"net"
	"os"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/discovery"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/store"
	"github.com/lba0zi/hometower/internal/testssh"
)

func TestDiscoverySettingsSurviveRestart(t *testing.T) {
	_, ring, db := newTestManager(t)
	link := &net.IPNet{IP: net.IPv4(10, 1, 0, 8), Mask: net.CIDRMask(24, 32)}
	subnet := net.IPv4(10, 1, 0, 0).String() + "/27"
	available := true
	start := func(enabled bool) *Manager {
		svc := discovery.NewService(&discovery.LAN{LocalNetworks: func() ([]*net.IPNet, []net.IP) {
			if available {
				return []*net.IPNet{link}, nil
			}
			return nil, nil
		}})
		svc.SetEnabled(enabled)
		m, err := New(Config{Store: db, Keyring: ring, Discovery: svc})
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := start(false)
	interval := 120
	if err := m.SetDiscoveryScope(link.String(), "", &interval); err != nil {
		t.Fatal(err)
	}
	m.watch.add("new", "lead-demo", "", time.Now())
	interval = 60
	if err := m.SetDiscoveryScope(link.String(), subnet, &interval); err != nil {
		t.Fatal(err)
	}
	m = start(true)
	scope, events := m.DiscoveryOverview()
	if m.DiscoveryEnabled() || scope.Selected != link.String() || scope.Subnet != subnet || len(scope.Recent) != 2 || len(events) != 1 || scope.IntervalSeconds != 60 {
		t.Fatal("paused settings lost", scope, events)
	}
	if err := m.SetDiscovery(true); err != nil {
		t.Fatal(err)
	}
	available = false
	m = start(true)
	if m.DiscoveryEnabled() || m.SetDiscovery(true) == nil {
		t.Fatal("unavailable saved link broadened")
	}
	available = true
	m = start(true)
	if m.DiscoveryEnabled() {
		t.Fatal("resumed after reconnect")
	}
	if err := m.SetDiscovery(true); err != nil {
		t.Fatal(err)
	}
	if start(false).DiscoveryEnabled() {
		t.Fatal("startup pause ignored")
	}
	if err := os.WriteFile(db.Path()+".discovery", []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	svc := discovery.NewService(&discovery.LAN{})
	svc.SetEnabled(true)
	if _, err := New(Config{Store: db, Keyring: ring, Discovery: svc}); err == nil || svc.Enabled() {
		t.Fatal("invalid saved state failed open")
	}
}

func TestManualCandidateResolution(t *testing.T) {
	m, _, db := newTestManager(t)
	a := domain.DiscoveryLead{ID: "a", State: domain.LeadPending, Address: "192.0.2.1", Hostname: "work.local", DiscoveredAt: time.Now().UTC()}
	b := a
	b.ID = "b"
	b.Address = "192.0.2.2"
	b.Alias = "Lab"
	b.Group = "Studio"
	for _, l := range []domain.DiscoveryLead{a, b} {
		if err := db.SaveLead(l); err != nil {
			t.Fatal(err)
		}
	}
	db.SetAuditFault(os.ErrPermission)
	if m.MergeLeads("a", "b") == nil {
		t.Fatal("unrecorded merge")
	}
	db.SetAuditFault(nil)
	if err := m.MergeLeads("a", "b"); err != nil {
		t.Fatal(err)
	}
	kept, err := db.Lead("a")
	if err != nil || kept.Address != a.Address || kept.Alias != b.Alias || kept.Group != b.Group || kept.State != domain.LeadPending {
		t.Fatal(kept, err)
	}
	if m.MergeLeads("a", "b") == nil {
		t.Fatal("replayed merge")
	}
	if _, err = m.RestoreLead("b"); err != nil {
		t.Fatal(err)
	}
	b.State = domain.LeadAdopted
	if err = db.SaveLead(b); err != nil {
		t.Fatal(err)
	}
	if m.MergeLeads("a", "b") == nil {
		t.Fatal("merged an adopted candidate")
	}
}

func TestPinnedCredentialMaintenance(t *testing.T) {
	ctx := context.Background()
	m, s, w := routerFixture(t, true)
	result, err := m.InstallKeyWithPassword(ctx, w.DeviceID, []byte("fixture-only"))
	if err != nil {
		t.Fatal(err)
	}
	d := result.Device
	q := Maintenance{Confirm: true, Address: d.Address, Port: d.Port, Username: d.Username, Pin: d.HostKeyFingerprint, Public: d.PublicKey}
	before := s.ExecCount()
	secret := []byte("fixture-only")
	if err = m.MaintainSSH(ctx, d.ID, q, secret); err != nil || !bytes.Equal(secret, make([]byte, len(secret))) {
		t.Fatal("update failed", err)
	}
	if m.MaintainSSH(ctx, d.ID, q, []byte("invalid")) == nil {
		t.Fatal("invalid login accepted")
	}
	pass, err := m.savedRootPassword(ctx, d)
	if err != nil || string(pass) != "fixture-only" || s.ExecCount() != before {
		t.Fatal("failed login changed saved password or executed command", err)
	}
	other, err := testssh.New(testssh.Options{Username: "root", OpenWrt: true, AuthorizedKeysPath: s.AuthorizedKeysPath()})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	q.NextAddress, q.NextPort = other.Host()
	if m.MaintainSSH(ctx, d.ID, q, nil) == nil {
		t.Fatal("accepted other host")
	}
	orig, err := m.Device(d.ID)
	if err != nil || orig.Port != d.Port {
		t.Fatal("lost binding", err)
	}
	if state, err := m.store.RootPasswordState(d.ID); err != nil || state != store.RootSaved {
		t.Fatal("lost password")
	}
	// Only the fixture address changes. No resolver or LAN access.
	orig.Port++
	if err = m.store.SaveDevice(orig); err != nil {
		t.Fatal(err)
	}
	q.Port = orig.Port
	q.NextAddress, q.NextPort = s.Host()
	if err = m.MaintainSSH(ctx, d.ID, q, nil); err != nil {
		t.Fatal("rebind", err)
	}
	if state, err := m.store.RootPasswordState(d.ID); err != nil || state != "" {
		t.Fatal("password followed endpoint")
	}
	if m.MaintainSSH(ctx, d.ID, q, nil) == nil {
		t.Fatal("replayed endpoint change")
	}
}

func TestRootPasswordSurvivesDeviceKeyRotation(t *testing.T) {
	m, _, w := routerFixture(t, true)
	ctx := context.Background()
	result, err := m.InstallLocalKey(ctx, w.DeviceID, []byte("fixture-only"), PasswordRemember, w.HostKeyFingerprint)
	if err != nil {
		t.Fatal(err)
	}
	old := result.Device
	if err = m.RotateKey(ctx, old.ID, old.HostKeyFingerprint, old.PublicKey); err != nil {
		t.Fatal(err)
	}
	d, err := m.Device(old.ID)
	if err != nil || d.KeyRef == old.KeyRef {
		t.Fatal("unchanged reference", err)
	}
	if _, err = m.savedRootPassword(ctx, old); err == nil {
		t.Fatal("old binding accepted")
	}
	pass, err := m.savedRootPassword(ctx, d)
	if err != nil || string(pass) != "fixture-only" {
		t.Fatal("password not rebound", err)
	}
}

func TestScanPreservesFirstObservation(t *testing.T) {
	m, _, _ := newTestManager(t)
	m.discovery = discovery.NewService(discovery.NewStatic(discovery.Lead{Address: "192.0.2.17", Hostname: "test.example", Port: 22, Source: "mdns"}))
	if err := m.SetDiscovery(true); err != nil {
		t.Fatal(err)
	}
	first := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	now := first
	m.now = func() time.Time { return now }
	if _, err := m.Scan(context.Background()); err != nil {
		t.Fatal(err)
	}
	now = first.Add(time.Hour)
	leads, err := m.Scan(context.Background())
	if err != nil || len(leads) != 1 || !leads[0].DiscoveredAt.Equal(first) || !leads[0].LastDiscoveredAt.Equal(now) {
		t.Fatal("discovery history lost", err)
	}
}
