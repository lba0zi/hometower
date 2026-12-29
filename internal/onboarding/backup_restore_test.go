package onboarding

import (
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/backup"
	"github.com/lba0zi/hometower/internal/discovery"
	"github.com/lba0zi/hometower/internal/keyring"
	"github.com/lba0zi/hometower/internal/store"
)

func TestOfflineBackupDiscoveryRestore(t *testing.T) {
	base := t.TempDir()
	src, dest, out := filepath.Join(base, "source"), filepath.Join(base, "restored"), filepath.Join(base, "discovery.htb")
	pass := []byte("synthetic offline test passphrase")
	link := &net.IPNet{IP: net.IPv4(10, 1, 0, 8), Mask: net.CIDRMask(24, 32)}
	subnet := net.IPv4(10, 1, 0, 0).String() + "/27"
	start := func(dir string, enabled bool) (*Manager, *store.Store) {
		t.Helper()
		db, e := store.OpenInDir(dir)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = db.Close() })
		// Use only synthetic link metadata. No scanner is started.
		svc := discovery.NewService(&discovery.LAN{LocalNetworks: func() ([]*net.IPNet, []net.IP) {
			return []*net.IPNet{link}, nil
		}})
		svc.SetEnabled(enabled)
		m, e := New(Config{Store: db, Keyring: keyring.NewMemory(), Discovery: svc})
		if e != nil {
			t.Fatal(e)
		}
		return m, db
	}
	m, db := start(src, false)
	interval := 120
	if e := m.SetDiscoveryScope(link.String(), "", &interval); e != nil {
		t.Fatal(e)
	}
	m.watch.add("new", "lead-demo", "", time.Now())
	interval = 60
	if e := m.SetDiscoveryScope(link.String(), subnet, &interval); e != nil {
		t.Fatal(e)
	}
	if e := db.Close(); e != nil {
		t.Fatal(e)
	}
	if e := backup.Create(src, out, pass); e != nil {
		t.Fatal(e)
	}
	if e := backup.Verify(out, pass); e != nil {
		t.Fatal(e)
	}
	if e := backup.Restore(out, dest, pass); e != nil {
		t.Fatal(e)
	}
	restored, _ := start(dest, true)
	scope, events := restored.DiscoveryOverview()
	if restored.DiscoveryEnabled() || scope.Selected != link.String() || scope.Subnet != subnet || len(scope.Recent) != 2 || len(events) != 1 || scope.IntervalSeconds != interval {
		t.Fatal("restored discovery settings differ", scope, events)
	}
}
