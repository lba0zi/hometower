package control

import (
	"context"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/executor"
	"github.com/lba0zi/hometower/internal/sshclient"
	"net"
	"syscall"
	"testing"
	"time"
)

func TestReachabilityFromSSH(t *testing.T) {
	m, db, srv, d := inspectionFixture(t)
	now := time.Now().UTC()
	m.now = func() time.Time { return now }
	d.Reachability = domain.ReachabilityOnline
	d.LastSeen = now.Add(-time.Hour)
	if err := db.SaveDevice(d); err != nil {
		t.Fatal(err)
	}
	v, _ := m.Inspection(d.ID)
	check := func(want domain.Reachability) {
		t.Helper()
		cards, err := m.InspectionCards([]domain.OnboardDevice{d})
		if err != nil || cards[d.ID].Reachability != want {
			t.Fatalf("card %v want %v: %v", cards[d.ID].Reachability, want, err)
		}
		detail, err := m.Inspection(d.ID)
		if err != nil || detail.Reachability != want {
			t.Fatalf("detail %v %v", detail, err)
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.agentReachabilityLocked(d) != want {
			t.Fatal("MCP mismatch")
		}
	}
	refresh := func() {
		t.Helper()
		if err := m.RefreshInspection(context.Background(), d.ID, v.Version); err != nil {
			t.Fatal(err)
		}
	}
	check(domain.ReachabilityUnknown)
	if srv.Logins() != 0 {
		t.Fatal("inventory made a connection")
	}
	real := m.exec
	var cause error = syscall.EHOSTUNREACH
	m.exec = executor.New(executor.Options{Dial: func(context.Context, sshclient.Config) (*sshclient.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: cause}
	}})
	refresh()
	check(domain.ReachabilityOffline)
	cause = syscall.ECONNREFUSED
	refresh()
	check(domain.ReachabilityUnknown)
	cause = syscall.ETIMEDOUT
	_, err := m.ManageService(context.Background(), d.ID, ServiceRequest{Version: v.Version, Action: "logs"})
	if err != nil {
		t.Fatal(err)
	}
	check(domain.ReachabilityOffline)
	m.exec = real
	srv.SetOutput(executor.ProcessListCommand, "unparseable")
	out, err := m.ManageService(context.Background(), d.ID, ServiceRequest{Version: v.Version, Action: "processes"})
	if err != nil || out.Outcome != "failed" {
		t.Fatal(out, err)
	}
	check(domain.ReachabilityOnline)
	now = now.Add(11 * time.Minute)
	check(domain.ReachabilityUnknown)
	refresh()
	check(domain.ReachabilityOnline)
	stored, _ := db.Device(d.ID)
	if !stored.LastSeen.Equal(d.LastSeen) {
		t.Fatal("mutated enrollment")
	}
}
func TestReachabilityFreshness(t *testing.T) {
	m, _, _, d := inspectionFixture(t)
	now := time.Now().UTC()
	m.now = func() time.Time { return now }
	m.mu.Lock()
	defer m.mu.Unlock()
	s := domain.InspectionSchedule{Settings: domain.InspectionSettings{Mode: "eco", SystemSeconds: 1800}}
	d.LastSeen = now.Add(-time.Minute)
	d.Reachability = domain.ReachabilityOnline
	if m.reachabilityLocked(d, s) != domain.ReachabilityOnline {
		t.Fatal("recent verification")
	}
	s.Backoff = 3600
	if m.reachabilityLocked(d, s) != domain.ReachabilityUnknown {
		t.Fatal("backoff on restart")
	}
	lane := m.laneLocked(d)
	lane.contact = contactEvidence{now, domain.ReachabilityOffline}
	now = now.Add(time.Second)
	d.LastSeen = now
	s.Backoff = 0
	if m.reachabilityLocked(d, s) != domain.ReachabilityOnline {
		t.Fatal("verification should supersede failure")
	}
	lane.contact = contactEvidence{now, domain.ReachabilityOnline}
	now = now.Add(31 * time.Minute)
	if m.reachabilityLocked(d, s) != domain.ReachabilityOnline {
		t.Fatal("eco")
	}
	changed := d
	changed.HostKeyFingerprint += "x"
	if m.reachabilityLocked(changed, s) != domain.ReachabilityUnknown {
		t.Fatal("binding")
	}
	now = now.Add(30 * time.Minute)
	if m.reachabilityLocked(d, s) != domain.ReachabilityUnknown {
		t.Fatal("expiry")
	}
}
