package onboarding

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/discovery"
	"github.com/lba0zi/hometower/internal/domain"
)

func TestDiscoveryChanges(t *testing.T) {
	m, _, _ := newTestManager(t)
	mock := discovery.NewStatic(discovery.Lead{Address: "192.0.2.21", Hostname: "media.example", Port: 22, Source: "mdns"})
	m.discovery = discovery.NewService(mock)
	m.SetDiscovery(true)
	scan := func() {
		t.Helper()
		if _, err := m.Scan(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	scan()
	scan()
	_, changes := m.DiscoveryOverview()
	if len(changes) != 1 || changes[0].Kind != "new" {
		t.Fatal(changes)
	}
	mock.SetError(errors.New("incomplete"))
	if _, err := m.Scan(context.Background()); err == nil {
		t.Fatal("missing failure")
	}
	if len(m.watch.changes) != 1 {
		t.Fatal("failure counted")
	}
	m.SetDiscovery(false)
	_, changes = m.DiscoveryOverview()
	if len(changes) != 1 || len(m.watch.misses) != 0 {
		t.Fatal("pause must retain recent events but clear missed rounds")
	}
}

func TestMissHysteresisAndAmbiguousMoves(t *testing.T) {
	l := domain.DiscoveryLead{ID: "a", Address: "192.0.2.10", Hostname: "nas.example", ServiceType: "ssh", MACPrefix: "10:20:30", State: domain.LeadPending}
	old := map[string]domain.DiscoveryLead{"a": l}
	var w discoveryWatch
	step := func(seen, prior map[string]domain.DiscoveryLead) { w.observe(seen, prior, time.Now(), nil) }
	step(old, old)
	step(nil, old)
	step(nil, old)
	if len(w.changes) != 0 {
		t.Fatal("early absence")
	}
	step(nil, old)
	step(nil, old)
	step(old, old)
	if len(w.changes) != 2 || w.changes[0].Kind != "missing" || w.changes[1].Kind != "returned" {
		t.Fatal(w.changes)
	}
	l.Address = "192.0.2.11"
	l.ID = "b"
	step(map[string]domain.DiscoveryLead{"b": l}, old)
	if w.changes[2].Kind != "moved" || w.changes[2].Previous != "a" {
		t.Fatal(w.changes)
	}
	w.reset()
	step(old, old)
	step(map[string]domain.DiscoveryLead{"b": l, "c": l}, old)
	for _, e := range w.changes {
		if e.Kind == "moved" {
			t.Fatal("ambiguous match")
		}
	}
}
