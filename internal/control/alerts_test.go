package control

import (
	"context"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/executor"
	"testing"
)

func TestAlertTransitions(t *testing.T) {
	m, _, srv, d := inspectionFixture(t)
	view, _ := m.Inspection(d.ID)
	q := AlertRequest{Version: view.Version, Action: "save", Rules: AlertRules{CPU: 101}}
	if _, err := m.ChangeAlerts(d.ID, q); err == nil {
		t.Fatal("bad threshold")
	}
	q.Rules = AlertRules{CPU: 50, Link: true, Services: true}
	a, err := m.ChangeAlerts(d.ID, q)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.ChangeAlerts(d.ID, q); err == nil {
		t.Fatal("stale save")
	}
	refresh := func() *Alerts {
		if err := m.RefreshInspection(context.Background(), d.ID, view.Version); err != nil {
			t.Fatal(err)
		}
		v, _ := m.Inspection(d.ID)
		return v.Alerts
	}
	refresh()
	b := refresh()
	if b.Unread != 1 || !b.Active["cpu"] || len(b.Events) != 1 {
		t.Fatal(b)
	}
	q.Action = "ack"
	q.Revision = a.Revision
	if _, err = m.ChangeAlerts(d.ID, q); err == nil {
		t.Fatal("ack without latest")
	}
	q.Latest = b.Events[0].ID
	b, err = m.ChangeAlerts(d.ID, q)
	if err != nil || b.Unread != 0 || !b.Active["cpu"] {
		t.Fatal(b, err)
	}
	srv.SetOutput(executor.SystemHealthCommand(false), "time0 10\ncpu0 20 0 0 50 0 0 0 0\ntime1 11\ncpu1 21 0 0 60 0 0 0 0\ncores 2\nload 1 1 1\nMemTotal: 1000\ndone\n")
	b = refresh()
	if b.Unread != 1 || len(b.Active) != 0 || b.Events[0].Raised {
		t.Fatal(b)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p := &plan{device: d, lane: m.inspections[d.ID], sshStatus: domain.ReachabilityOffline}
	for _, state := range []domain.Reachability{domain.ReachabilityOffline, domain.ReachabilityUnknown, domain.ReachabilityOffline, domain.ReachabilityOnline} {
		p.sshStatus = state
		m.observeAlerts(p, domain.CallResult{}, m.clock().UnixMilli())
	}
	if got := m.alertsLocked(d); got.Unread != 3 || got.Events[0].Raised || got.Events[0].Key != "link" {
		t.Fatal(got)
	}
	d.Port++
	if got := m.alertsLocked(d); got.Unread != 0 || got.Rules.Link {
		t.Fatal("different endpoint inherited alerts")
	}
}

func TestOwnerInventory(t *testing.T) {
	m, _, srv, d := inspectionFixture(t)
	v, _ := m.Inspection(d.ID)
	srv.SetOutput(executor.InventoryCommand, "HT_INFO\nkernel Linux\nunknown private\nnic lan up 1500\nsocket tcp *:80 *:* LISTEN\nHT_END\n")
	q := ServiceRequest{Version: v.Version, Action: "inventory"}
	out, err := m.ManageService(context.Background(), d.ID, q)
	if err != nil || out.Outcome != "listed" || len(out.Inventory) != 3 {
		t.Fatal(out, err)
	}
	q.Name = "extra"
	if _, err = m.ManageService(context.Background(), d.ID, q); err == nil || srv.ExecCountFor(executor.InventoryCommand) != 1 {
		t.Fatal("mutable input")
	}
}

func TestMultipleThresholdsAndRetention(t *testing.T) {
	m, _, _, d := inspectionFixture(t)
	v, _ := m.Inspection(d.ID)
	q := AlertRequest{Version: v.Version, Action: "save", Rules: AlertRules{Services: true, Disk: 80, Battery: 20, Memory: 70, Temp: 72}}
	if _, err := m.ChangeAlerts(d.ID, q); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	p := &plan{device: d, service: "a", lane: &inspectionLane{}}
	data := map[string]any{"health": domain.SystemHealth{CPUTempC: new(72.0), BatteryPercent: new(int64(15)), MemoryTotalKiB: 100, MemoryAvailableKiB: new(int64(30))}, "volumes": []map[string]any{{"mount": "/", "usedPercent": 81}}, "service": map[string]any{"state": "inactive"}}
	m.observeAlerts(p, domain.CallResult{OK: true, Data: data}, 1)
	m.observeAlerts(p, domain.CallResult{OK: true}, 2)
	got := m.alertsLocked(d)
	m.mu.Unlock()
	if len(got.Active) != 5 || got.Unread != 5 {
		t.Fatal(got)
	}
	q.Action = "clear"
	q.Latest = got.Events[0].ID
	q.Revision = got.Revision
	got, err := m.ChangeAlerts(d.ID, q)
	if err != nil || len(got.Events) != 0 || len(got.Active) != 5 {
		t.Fatal(got, err)
	}
	for i := range 100 {
		got.observe(int64(i), "cpu", 99, 50, i%2 == 0)
	}
	if len(got.Events) != 64 || got.Unread != 64 || got.Events[0].At != 99 {
		t.Fatal("retention")
	}
}
