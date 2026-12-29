package control

import (
	"crypto/rand"
	"encoding/json"
	"maps"
	"os"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/lba0zi/hometower/internal/domain"
)

// Owner-only, bounded transition log. No credentials, output or peer addresses.
type AlertRules struct {
	Days        int    `json:"days,omitempty"`
	Delay       int    `json:"delay,omitempty"`
	Maintenance bool   `json:"maintenance,omitempty"`
	Webhook     bool   `json:"webhook,omitempty"`
	Asset       string `json:"asset,omitempty"`
	Tags        string `json:"tags,omitempty"`
	Memo        string `json:"memo,omitempty"`
	CPU         int    `json:"cpu"`
	Memory      int    `json:"memory"`
	Temp        int    `json:"temp"`
	Disk        int    `json:"disk"`
	Battery     int    `json:"battery"`
	Link        bool   `json:"link"`
	Services    bool   `json:"services"`
}
type AlertEvent struct {
	Muted  bool    `json:"muted,omitempty"`
	Level  string  `json:"level,omitempty"`
	ID     string  `json:"id"`
	At     int64   `json:"at"`
	Key    string  `json:"key"`
	Value  float64 `json:"value"`
	Limit  int     `json:"limit"`
	Raised bool    `json:"raised"`
}
type Alerts struct {
	Pending       map[string]int64 `json:"pending,omitempty"`
	MuteUntil     int64            `json:"muteUntil,omitempty"`
	HookAvailable bool             `json:"hookAvailable,omitempty"`
	Revision      string           `json:"revision"`
	Rules         AlertRules       `json:"rules"`
	Events        []AlertEvent     `json:"events"`
	Active        map[string]bool  `json:"active"`
	Unread        int              `json:"unread"`
	Error         bool             `json:"error,omitempty"`
}
type AlertRequest struct {
	ConfirmPrune bool       `json:"confirmPrune"`
	Action       string     `json:"action"`
	Version      string     `json:"version"`
	Revision     string     `json:"revision"`
	Rules        AlertRules `json:"rules"`
	Latest       string     `json:"latest"`
}

func (m *Manager) alertPath(d domain.OnboardDevice) string {
	return m.store.Path() + ".alerts-" + deviceScope(d)
}
func (m *Manager) alertsLocked(d domain.OnboardDevice) *Alerts {
	a := &Alerts{HookAvailable: alertHook() != "", Active: map[string]bool{}, Events: []AlertEvent{}}
	path := m.alertPath(d)
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return a
	}
	if err == nil && st.Mode().IsRegular() && st.Size() < 131072 {
		raw, e := os.ReadFile(path)
		if e == nil && json.Unmarshal(raw, a) == nil && a.Active != nil && len(a.Events) <= 64 {
			a.HookAvailable = alertHook() != ""
			return a
		}
	}
	return &Alerts{Error: true}
}
func (m *Manager) ChangeAlerts(id string, q AlertRequest) (*Alerts, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, err := m.store.Device(id)
	if err != nil || !serviceAllowed(d) || m.stop {
		return nil, ErrPolicyChanged
	}
	s, err := m.store.Inspection(id)
	v, e := m.store.PolicyVersion()
	a := m.alertsLocked(d)
	if err != nil || e != nil || q.Version != s.Revision+":"+v || a.Error || a.Revision != q.Revision {
		return nil, ErrPolicyChanged
	}
	switch q.Action {
	case "save":
		r := q.Rules
		for _, n := range []int{r.CPU, r.Memory, r.Disk, r.Battery} {
			if n < 0 || n > 100 {
				return nil, ErrInvalidInput
			}
		}
		if r.Temp < 0 || r.Temp > 150 {
			return nil, ErrInvalidInput
		}
		if r.Delay < 0 || r.Delay > 1440 || r.Days < 0 || r.Days > 30 || (r.Webhook && !a.HookAvailable && !a.Rules.Webhook) || len(r.Asset) > 256 || len(r.Tags) > 512 || len(r.Memo) > 2048 || strings.IndexFunc(r.Asset+r.Tags+r.Memo, unicode.IsControl) >= 0 {
			return nil, ErrInvalidInput
		}
		old := a.Rules
		currentDays := old.Days
		if currentDays == 0 {
			currentDays = 30
		}
		if r.Days > 0 && r.Days < currentDays && !q.ConfirmPrune {
			return nil, ErrInvalidInput
		}
		if old.Delay != r.Delay {
			a.Pending = nil
		}
		changed := func(k string) bool {
			return k == "cpu" && r.CPU != old.CPU || k == "memory" && r.Memory != old.Memory || k == "battery" && r.Battery != old.Battery || k == "temp" && r.Temp != old.Temp || k == "link" && !r.Link || strings.HasPrefix(k, "disk:") && r.Disk != old.Disk || strings.HasPrefix(k, "service:") && !r.Services
		}
		for k := range a.Pending {
			if changed(k) {
				delete(a.Pending, k)
			}
		}
		for k := range a.Active {
			if changed(k) {
				delete(a.Active, k)
			}
		}
		a.Rules = r
	case "mute":
		a.MuteUntil = m.clock().Add(time.Hour).UnixMilli()
	case "unmute":
		a.MuteUntil = 0
	case "ack", "clear":
		if len(a.Events) == 0 || q.Latest != a.Events[0].ID {
			return nil, ErrPolicyChanged
		}
		a.Unread = 0
		if q.Action == "clear" {
			a.Events = []AlertEvent{}
		}
	default:
		return nil, ErrInvalidInput
	}
	a.Revision = rand.Text()
	err = m.writeRegistry(m.alertPath(d), a, d.Code, "alerts_"+q.Action, "local inspection alerts")
	if l := m.inspections[id]; err == nil && l != nil {
		l.alertFailed = false
	}
	return a, err
}
func (a *Alerts) observe(at int64, key string, value float64, limit int, raised bool) {
	if limit == 0 || a.Active[key] == raised {
		delete(a.Pending, key)
		return
	}
	level := "recovered"
	if raised {
		if a.Rules.Delay > 0 {
			if a.Pending == nil {
				a.Pending = map[string]int64{}
			}
			since, ok := a.Pending[key]
			if !ok || since > at {
				a.Pending[key] = at
				return
			}
			if at-since < int64(a.Rules.Delay)*60000 {
				return
			}
		}
		level = "warning"
		if key == "link" || strings.HasPrefix(key, "service:") || key == "temp" || key == "battery" || value >= 95 {
			level = "critical"
		}
		a.Active[key] = true
	} else {
		delete(a.Active, key)
	}
	delete(a.Pending, key)
	muted := a.Rules.Maintenance || at < a.MuteUntil
	a.Events = append([]AlertEvent{{ID: rand.Text(), At: at, Key: key, Value: value, Limit: limit, Raised: raised, Muted: muted, Level: level}}, a.Events[:min(63, len(a.Events))]...)
	if !muted {
		a.Unread++
	}
	count := 0
	for _, ev := range a.Events {
		if !ev.Muted {
			count++
		}
	}
	a.Unread = min(a.Unread, count)
}
func (m *Manager) observeAlerts(p *plan, res domain.CallResult, at int64) {
	a := m.alertsLocked(p.device)
	if a.Error || a.Rules == (AlertRules{}) {
		return
	}
	r := a.Rules
	before := maps.Clone(a.Pending)
	var last string
	if len(a.Events) > 0 {
		last = a.Events[0].ID
	}
	if r.Link && (p.sshStatus == domain.ReachabilityOnline || p.sshStatus == domain.ReachabilityOffline) {
		a.observe(at, "link", 0, 1, p.sshStatus == domain.ReachabilityOffline)
	}
	if res.OK {
		for k, v := range resourceValues(res.Data) {
			n := 0
			switch k {
			case "cpu":
				n = r.CPU
			case "temp":
				n = r.Temp
			case "memory":
				n = r.Memory
			default:
				if strings.HasPrefix(k, "disk:") {
					n = r.Disk
				}
			}
			a.observe(at, k, v, n, v >= float64(n))
		}
		if h, ok := res.Data["health"].(domain.SystemHealth); ok && h.BatteryPercent != nil {
			a.observe(at, "battery", float64(*h.BatteryPercent), r.Battery, int(*h.BatteryPercent) <= r.Battery)
		}
		if svc, ok := res.Data["service"].(map[string]any); ok && r.Services && p.service != "" {
			if s, _ := svc["state"].(string); s == "active" || s == "inactive" || s == "failed" {
				a.observe(at, "service:"+p.service, 0, 1, s != "active")
			}
		}
	}
	if !maps.Equal(before, a.Pending) || len(a.Events) > 0 && a.Events[0].ID != last {
		p.lane.alertFailed = m.writeRegistry(m.alertPath(p.device), a, p.device.Code, "alerts_transition", "inspection alert state changed") != nil
		if !p.lane.alertFailed && r.Webhook {
			for _, ev := range a.Events {
				if ev.ID == last {
					break
				}
				if !ev.Muted {
					sendAlert(p.device.Code, ev)
				}
			}
		}
	}
}

type AlertEntry struct {
	Device string `json:"device"`
	AlertEvent
}

// The aggregate view contains only transitions. Rules, memos and addresses
// stay in the owner detail view. Never fetch inspection data over SSH here.
func (m *Manager) AlertHistory() ([]AlertEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stop {
		return nil, ErrPolicyChanged
	}
	devices, err := m.store.Devices()
	if err != nil {
		return nil, err
	}
	entries := []AlertEntry{}
	for _, d := range devices {
		if !serviceAllowed(d) {
			continue
		}
		a := m.alertsLocked(d)
		if a.Error {
			return nil, ErrPolicyChanged
		}
		for _, ev := range a.Events {
			entries = append(entries, AlertEntry{Device: d.ID, AlertEvent: ev})
		}
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].At > entries[j].At })
	return entries[:min(512, len(entries))], nil
}
