package control

import (
	"crypto/rand"
	"encoding/json"
	"os"
	"strings"

	"github.com/lba0zi/hometower/internal/domain"
)

// Owner-only, bounded transition log. No credentials, output or peer addresses.
type AlertRules struct {
	CPU      int  `json:"cpu"`
	Memory   int  `json:"memory"`
	Temp     int  `json:"temp"`
	Disk     int  `json:"disk"`
	Battery  int  `json:"battery"`
	Link     bool `json:"link"`
	Services bool `json:"services"`
}
type AlertEvent struct {
	ID     string  `json:"id"`
	At     int64   `json:"at"`
	Key    string  `json:"key"`
	Value  float64 `json:"value"`
	Limit  int     `json:"limit"`
	Raised bool    `json:"raised"`
}
type Alerts struct {
	Revision string          `json:"revision"`
	Rules    AlertRules      `json:"rules"`
	Events   []AlertEvent    `json:"events"`
	Active   map[string]bool `json:"active"`
	Unread   int             `json:"unread"`
	Error    bool            `json:"error,omitempty"`
}
type AlertRequest struct {
	Action   string     `json:"action"`
	Version  string     `json:"version"`
	Revision string     `json:"revision"`
	Rules    AlertRules `json:"rules"`
	Latest   string     `json:"latest"`
}

func (m *Manager) alertPath(d domain.OnboardDevice) string {
	return m.store.Path() + ".alerts-" + deviceScope(d)
}
func (m *Manager) alertsLocked(d domain.OnboardDevice) *Alerts {
	a := &Alerts{Active: map[string]bool{}, Events: []AlertEvent{}}
	path := m.alertPath(d)
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return a
	}
	if err == nil && st.Mode().IsRegular() && st.Size() < 131072 {
		raw, e := os.ReadFile(path)
		if e == nil && json.Unmarshal(raw, a) == nil && a.Active != nil && len(a.Events) <= 64 {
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
		old := a.Rules
		for k := range a.Active {
			if k == "cpu" && r.CPU != old.CPU || k == "memory" && r.Memory != old.Memory || k == "battery" && r.Battery != old.Battery || k == "temp" && r.Temp != old.Temp || k == "link" && !r.Link || strings.HasPrefix(k, "disk:") && r.Disk != old.Disk || strings.HasPrefix(k, "service:") && !r.Services {
				delete(a.Active, k)
			}
		}
		a.Rules = r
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
		return
	}
	if raised {
		a.Active[key] = true
	} else {
		delete(a.Active, key)
	}
	a.Events = append([]AlertEvent{{rand.Text(), at, key, value, limit, raised}}, a.Events[:min(63, len(a.Events))]...)
	a.Unread = min(64, a.Unread+1)
}
func (m *Manager) observeAlerts(p *plan, res domain.CallResult, at int64) {
	a := m.alertsLocked(p.device)
	if a.Error || a.Rules == (AlertRules{}) {
		return
	}
	r := a.Rules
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
	if len(a.Events) > 0 && a.Events[0].ID != last {
		p.lane.alertFailed = m.writeRegistry(m.alertPath(p.device), a, p.device.Code, "alerts_transition", "inspection alert state changed") != nil
	}
}
