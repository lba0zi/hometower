package onboarding

import (
	"strings"
	"time"

	"github.com/lba0zi/hometower/internal/discovery"
	"github.com/lba0zi/hometower/internal/domain"
)

type Change struct {
	ID       uint64    `json:"id"`
	Kind     string    `json:"kind"`
	Lead     string    `json:"lead"`
	Previous string    `json:"previous,omitempty"`
	At       time.Time `json:"at"`
}
type discoveryWatch struct {
	recent            []discovery.Selection
	interval          time.Duration
	updates           chan time.Duration
	last              *discovery.Summary
	round, seq, epoch uint64
	misses            map[string]int
	changes           []Change
}

func (w *discoveryWatch) reset() {
	w.epoch++
	w.last = nil
	w.misses = nil
	w.changes = nil
}

func (w *discoveryWatch) add(kind, id, previous string, now time.Time) {
	w.seq++
	w.changes = append(w.changes, Change{w.seq, kind, id, previous, now})
	if len(w.changes) > 40 {
		w.changes = w.changes[len(w.changes)-40:]
	}
}

// Only an unambiguous hostname plus matching service and hardware prefix
// can suggest a move. Never transfer trust, credentials or even a label.
func moveKey(l domain.DiscoveryLead) string {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(l.Hostname)), ".")
	if h == "" || l.RandomizedMAC || l.MACPrefix == "" || l.ServiceType == "" {
		return ""
	}
	return strings.Join([]string{h, l.MACPrefix, l.ServiceType}, "\x00")
}

func (w *discoveryWatch) observe(seen, prior map[string]domain.DiscoveryLead, now time.Time, addresses map[string]bool) {
	if w.misses == nil {
		w.misses = map[string]int{}
	}
	old := map[string][]string{}
	current := map[string]int{}
	for _, l := range seen {
		current[moveKey(l)]++
	}
	for id, l := range prior {
		if key := moveKey(l); key != "" && l.State == domain.LeadAdopted && !addresses[l.Address] {
			old[key] = append(old[key], id)
		}
	}
	for id, n := range w.misses {
		l, ok := prior[id]
		if !ok || l.State != domain.LeadPending {
			delete(w.misses, id)
			continue
		}
		key := moveKey(l)
		if key != "" && n < 3 {
			old[key] = append(old[key], id)
		}
	}
	for id, l := range seen {
		if n, exists := w.misses[id]; exists {
			if n >= 3 {
				w.add("returned", id, "", now)
			}
		} else if _, stored := prior[id]; !stored {
			k := moveKey(l)
			if len(old[k]) == 1 && current[k] == 1 && prior[old[k][0]].Address != l.Address {
				w.add("moved", id, old[k][0], now)
				delete(w.misses, old[k][0])
			} else {
				w.add("new", id, "", now)
			}
		}
		w.misses[id] = 0
	}
	for id, n := range w.misses {
		if _, ok := seen[id]; ok || n >= 3 {
			continue
		}
		w.misses[id]++
		if n == 2 {
			w.add("missing", id, "", now)
		}
	}
}

func (m *Manager) DiscoveryOverview() (discovery.Scope, []Change) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.overview()
}
func (m *Manager) overview() (discovery.Scope, []Change) {
	var s discovery.Scope
	if m.discovery != nil {
		if l, ok := m.discovery.Provider().(*discovery.LAN); ok {
			s = l.Scope()
		}
	}
	s.Recent = append([]discovery.Selection(nil), m.watch.recent...)
	s.Last = m.watch.last
	s.IntervalSeconds = int(m.watch.interval / time.Second)
	if s.IntervalSeconds == 0 {
		s.IntervalSeconds = int(discovery.DefaultInterval / time.Second)
	}
	return s, append([]Change(nil), m.watch.changes...)
}

func (m *Manager) SelectNetwork(id string) error { return m.SetDiscoveryScope(id, "", nil) }

func (m *Manager) DiscoveryIntervals() <-chan time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.watch.updates == nil {
		m.watch.updates = make(chan time.Duration, 1)
	}
	return m.watch.updates
}

func (m *Manager) SetDiscoveryScope(id, subset string, seconds *int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.discovery == nil || m.discovery.Enabled() {
		return ErrInvalidState
	}
	if active, _ := m.discovery.Activity(); active {
		return ErrInvalidState
	}
	l, ok := m.discovery.Provider().(*discovery.LAN)
	if seconds != nil && (*seconds < 30 || *seconds > 86400) {
		return ErrInvalidInput
	}
	if !ok {
		return ErrInvalidInput
	}
	previous := l.Scope()
	if l.SelectSubnet(id, subset) != nil {
		return ErrInvalidInput
	}
	if seconds != nil {
		m.watch.interval = time.Duration(*seconds) * time.Second
		if m.watch.updates == nil {
			m.watch.updates = make(chan time.Duration, 1)
		}
		select {
		case <-m.watch.updates:
		default:
		}
		m.watch.updates <- m.watch.interval
	}
	if previous.Selected != id || previous.Subnet != subset {
		m.watch.epoch++
		m.watch.last = nil
		m.watch.misses = nil
	}
	if id != "" {
		choice := discovery.Selection{Network: id, Subnet: subset, Seconds: int(m.watch.interval / time.Second)}
		if choice.Seconds == 0 {
			choice.Seconds = int(discovery.DefaultInterval / time.Second)
		}
		recent := []discovery.Selection{choice}
		for _, p := range m.watch.recent {
			if len(recent) < 12 && (p.Network != id || p.Subnet != subset) {
				recent = append(recent, p)
			}
		}
		m.watch.recent = recent
	}
	return m.saveWatchLocked(false)
}
