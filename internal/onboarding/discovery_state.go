package onboarding

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/lba0zi/hometower/internal/discovery"
)

// Deliberately independent of the migration version. Contains only local
// selections and bounded lead IDs, never SSH secrets or raw network packets.
type watchState struct {
	Version int
	Paused  bool
	Active  discovery.Selection
	Recent  []discovery.Selection
	Last    *discovery.Summary
	Changes []Change
}

func (m *Manager) saveWatchLocked(enabled bool) error {
	if m.discovery == nil {
		return nil
	}
	l, ok := m.discovery.Provider().(*discovery.LAN)
	if !ok {
		return nil
	}
	scope := l.Scope()
	state := watchState{Version: 1, Paused: !enabled, Active: discovery.Selection{Network: scope.Selected, Subnet: scope.Subnet, Seconds: int(m.watch.interval / time.Second)}, Recent: m.watch.recent, Last: m.watch.last, Changes: m.watch.changes}
	if state.Active.Seconds == 0 {
		state.Active.Seconds = int(discovery.DefaultInterval / time.Second)
	}
	name := m.store.Path() + ".discovery"
	f, err := os.CreateTemp(filepath.Dir(name), ".discovery-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(state)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), name)
}

func (m *Manager) loadWatch() error {
	if m.discovery == nil {
		return nil
	}
	l, ok := m.discovery.Provider().(*discovery.LAN)
	if !ok {
		return nil
	}
	enabled := m.discovery.Enabled()
	m.discovery.SetEnabled(false)
	name := m.store.Path() + ".discovery"
	info, err := os.Lstat(name)
	if os.IsNotExist(err) {
		if enabled {
			m.discovery.SetEnabled(true)
			return nil
		}
		return m.saveWatchLocked(false)
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 128<<10 {
		return ErrInvalidState
	}
	b, err := os.ReadFile(name)
	var state watchState
	if err != nil || json.Unmarshal(b, &state) != nil || state.Version != 1 || len(state.Changes) > 40 || len(state.Recent) > 12 || !state.Active.Valid() {
		return ErrInvalidState
	}
	for _, p := range state.Recent {
		if !p.Valid() {
			return ErrInvalidState
		}
	}
	for _, change := range state.Changes {
		switch change.Kind {
		case "new", "returned", "missing", "moved":
		default:
			return ErrInvalidState
		}
		if change.ID > m.watch.seq {
			m.watch.seq = change.ID
		}
	}
	m.watch.recent = state.Recent
	m.watch.interval = time.Duration(state.Active.Seconds) * time.Second
	m.watch.updates = make(chan time.Duration, 1)
	m.watch.updates <- m.watch.interval
	m.watch.changes, m.watch.last = state.Changes, state.Last
	if err = l.RestoreSelection(state.Active); err != nil {
		return ErrInvalidState
	}
	// A startup opt-out, a persisted pause or an unavailable link wins.
	if enabled && !state.Paused && l.Available() {
		m.discovery.SetEnabled(true)
		return nil
	}
	if !state.Paused {
		return m.saveWatchLocked(false)
	}
	return nil
}
