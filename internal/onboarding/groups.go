package onboarding

import (
	"errors"
	"strings"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/store"
)

// GroupTarget is an operator's snapshot. An explicit empty group means ungrouped.
type GroupTarget struct {
	ID    string  `json:"id"`
	Alias string  `json:"alias"`
	Group *string `json:"group"`
}

func (m *Manager) MoveGroup(targets []GroupTarget, group string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	group = strings.TrimSpace(group)
	if len(targets) == 0 || len(targets) > 50 || len([]rune(group)) > 80 {
		return 0, ErrInvalidInput
	}
	seen := map[string]bool{}
	var devices []domain.OnboardDevice
	var events []domain.AuditEvent
	for _, t := range targets {
		if t.ID == "" || t.Group == nil || seen[t.ID] {
			return 0, ErrInvalidInput
		}
		seen[t.ID] = true
		d, err := m.load(t.ID)
		if err != nil {
			return 0, err
		}
		if d.Adoption == domain.AdoptionRevoked || d.Alias != t.Alias || d.Group != *t.Group {
			return 0, ErrInvalidState
		}
		if d.Group == group {
			continue
		}
		devices = append(devices, d)
		events = append(events, m.auditEvent("device_metadata", &d, domain.AuditDecisionAutoAllowed, domain.ResultOK, "operator updated device group"))
	}
	if len(devices) == 0 {
		return 0, nil
	}
	if err := m.store.MoveGroup(devices, group, events); err != nil {
		if errors.Is(err, store.ErrGroupChanged) {
			return 0, ErrInvalidState
		}
		return 0, err
	}
	return len(devices), nil
}
