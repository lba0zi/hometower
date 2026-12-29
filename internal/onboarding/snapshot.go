package onboarding

import (
	"net"
	"strings"

	"github.com/lba0zi/hometower/internal/discovery"
	"github.com/lba0zi/hometower/internal/domain"
)

func managedAddresses(devices []domain.OnboardDevice) map[string]bool {
	out := map[string]bool{}
	for _, d := range devices {
		if d.Adoption == domain.AdoptionManaged {
			out[d.Address] = true
		}
	}
	return out
}

// History is a reversible presentation filter. Never delete, merge or assign
// identity by address. A fresh different endpoint remains available to review.
func historyIDs(leads []domain.DiscoveryLead, scope discovery.Scope, managed map[string]bool) []string {
	var networks []*net.IPNet
	for _, n := range scope.Networks {
		if scope.Selected != "" && scope.Selected != n.ID {
			continue
		}
		id := n.ID
		if scope.Subnet != "" {
			id = scope.Subnet
		}
		for _, cidr := range strings.Split(id, ",") {
			if _, subnet, err := net.ParseCIDR(strings.TrimSpace(cidr)); err == nil {
				networks = append(networks, subnet)
			}
		}
	}
	var ids []string
	for _, l := range leads {
		onLAN := scope.Networks == nil
		for _, n := range networks {
			if n.Contains(net.ParseIP(l.Address)) {
				onLAN = true
				break
			}
		}
		fresh := scope.Last != nil && l.LastDiscoveredAt.Equal(scope.Last.At)
		if !onLAN || l.State != domain.LeadPending || (!fresh && (managed[l.Address] || scope.Last != nil)) {
			ids = append(ids, l.ID)
		}
	}
	return ids
}

func (m *Manager) DiscoverySnapshot() ([]domain.DiscoveryLead, discovery.Scope, []Change, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	scope, changes := m.overview()
	leads, err := m.store.Leads()
	if err != nil {
		return nil, scope, nil, err
	}
	devices, err := m.store.Devices()
	if err != nil {
		return nil, scope, nil, err
	}
	scope.History = historyIDs(leads, scope, managedAddresses(devices))
	return leads, scope, changes, nil
}
