package onboarding

import (
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"unicode"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/store"
)

type Registration struct {
	Alias   string `json:"alias"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	User    string `json:"user"`
	OS      string `json:"os"`
	Group   string `json:"group"`
}

var importAccount = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}\$?$`)
var importHost = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,252}$`)

// ImportSSH creates only untrusted local records. No lookups or connections.
func (m *Manager) ImportSSH(rows []Registration) error {
	if len(rows) == 0 || len(rows) > 50 {
		return ErrInvalidInput
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var devices []domain.OnboardDevice
	var events []domain.AuditEvent
	for _, r := range rows {
		_, ipErr := netip.ParseAddr(r.Address)
		if (!importHost.MatchString(r.Address) && ipErr != nil) || !importAccount.MatchString(r.User) || r.Port <= 0 || len([]rune(r.Alias)) > 80 || len([]rune(r.Group)) > 80 || strings.IndexFunc(r.Alias+r.Group, unicode.IsControl) >= 0 {
			return ErrInvalidInput
		}
		d, err := m.buildDevice(AddRequest{Alias: r.Alias, Address: r.Address, Port: r.Port, Username: r.User, Group: r.Group, OSFamily: r.OS, Protocol: domain.ProtocolSSH.String()})
		if err != nil {
			return err
		}
		devices = append(devices, d)
		events = append(events, m.auditEvent("device_add", &d, domain.AuditDecisionAutoAllowed, domain.ResultOK, "operator imported an SSH device; host key not verified yet"))
	}
	err := m.store.RegisterSSH(devices, events)
	if errors.Is(err, store.ErrImportConflict) {
		return ErrInvalidState
	}
	return err
}

func (m *Manager) MergeLeads(keepID, otherID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	keep, err := m.store.Lead(keepID)
	if err != nil {
		return ErrInvalidInput
	}
	other, err := m.store.Lead(otherID)
	if err != nil || keep.ID == other.ID || keep.State != domain.LeadPending || other.State != domain.LeadPending || keep.ProtocolHint != other.ProtocolHint {
		return ErrInvalidState
	}
	name := func(h string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), ".")) }
	if (keep.Address == "" || keep.Address != other.Address) && (name(keep.Hostname) == "" || name(keep.Hostname) != name(other.Hostname)) {
		return ErrInvalidInput
	}
	event := m.auditEvent("lead_merge", nil, domain.AuditDecisionAutoAllowed, domain.ResultOK, "operator kept a pending candidate and archived a duplicate without transferring trust")
	return m.store.MergeLeads(keep, other, event)
}
