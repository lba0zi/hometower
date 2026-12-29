package store

import (
	"errors"
	"net/netip"
	"strings"

	"github.com/lba0zi/hometower/internal/domain"
)

var ErrImportConflict = errors.New("store: invalid or duplicate registration")

func registrationHost(address string) string {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(address), "."))
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().String()
	}
	return host
}

// RegisterSSH commits a whole batch and its audit as one unit. Check for
// conflicting endpoints and generated IDs inside the transaction, including
// a concurrent add or a retry after a lost response.
func (s *Store) RegisterSSH(devices []domain.OnboardDevice, events []domain.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(devices) == 0 || len(devices) > 50 || len(events) != len(devices) {
		return ErrImportConflict
	}
	if s.db == nil || s.auditFaultLocked() != nil {
		return ErrAuditWrite
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	type endpoint struct {
		host string
		port int
	}
	known := map[endpoint]bool{}
	ids := map[string]bool{}
	rows, err := tx.Query("SELECT id,address,port,protocol FROM devices")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, host, protocol string
		var port int
		if err = rows.Scan(&id, &host, &port, &protocol); err != nil {
			return err
		}
		ids[id] = true
		if protocol == "" || protocol == domain.ProtocolSSH.String() {
			known[endpoint{registrationHost(host), port}] = true
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	for i, d := range devices {
		target := endpoint{registrationHost(d.Address), d.Port}
		if ids[d.ID] || known[target] || d.Protocol != domain.ProtocolSSH || d.Adoption != domain.AdoptionPendingVerify || d.KeyRef != "" || d.HostKeyFingerprint != "" || events[i].DeviceCode != d.Code {
			return ErrImportConflict
		}
		ids[d.ID] = true
		known[target] = true
		if err = saveDeviceExec(tx, d); err != nil {
			return err
		}
		if err = insertAuditExec(tx, events[i]); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// MergeLeads carries over only explicitly supplied display metadata. Both raw
// observations remain available. No device, key, grant or service is touched.
func (s *Store) MergeLeads(keep, other domain.DiscoveryLead, event domain.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil || s.auditFaultLocked() != nil {
		return ErrAuditWrite
	}
	if keep.ID == other.ID || keep.State != domain.LeadPending || other.State != domain.LeadPending {
		return ErrImportConflict
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, l := range []domain.DiscoveryLead{keep, other} {
		var found int
		if err = tx.QueryRow("SELECT count(*) FROM leads WHERE id=? AND state='pending' AND address=? AND hostname=? AND alias=? AND group_name=? AND last_discovered_at=?", l.ID, l.Address, l.Hostname, l.Alias, l.Group, formatTime(l.LastDiscoveredAt)).Scan(&found); err != nil || found != 1 {
			return ErrImportConflict
		}
	}
	if _, err = tx.Exec("UPDATE leads SET alias=CASE WHEN alias='' THEN ? ELSE alias END, group_name=CASE WHEN group_name='' THEN ? ELSE group_name END WHERE id=?", other.Alias, other.Group, keep.ID); err != nil {
		return err
	}
	if _, err = tx.Exec("UPDATE leads SET state='ignored' WHERE id=?", other.ID); err != nil {
		return err
	}
	if err = insertAuditExec(tx, event); err != nil {
		return err
	}
	return tx.Commit()
}
