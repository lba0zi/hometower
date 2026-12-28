package control

import (
	"time"

	"github.com/lba0zi/hometower/internal/domain"
)

// Transport evidence is scoped to the exact inspection binding. It is not
// persisted into enrollment records and never participates in authorization.
type contactEvidence struct {
	at    time.Time
	state domain.Reachability
}

func (p *plan) recordContact(now time.Time) {
	if p.sshStatus.Valid() {
		p.lane.contact = contactEvidence{now, p.sshStatus}
		if p.sshStatus != domain.ReachabilityOnline {
			clear(p.lane.cache)
		}
	}
}

func (m *Manager) agentReachabilityLocked(d domain.OnboardDevice) domain.Reachability {
	if !supportsInspection(d) {
		return d.Reachability
	}
	s, err := m.store.Inspection(d.ID)
	if err != nil {
		return domain.ReachabilityUnknown
	}
	return m.reachabilityLocked(d, s)
}

func (m *Manager) reachabilityLocked(d domain.OnboardDevice, s domain.InspectionSchedule) domain.Reachability {
	if !supportsInspection(d) {
		return d.Reachability
	}
	if m.stop || d.Paused {
		return domain.ReachabilityUnknown
	}
	// Only a recent verification or a matching pinned probe can bootstrap
	// status. A saved schedule in retry backoff cannot vouch for connectivity.
	at := d.LastSeen
	state := d.Reachability
	if d.ObservedAt.After(at) {
		at = d.ObservedAt
		if d.ObservedFingerprint == "" || d.ObservedFingerprint != d.HostKeyFingerprint {
			state = domain.ReachabilityUnknown
		}
	}
	if d.LastFailure != nil && d.UpdatedAt.After(at) && d.Reachability != domain.ReachabilityOnline {
		at = d.UpdatedAt
		state = domain.ReachabilityUnknown
		if d.LastFailure.Code == "ssh_unreachable" || d.LastFailure.Code == "connection_timeout" {
			state = domain.ReachabilityOffline
		}
	} else if s.Backoff > 0 || state != domain.ReachabilityOnline {
		state = domain.ReachabilityUnknown
	}
	ttl := 10 * time.Minute
	if l := m.inspections[d.ID]; l != nil && l.endpoint == bindingOf(d) && !l.contact.at.IsZero() && !l.contact.at.Before(at) {
		at, state = l.contact.at, l.contact.state
		// Allow a missed interval without making a stale reading permanent.
		seconds := s.Settings.SystemSeconds
		for _, v := range []int{s.Settings.DiskSeconds, s.Settings.ServiceSeconds} {
			if v > 0 && (seconds == 0 || seconds > v) {
				seconds = v
			}
		}
		if s.OnBattery {
			seconds = max(seconds, 1800)
		}
		ttl = max(ttl, min(time.Hour, 2*time.Duration(seconds)*time.Second))
	}
	if age := m.clock().Sub(at); at.IsZero() || age < 0 || age >= ttl {
		return domain.ReachabilityUnknown
	}
	return state
}
