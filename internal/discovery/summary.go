package discovery

import (
	"net"
	"strings"
	"time"
)

// Summary counts observations, never trusted identities or reachability.
type Summary struct {
	At             time.Time `json:"at"`
	Total          int       `json:"total"`
	Named          int       `json:"named"`
	Identified     int       `json:"identified"`
	ManagedMatches int       `json:"managedMatches"`
}

func Summarize(raw []Lead, managed map[string]bool, now time.Time) *Summary {
	type flags struct{ named, identified bool }
	peers := map[string]flags{}
	for _, l := range raw {
		addr := normalizeAddress(l.Address)
		if addr == "" {
			continue
		}
		f := peers[addr]
		valid := func(s string) bool {
			return !isFallbackName(s) && net.ParseIP(strings.TrimSpace(s)) == nil && strings.TrimSpace(s) != addr
		}
		f.named = f.named || valid(l.Hostname) || (!l.fallbackName && valid(l.DeviceName))
		f.identified = f.identified || f.named || (l.DeviceKind != "" && l.DeviceKind != DeviceKindUnknown) || l.OSHint != ""
		peers[addr] = f
	}
	s := &Summary{At: now, Total: len(peers)}
	for ip, f := range peers {
		if f.named {
			s.Named++
		}
		if f.identified {
			s.Identified++
		}
		if managed[ip] {
			s.ManagedMatches++
		}
	}
	return s
}
