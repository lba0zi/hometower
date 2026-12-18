package domain

import "time"

// ClientID identifies a calling client. In M0 the only clients are two
// preset demo identities; they are fixtures, not authenticated principals.
type ClientID string

const (
	ClientA ClientID = "client-a"
	ClientB ClientID = "client-b"
)

// KnownClients lists the preset demo client identities in a stable order.
func KnownClients() []ClientID { return []ClientID{ClientA, ClientB} }

// Known reports whether c is a preset demo client identity.
func (c ClientID) Known() bool { return c == ClientA || c == ClientB }

// Code is the pseudonymous label written to audit records.
func (c ClientID) Code() string {
	if c == "" {
		return "unknown-client"
	}
	return string(c)
}

// Grant authorizes one client for a fixed set of actions on one device.
type Grant struct {
	Client               ClientID  `json:"client"`
	DeviceID             string    `json:"deviceId"`
	Actions              []Action  `json:"actions"`
	Revoked              bool      `json:"revoked"`
	RevokedAt            time.Time `json:"revokedAt,omitempty"`
	RemoteCleanupPending bool      `json:"remoteCleanupPending"`
}

// Allows reports whether the grant currently permits action a.
func (g Grant) Allows(a Action) bool {
	if g.Revoked {
		return false
	}
	for _, granted := range g.Actions {
		if granted == a {
			return true
		}
	}
	return false
}

// Clone returns a deep copy of the grant.
func (g Grant) Clone() Grant {
	out := g
	out.Actions = append([]Action(nil), g.Actions...)
	return out
}
