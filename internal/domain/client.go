package domain

import (
	"encoding/json"
	"time"
)

// Client is a local agent credential of the M2 inspection mode.
//
// A client is identified only by the SHA-256 hash of a high entropy local
// token. Manual credentials are shown once. Default MCP credentials stay
// in the OS keyring. Neither is stored in the ledger or logs. Code is the
// pseudonymous label used in the audit trail and in the console.
//
// The display name is free text for the operator. It never takes part in
// authentication.
type Client struct {
	ID          string    `json:"id"`
	Code        string    `json:"code"`
	DisplayName string    `json:"displayName"`
	TokenHash   string    `json:"-"`
	Revoked     bool      `json:"revoked"`
	Paused      bool      `json:"paused"`
	PausedAt    time.Time `json:"pausedAt,omitempty"`
	CreatedAt   time.Time `json:"createdAt"`
	RevokedAt   time.Time `json:"revokedAt,omitempty"`
	// AllowDiscoveryRead opts this client into the redacted LAN discovery
	// co-pilot tools discovered_devices and onboarding_guide. Off by default.
	AllowDiscoveryRead bool `json:"allowDiscoveryRead"`
	// AllowOnboardingRequest opts this client into request_onboarding, which
	// only creates a pending proposal for local operator confirmation. Off by
	// default.
	AllowOnboardingRequest bool `json:"allowOnboardingRequest"`
}

// Clone returns a copy of the client.
func (c Client) Clone() Client { return c }

// AgentGrant authorizes one client for a fixed set of actions on one device.
//
// The grant records the policy version that last changed it, so an approval
// created under an older policy can never authorize a call.
type AgentGrant struct {
	ClientID      string       `json:"clientId"`
	DeviceID      string       `json:"deviceId"`
	Actions       []Action     `json:"actions"`
	AccessRules   []AccessRule `json:"accessRules,omitempty"`
	Revoked       bool         `json:"revoked"`
	RevokedAt     time.Time    `json:"revokedAt,omitempty"`
	PolicyVersion string       `json:"policyVersion"`
	UpdatedAt     time.Time    `json:"updatedAt"`
}

// Allows reports whether the grant currently permits action a.
func (g AgentGrant) Allows(a Action) bool {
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
func (g AgentGrant) Clone() AgentGrant {
	out := g
	out.AccessRules = append([]AccessRule(nil), g.AccessRules...)
	if g.Actions == nil {
		out.Actions = []Action{}
	} else {
		out.Actions = append([]Action{}, g.Actions...)
	}
	return out
}

// MarshalJSON always serializes the action list as a JSON array; a grant
// without actions is [] rather than null.
func (g AgentGrant) MarshalJSON() ([]byte, error) {
	type wireGrant AgentGrant
	copied := g
	if copied.Actions == nil {
		copied.Actions = []Action{}
	}
	return json.Marshal(wireGrant(copied))
}

// DevicePolicy is the preset, operator owned whitelist of one managed device.
//
// It is the only source of mount points and service identifiers an inspection
// may ever touch. A value that is not listed here is refused before any
// approval is opened and before any connection is made.
type DevicePolicy struct {
	DeviceID        string    `json:"deviceId"`
	AllowedMounts   []string  `json:"allowedMounts"`
	AllowedServices []string  `json:"allowedServices"`
	UpdatedAt       time.Time `json:"updatedAt"`
}

// AllowsMount reports whether mount is on the preset whitelist.
func (p DevicePolicy) AllowsMount(mount string) bool {
	for _, allowed := range p.AllowedMounts {
		if allowed == mount {
			return true
		}
	}
	return false
}

// AllowsService reports whether service is on the preset whitelist.
func (p DevicePolicy) AllowsService(service string) bool {
	for _, allowed := range p.AllowedServices {
		if allowed == service {
			return true
		}
	}
	return false
}

// Clone returns a deep copy of the policy.
func (p DevicePolicy) Clone() DevicePolicy {
	out := p
	out.AllowedMounts = append([]string(nil), p.AllowedMounts...)
	out.AllowedServices = append([]string(nil), p.AllowedServices...)
	return out
}
