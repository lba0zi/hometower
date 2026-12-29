package domain

import "time"

// AccessRule is local operator policy. Service exceptions are always exact
// names, never a wildcard or a default that applies to future services.
type AccessRule struct {
	Remaining int        `json:"remaining,omitempty"`
	RootID    string     `json:"rootId,omitempty"`
	Action    Action     `json:"action"`
	Service   string     `json:"service,omitempty"`
	Mode      AccessMode `json:"mode"`
	ExpiresAt time.Time  `json:"expiresAt,omitzero"`
}

type AccessMode string

const (
	AccessLimited   AccessMode = "limited"
	AccessDeny      AccessMode = "deny"
	AccessAsk       AccessMode = "ask"
	AccessTimed     AccessMode = "timed"
	AccessPermanent AccessMode = "permanent"
)

func (a Action) ConfigurableRead() bool {
	switch a {
	case ActionDirectory, ActionHardware, ActionProcesses, ActionLogs, ActionHistory, ActionNetwork, ActionAlerts, ActionServices, ActionDeviceProfile, ActionSystemHealth, ActionDiskUsage, ActionServiceHealth, ActionFileRead, ActionFileDownload:
		return true
	}
	return false
}

func (g AgentGrant) Rule(action Action, service string) (AccessRule, bool) {
	for _, rule := range g.AccessRules {
		if rule.Action == action && rule.Service == service {
			return rule, true
		}
	}
	return AccessRule{}, false
}

// ReadMode is evaluated on every call. Existing grants have no rules:
// they retain the historical defaults. A missing service override always asks.
// This function never replaces the separate device whitelist check.
func (g AgentGrant) ReadMode(action Action, service string, now time.Time) AccessMode {
	if !action.ConfigurableRead() || !g.Allows(action) || (action == ActionServiceHealth) != (service != "") {
		return AccessDeny
	}
	rule, ok := g.Rule(action, service)
	if action == ActionDirectory && (!ok || rule.RootID == "") {
		return AccessDeny
	}
	if !ok {
		if action.RequiresApproval() {
			return AccessAsk
		}
		return AccessPermanent
	}
	switch rule.Mode {
	case AccessLimited:
		if rule.Remaining > 0 && rule.Remaining <= 10 && rule.ExpiresAt.IsZero() {
			return AccessLimited
		}
	case AccessTimed:
		if now.Before(rule.ExpiresAt) {
			return AccessTimed
		}
	case AccessPermanent, AccessAsk:
		if rule.ExpiresAt.IsZero() {
			return rule.Mode
		}
	}
	return AccessDeny
}

// ReadSummary does not expose service identifiers to the caller. Mixed lists
// conservatively report that approval may be required.
func (g AgentGrant) ReadSummary(a Action, p DevicePolicy, now time.Time) (allowed, ask, mixed bool) {
	if a.FileProposal() {
		rule, ok := g.Rule(a, "")
		return g.Allows(a) && ok && rule.Mode == AccessAsk && rule.RootID != "" && rule.ExpiresAt.IsZero(), true, false
	}
	if a != ActionServiceHealth {
		if !a.ConfigurableRead() {
			return g.Allows(a), a.OperationProposal() || a == ActionConfigUpdate || a == ActionCommandRun, false
		}
		mode := g.ReadMode(a, "", now)
		return mode != AccessDeny, mode == AccessAsk, false
	}
	if len(p.AllowedServices) == 0 {
		// Preserve visibility of the grant before a whitelist is configured.
		return g.Allows(a), true, false
	}
	auto := false
	for _, service := range p.AllowedServices {
		switch g.ReadMode(a, service, now) {
		case AccessAsk:
			ask = true
		case AccessPermanent, AccessTimed, AccessLimited:
			auto = true
		}
	}
	return ask || auto, ask, ask && auto
}

// Effective removes expired permissions from all agent-facing projections.
func (g AgentGrant) Effective(p DevicePolicy, now time.Time) AgentGrant {
	out := g
	out.Actions = make([]Action, 0, len(g.Actions))
	for _, a := range g.Actions {
		if allowed, _, _ := g.ReadSummary(a, p, now); allowed {
			out.Actions = append(out.Actions, a)
		}
	}
	return out
}
