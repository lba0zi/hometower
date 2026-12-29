package control

import (
	"errors"
	"fmt"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/store"
)

// AccessSettings is a full replacement scoped to one local grant. A timed
// choice either starts a fixed duration now or keeps its original deadline.
type AccessSettings struct {
	ExpectedVersion string      `json:"expectedVersion"`
	Rules           []RuleInput `json:"rules"`
}

type RuleInput struct {
	domain.AccessRule
	DurationSeconds int `json:"durationSeconds,omitempty"`
}

func (m *Manager) grantRulesLocked(grant domain.AgentGrant, settings *AccessSettings) ([]domain.AccessRule, error) {
	prior, err := m.store.Grant(grant.ClientID, grant.DeviceID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if settings == nil {
		if grant.Allows(domain.ActionDirectory) {
			return nil, ErrInvalidInput
		}
		if len(prior.AccessRules) > 0 && !prior.Revoked {
			return nil, fmt.Errorf("%w: reload the grant before editing its access rules", ErrInvalidInput)
		}
		return nil, nil // Legacy API, same behavior as before v13.
	}
	if settings.ExpectedVersion != prior.PolicyVersion {
		return nil, ErrPolicyChanged
	}
	p, err := m.devicePolicyLocked(grant.DeviceID)
	if err != nil {
		return nil, err
	}
	type key struct {
		action  domain.Action
		service string
	}
	required := map[key]bool{}
	for _, a := range grant.Actions {
		if a == domain.ActionServiceHealth {
			for _, name := range p.AllowedServices {
				required[key{a, name}] = true
			}
		} else if a.ConfigurableRead() {
			required[key{a, ""}] = true
		}
	}
	invalid := fmt.Errorf("%w: review the selected actions, services and durations", ErrInvalidInput)
	if len(settings.Rules) != len(required) {
		return nil, invalid
	}
	var out []domain.AccessRule
	for _, input := range settings.Rules {
		r := input.AccessRule
		if r.Action == domain.ActionDirectory {
			d, e := m.store.Device(grant.DeviceID)
			if e != nil || r.RootID == "" || !serviceAllowed(d) {
				return nil, invalid
			}
			if _, ok := m.fileRoot(d, r.RootID); !ok {
				return nil, invalid
			}
		} else if r.RootID != "" {
			return nil, invalid
		}
		k := key{r.Action, r.Service}
		if !required[k] {
			return nil, invalid
		}
		delete(required, k)
		if r.Mode != domain.AccessTimed && (input.DurationSeconds != 0 || !r.ExpiresAt.IsZero()) {
			return nil, invalid
		}
		switch r.Mode {
		case domain.AccessDeny:
			if r.Action != domain.ActionServiceHealth {
				return nil, invalid
			}
		case domain.AccessAsk, domain.AccessPermanent:
		case domain.AccessTimed:
			switch input.DurationSeconds {
			case 3600, 86400:
				if !r.ExpiresAt.IsZero() {
					return nil, invalid
				}
				r.ExpiresAt = grant.UpdatedAt.Add(time.Duration(input.DurationSeconds) * time.Second)
			case 0:
				old, ok := prior.Rule(r.Action, r.Service)
				if !ok || prior.Revoked || old.Mode != domain.AccessTimed || r.ExpiresAt.IsZero() || !old.ExpiresAt.Equal(r.ExpiresAt) {
					return nil, invalid
				}
				r.ExpiresAt = old.ExpiresAt
			default:
				return nil, invalid
			}
		default:
			return nil, invalid
		}
		out = append(out, r)
	}
	return out, nil
}
