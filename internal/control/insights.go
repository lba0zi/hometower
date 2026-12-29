package control

import (
	"github.com/lba0zi/hometower/internal/audit"
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/store"
	"strings"
)

func (m *Manager) insightsLocked(d domain.OnboardDevice, pol domain.DevicePolicy, action domain.Action) (map[string]any, error) {
	switch action {
	case domain.ActionServices:
		names := []string{}
		for _, s := range pol.AllowedServices {
			if audit.SanitizeText(s) == s {
				names = append(names, s)
			}
		}
		return map[string]any{"services": names}, nil
	case domain.ActionAlerts:
		a := m.alertsLocked(d)
		if a.Error {
			return nil, ErrInvalidInput
		}
		events := []map[string]any{}
		for _, e := range a.Events {
			kind, _, _ := strings.Cut(e.Key, ":")
			if domain.AlertMetric(kind) {
				events = append(events, map[string]any{"metric": kind, "at": e.At, "raised": e.Raised})
			}
		}
		return map[string]any{"events": events}, nil
	default:
		now := m.clock()
		series, err := m.store.Resources(d.ID, now, 60, 1)
		if err != nil {
			return nil, err
		}
		safe := map[string][]store.ResourcePoint{}
		for k, v := range series {
			if !domain.InsightMetric(k) {
				continue
			}
			if action == domain.ActionNetwork {
				if (k != "rx" && k != "tx") || len(v) == 0 {
					continue
				}
				v = v[len(v)-1:]
			}
			safe[k] = v
		}
		return map[string]any{"series": safe, "end": now.UnixMilli()}, nil
	}
}
