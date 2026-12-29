package control

import (
	"strings"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
)

// InspectionCard is the local inventory projection. Each group has its own
// sampling time because their schedules can be hours apart. No SSH, keyring
// lookup or inspection-cache access is needed to read these observations.
type InspectionCard struct {
	TaskOptions   []string            `json:"taskOptions,omitempty"`
	Asset         string              `json:"asset,omitempty"`
	Tags          string              `json:"tags,omitempty"`
	Alerts        *Alerts             `json:"alerts,omitempty"`
	Reachability  domain.Reachability `json:"reachability"`
	SystemSeconds int                 `json:"systemSeconds,omitempty"`
	DiskSeconds   int                 `json:"diskSeconds,omitempty"`
	HistoryFailed bool                `json:"historyFailed,omitempty"`
	Trend         [][2]float64        `json:"trend,omitempty"`
	Mode          string              `json:"mode"`
	// Only the local owner receives the version for an actionable scope.
	Version      string            `json:"version,omitempty"`
	NextAt       time.Time         `json:"nextAt,omitzero"`
	Running      bool              `json:"running,omitempty"`
	Stopped      bool              `json:"stopped,omitempty"`
	LowBattery   bool              `json:"lowBattery,omitempty"`
	LastError    domain.ResultCode `json:"lastError,omitempty"`
	System       *cardSystem       `json:"system,omitempty"`
	Disk         *cardDisk         `json:"disk,omitempty"`
	ServiceCount int               `json:"serviceCount,omitempty"`
	Services     []cardService     `json:"services,omitempty"`
}

type cardSample struct {
	SampledAtUnixMS int64 `json:"sampledAtUnixMs"`
	Cached          bool  `json:"cached,omitempty"`
}

type cardSystem struct {
	cardSample
	CPUBusyPercent    float64  `json:"cpuBusyPercent"`
	MemoryUsedPercent *float64 `json:"memoryUsedPercent,omitempty"`
	CPUTempC          *float64 `json:"cpuTempC,omitempty"`
	BatteryPercent    *int64   `json:"batteryPercent,omitempty"`
	OnBattery         *bool    `json:"onBattery,omitempty"`
}

type cardDisk struct {
	cardSample
	Mount       string `json:"mount"`
	UsedPercent int    `json:"usedPercent"`
}

type cardService struct {
	cardSample
	Name  string `json:"name"`
	State string `json:"state"`
}

// InspectionCards reads all scopes together. Opening the page never opens
// a device's setup wizard, schedules work or queries policy per device.
func (m *Manager) InspectionCards(devices []domain.OnboardDevice) (map[string]InspectionCard, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	schedules, err := m.store.InspectionSchedules()
	if err != nil {
		return nil, err
	}
	byID := make(map[string]domain.InspectionSchedule, len(schedules))
	for _, s := range schedules {
		byID[s.DeviceID] = s
	}
	policyVersion := m.policyVersion()
	cards := make(map[string]InspectionCard)
	for _, d := range devices {
		if !supportsInspection(d) {
			continue
		}
		s, ok := byID[d.ID]
		if !ok {
			s.Settings.Mode = "manual"
		}
		card := projectInspectionCard(m.inspectionViewLocked(d, s))
		if !card.Stopped && (healthCapable(d) || s.Settings.Disk || len(s.Settings.Services) > 0) {
			// Bind a click to the scope displayed, just like the detail panel.
			card.TaskOptions = taskOptions(d, s.Settings)
			card.Version = s.Revision + ":" + policyVersion
		}
		if !card.Stopped {
			card.Trend, _ = m.store.CPUTrend(d.ID, m.clock())
		}
		cards[d.ID] = card
	}
	return cards, nil
}

// Keep the inventory independent of the manager's retained readings.
func cardValue[T bool | int64 | float64](v *T) *T {
	if v == nil {
		return nil
	}
	return new(*v)
}

func projectInspectionCard(v *InspectionView) InspectionCard {
	out := InspectionCard{Reachability: v.Reachability, Mode: v.Settings.Mode, NextAt: v.NextAt, Running: v.Running, Stopped: v.Stopped, LowBattery: v.LowBattery, LastError: v.LastError}
	if v.Stopped {
		return out
	}
	if a := v.Alerts; a != nil {
		out.Asset = a.Rules.Asset
		out.Tags = a.Rules.Tags
	}
	if a := v.Alerts; a != nil && (a.Error || len(a.Active) > 0 || a.Unread > 0) {
		summary := *a
		summary.Rules = AlertRules{Maintenance: a.Rules.Maintenance}
		summary.Pending = nil
		summary.Events = a.Events[:min(1, len(a.Events))]
		a = &summary
		out.Alerts = a
	}
	out.SystemSeconds, out.DiskSeconds = v.Settings.SystemSeconds, v.Settings.DiskSeconds
	out.HistoryFailed = v.HistoryFailed
	out.ServiceCount = len(v.Settings.Services)
	for _, o := range v.Observations {
		if o.ResultCode != domain.ResultOK {
			// A subsequent system-only round does not repair a failed disk or service read.
			if out.LastError == "" {
				out.LastError = o.ResultCode
			}
			continue
		}
		stamp := cardSample{SampledAtUnixMS: o.SampledAtUnixMS, Cached: o.Cached}
		switch o.Action {
		case domain.ActionSystemHealth:
			h, ok := o.Data["health"].(domain.SystemHealth)
			if !ok {
				continue
			}
			out.System = &cardSystem{
				cardSample: stamp, CPUBusyPercent: h.CPUBusyPercent, CPUTempC: cardValue(h.CPUTempC),
				BatteryPercent: cardValue(h.BatteryPercent), OnBattery: cardValue(h.OnBattery),
			}
			if h.MemoryAvailableKiB != nil && h.MemoryTotalKiB > 0 && *h.MemoryAvailableKiB >= 0 && *h.MemoryAvailableKiB <= h.MemoryTotalKiB {
				used := 100 * float64(h.MemoryTotalKiB-*h.MemoryAvailableKiB) / float64(h.MemoryTotalKiB)
				out.System.MemoryUsedPercent = &used
			}
		case domain.ActionDiskUsage:
			// Use one largest allowed volume. Never add overlapping mounts or
			// turn a tiny full root image into the usage of the entire disk.
			volumes, _ := o.Data["volumes"].([]map[string]any)
			var largest int64
			for _, vol := range volumes {
				size, _ := vol["totalBytes"].(int64)
				used, ok := vol["usedPercent"].(int)
				mount, _ := vol["mount"].(string)
				if !ok || used < 0 || used > 100 || size <= 0 || size < largest {
					continue
				}
				if size == largest && out.Disk != nil && (strings.HasPrefix(mount, "custom-mount-") || !strings.HasPrefix(out.Disk.Mount, "custom-mount-")) {
					continue
				}
				out.Disk = &cardDisk{cardSample: stamp, Mount: mount, UsedPercent: used}
				largest = size
			}
		case domain.ActionServiceHealth:
			svc, _ := o.Data["service"].(map[string]any)
			state, _ := svc["state"].(string)
			out.Services = append(out.Services, cardService{cardSample: stamp, Name: o.Service, State: safeServiceState(state)})
		}
	}
	return out
}
