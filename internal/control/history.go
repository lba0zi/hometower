package control

import (
	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/store"
	"time"
)

// Persist only owner inspection metrics. Never serialize probe output, interface
// identities, service names, SSH metadata or one-time agent responses.
func resourceValues(data map[string]any) map[string]float64 {
	v := map[string]float64{}
	if h, ok := data["health"].(domain.SystemHealth); ok {
		v["cpu"] = h.CPUBusyPercent
		v["load"] = h.LoadAverage[0]
		if h.CPUTempC != nil {
			v["temp"] = *h.CPUTempC
		}
		if a := h.MemoryAvailableKiB; a != nil && *a >= 0 && *a <= h.MemoryTotalKiB && h.MemoryTotalKiB > 0 {
			used := float64(h.MemoryTotalKiB - *a)
			v["memory"] = 100 * used / float64(h.MemoryTotalKiB)
			v["used"] = used / 1024
			v["free"] = float64(*a) / 1024
		}
		for _, l := range h.Interfaces {
			if l.TXBytesPerSecond != nil {
				v["tx"] += *l.TXBytesPerSecond / 1024
			}
			if l.RXBytesPerSecond != nil {
				v["rx"] += *l.RXBytesPerSecond / 1024
			}
		}
	}
	volumes, _ := data["volumes"].([]map[string]any)
	for _, vol := range volumes {
		mount, _ := vol["mount"].(string)
		percent, ok := vol["usedPercent"].(int)
		if mount != "" && ok && percent >= 0 && percent <= 100 {
			v["disk:"+mount] = float64(percent)
		}
	}
	return v
}

type ResourceHistory struct {
	End    int64                            `json:"end"`
	Step   int64                            `json:"step"`
	Series map[string][]store.ResourcePoint `json:"series"`
}

func (m *Manager) ResourceHistory(id, span string) (ResourceHistory, error) {
	r := ResourceHistory{}
	minutes := map[string]int64{"1h": 60, "24h": 1440, "7d": 10080, "30d": 43200}[span]
	if minutes == 0 {
		return r, ErrInvalidInput
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	d, err := m.store.Device(id)
	if err != nil || !supportsInspection(d) || d.Paused || m.stop {
		return r, ErrDeviceNotFound
	}
	now := m.clock()
	r.End = now.UnixMilli()
	step := max(int64(1), minutes/288)
	r.Step = step * time.Minute.Milliseconds()
	r.Series, err = m.store.Resources(id, now, minutes, step)
	return r, err
}
