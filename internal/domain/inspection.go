package domain

import "time"

func (a Action) Inspection() bool {
	return a == ActionSystemHealth || a == ActionDiskUsage || a == ActionServiceHealth
}

// InspectionSettings is local owner policy, never a client grant. Service
// selection is always explicit. The disk switch covers the current whitelist.
type InspectionSettings struct {
	Mode           string   `json:"mode"`
	SystemSeconds  int      `json:"systemSeconds"`
	DiskSeconds    int      `json:"diskSeconds"`
	ServiceSeconds int      `json:"serviceSeconds"`
	Disk           bool     `json:"disk"`
	Services       []string `json:"services"`
}

// Only scheduling decisions survive a restart. No device readings, commands,
// key material or agent results are stored in this record.
type InspectionSchedule struct {
	DeviceID    string             `json:"deviceId"`
	Revision    string             `json:"revision"`
	Settings    InspectionSettings `json:"settings"`
	NextSystem  time.Time          `json:"nextSystem,omitzero"`
	NextDisk    time.Time          `json:"nextDisk,omitzero"`
	NextService time.Time          `json:"nextService,omitzero"`
	NotBefore   time.Time          `json:"notBefore,omitzero"`
	Backoff     int                `json:"backoff,omitempty"`
	OnBattery   bool               `json:"onBattery,omitempty"`
	LowBattery  bool               `json:"lowBattery,omitempty"`
}
