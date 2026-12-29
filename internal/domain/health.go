package domain

// SystemHealth is also the MCP allowlist. The remote host cannot supply
// strings, interface names, addresses or arbitrary result keys. Optional
// observations are absent if unavailable, distinct from a measured zero.
type SystemHealth struct {
	// Whole-disk rates are for owner charts only. Keep existing MCP grants unchanged.
	DiskReadKiB        *float64     `json:"-"`
	DiskWriteKiB       *float64     `json:"-"`
	OnBattery          *bool        `json:"onBattery,omitempty"`
	BatteryPercent     *int64       `json:"batteryPercent,omitempty"`
	SampledAtUnixMS    int64        `json:"sampledAtUnixMs"`
	UptimeSeconds      float64      `json:"uptimeSeconds"`
	SampleSeconds      float64      `json:"sampleSeconds"`
	CPUCount           int          `json:"cpuCount"`
	CPUBusyPercent     float64      `json:"cpuBusyPercent"`
	LoadAverage        [3]float64   `json:"loadAverage"`
	CPUTempC           *float64     `json:"cpuTempC,omitempty"`
	MaxZoneTempC       *float64     `json:"maxZoneTempC,omitempty"`
	MemoryTotalKiB     int64        `json:"memoryTotalKiB"`
	MemoryAvailableKiB *int64       `json:"memoryAvailableKiB,omitempty"`
	SwapTotalKiB       *int64       `json:"swapTotalKiB,omitempty"`
	SwapFreeKiB        *int64       `json:"swapFreeKiB,omitempty"`
	Root               *RootSpace   `json:"root,omitempty"`
	Interfaces         []LinkSample `json:"interfaces,omitempty"`
	IPv4Routes         *int64       `json:"ipv4Routes,omitempty"`
	IPv4DefaultRoutes  *int64       `json:"ipv4DefaultRoutes,omitempty"`
	DNSUDP             *int64       `json:"dnsUdpSockets,omitempty"`
	DNSTCP             *int64       `json:"dnsTcpListeners,omitempty"`
	DHCPUDP            *int64       `json:"dhcpUdpSockets,omitempty"`
}

type RootSpace struct {
	TotalKiB     int64 `json:"totalKiB"`
	AvailableKiB int64 `json:"availableKiB"`
	UsedKiB      int64 `json:"usedKiB"`
}

type LinkSample struct {
	Index            int64    `json:"index"`
	Up               *bool    `json:"up,omitempty"`
	RXBytesPerSecond *float64 `json:"rxBytesPerSecond,omitempty"`
	TXBytesPerSecond *float64 `json:"txBytesPerSecond,omitempty"`
}
