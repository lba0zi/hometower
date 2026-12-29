package domain

// These operations never contact the endpoint. Each requires a new explicit
// grant; system_health is deliberately insufficient for historical data.
const (
	ActionHistory  Action = "resource_history"
	ActionNetwork  Action = "network_status"
	ActionAlerts   Action = "alerts_list"
	ActionServices Action = "services_list"
)

func (a Action) Insight() bool {
	switch a {
	case ActionHistory, ActionNetwork, ActionAlerts, ActionServices:
		return true
	}
	return false
}
func InsightMetric(name string) bool {
	switch name {
	case "cpu", "memory", "load", "temp", "read", "write", "tx", "rx":
		return true
	}
	return false
}
func AlertMetric(name string) bool {
	switch name {
	case "cpu", "memory", "temp", "disk", "battery", "link", "service":
		return true
	}
	return false
}

// Diagnostics execute fixed read-only probes, never the owner console APIs.
const (
	ActionDirectory Action = "directory_list"
	ActionHardware  Action = "device_hardware"
	ActionLogs      Action = "system_logs"
	ActionProcesses Action = "processes_list"
)

func (a Action) Diagnostic() bool {
	return a == ActionLogs || a == ActionProcesses || a == ActionHardware || a == ActionDirectory
}
