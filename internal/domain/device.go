// Package domain holds the core HomeTower domain model: devices, client
// grants, one-time approvals and redacted audit events.
//
// The model is deliberately transport agnostic. The demo engine, the loopback
// web server and the MCP stdio adapter all speak in these types, which keeps
// the authorization rules in one place.
package domain

import "time"

// AdoptionState describes how far a device has been taken over by HomeTower.
type AdoptionState string

const (
	// AdoptionPendingVerify means the device was seen but its host identity
	// has not been verified yet. No tool may run against it.
	AdoptionPendingVerify AdoptionState = "pending_verify"
	// AdoptionPairable means the device is known and can be paired, but no
	// client grant exists yet.
	AdoptionPairable AdoptionState = "pairable"
	// AdoptionManaged means the device is adopted and may serve read-only
	// tools to clients that hold a grant.
	AdoptionManaged AdoptionState = "managed"
	// AdoptionRevoked means the takeover was revoked. No tool may run.
	AdoptionRevoked AdoptionState = "revoked"
	// AdoptionUnsupported means the platform or protocol is not supported.
	AdoptionUnsupported AdoptionState = "unsupported"
)

// Valid reports whether s is one of the known adoption states.
func (s AdoptionState) Valid() bool {
	switch s {
	case AdoptionPendingVerify, AdoptionPairable, AdoptionManaged, AdoptionRevoked, AdoptionUnsupported:
		return true
	default:
		return false
	}
}

// Executable reports whether a device in this state may serve tool calls.
func (s AdoptionState) Executable() bool { return s == AdoptionManaged }

// Reachability describes whether HomeTower can currently reach a device.
type Reachability string

const (
	ReachabilityOnline  Reachability = "online"
	ReachabilityOffline Reachability = "offline"
	ReachabilityUnknown Reachability = "unknown"
)

// Valid reports whether r is one of the known reachability states.
func (r Reachability) Valid() bool {
	switch r {
	case ReachabilityOnline, ReachabilityOffline, ReachabilityUnknown:
		return true
	default:
		return false
	}
}

// Action is a fixed, read-only tool contract exposed over MCP.
type Action string

const (
	ActionDevicesList   Action = "devices_list"
	ActionDeviceProfile Action = "device_profile"
	ActionDiskUsage     Action = "disk_usage"
	ActionServiceHealth Action = "service_health"
)

// Local-mode onboarding co-pilot actions are opt-in per client and never part
// of the four demo tool contracts.
const (
	ActionDiscoveredDevices Action = "discovered_devices"
	ActionOnboardingGuide   Action = "onboarding_guide"
	ActionRequestOnboarding Action = "request_onboarding"
)

// M2 local-mode read-only actions: connection self-check and registered file
// reads. They are never exposed by the demo adapter.
const (
	ActionSystemHealth    Action = "system_health"
	ActionTaskCreate      Action = "task_create"
	ActionTaskStatus      Action = "task_status"
	ActionTaskCancel      Action = "task_cancel"
	ActionCapabilities    Action = "device_capabilities"
	ActionCommandList     Action = "command_list"
	ActionApprovalStatus  Action = "approval_status"
	ActionConnectionCheck Action = "connection_check"
	ActionFileRead        Action = "file_read"
	ActionFileDownload    Action = "file_download"
	ActionRequestAccess   Action = "request_access"
	ActionAccessStatus    Action = "access_status"
	ActionCommandRun      Action = "command_run"
	ActionConfigUpdate    Action = "config_update"
	ActionChangeStatus    Action = "change_status"
)

// ActionUnknownTool is the fixed audit action recorded when a caller submits
// an unknown tool name. The arbitrary caller supplied name is never echoed.
const ActionUnknownTool Action = "unknown_tool"

// Actions lists every action in a stable order.
func Actions() []Action {
	return []Action{ActionDevicesList, ActionDeviceProfile, ActionDiskUsage, ActionServiceHealth}
}

// OnboardingActions lists the three opt-in local-mode onboarding tools.
func OnboardingActions() []Action {
	return []Action{ActionDiscoveredDevices, ActionOnboardingGuide, ActionRequestOnboarding}
}

// LocalFileActions lists the M2 local-mode registered file actions.
func LocalFileActions() []Action {
	return []Action{ActionFileRead, ActionFileDownload, ActionConfigUpdate, ActionChangeStatus}
}

// KnownLocal reports whether a is any fixed action available on the local
// agent channel, including onboarding and M2 read-only actions.
func (a Action) KnownLocal() bool {
	if a.OperationProposal() {
		return true
	}
	return a.FileProposal() || a.Diagnostic() || a.Insight() || a == ActionTaskCreate || a == ActionTaskStatus || a == ActionTaskCancel || a == ActionCapabilities || a == ActionCommandList || a == ActionApprovalStatus || a == ActionRequestAccess || a == ActionAccessStatus || a.Known() || a.KnownOnboarding() || a == ActionConnectionCheck || a == ActionSystemHealth ||
		a == ActionCommandRun || a == ActionFileRead || a == ActionFileDownload || a == ActionConfigUpdate || a == ActionChangeStatus
}

// Grantable reports whether an operator may put a in a per-device grant.
// Onboarding co-pilot permissions are separate client capabilities and
// connection_check / change_status are always available to an active credential.
func (a Action) Grantable() bool {
	if a.OperationProposal() {
		return true
	}
	return a.FileProposal() || a.Diagnostic() || a.Insight() || a.Known() || a == ActionCommandRun || a == ActionSystemHealth || a == ActionFileRead || a == ActionFileDownload || a == ActionConfigUpdate
}

// Known reports whether a is one of the four fixed demo tool contracts.
func (a Action) Known() bool {
	switch a {
	case ActionDevicesList, ActionDeviceProfile, ActionDiskUsage, ActionServiceHealth:
		return true
	default:
		return false
	}
}

// KnownOnboarding reports whether a is one of the three opt-in local-mode
// onboarding co-pilot tools.
func (a Action) KnownOnboarding() bool {
	switch a {
	case ActionDiscoveredDevices, ActionOnboardingGuide, ActionRequestOnboarding:
		return true
	default:
		return false
	}
}

// RequiresApproval is the demo and legacy default. Local reads also honor
// the exact per-grant rules in ReadMode.
func (a Action) RequiresApproval() bool {
	if a.OperationProposal() {
		return true
	}
	return a.FileProposal() || a.Diagnostic() || a.Insight() || a == ActionServiceHealth
}

// ReadOnly reports whether the action only reads state. No M1/M2 contract
// mutates a device; M3 config_update is a proposed change and never read-only.
func (a Action) ReadOnly() bool {
	if a.OperationProposal() {
		return false
	}
	return a.KnownLocal() && !a.FileProposal() && a != ActionTaskCreate && a != ActionTaskCancel && a != ActionRequestAccess && a != ActionCommandRun && a != ActionConfigUpdate
}

// Volume is a filesystem summary reported by disk_usage.
type Volume struct {
	Mount       string `json:"mount"`
	Filesystem  string `json:"filesystem"`
	TotalBytes  int64  `json:"totalBytes"`
	UsedBytes   int64  `json:"usedBytes"`
	UsedPercent int    `json:"usedPercent"`
}

// Service is a unit summary reported by service_health.
type Service struct {
	Name    string `json:"name"`
	State   string `json:"state"`
	Enabled bool   `json:"enabled"`
	Detail  string `json:"detail"`
}

// Device is a device known to HomeTower.
//
// Code is the pseudonymous identifier used in the UI and in audit records;
// Address is only ever a documentation address in demo mode and is never
// written to the audit log.
type Device struct {
	ID                   string        `json:"id"`
	Code                 string        `json:"code"`
	Hostname             string        `json:"hostname"`
	Address              string        `json:"address"`
	Platform             string        `json:"platform"`
	Adoption             AdoptionState `json:"adoption"`
	Reachability         Reachability  `json:"reachability"`
	RemoteCleanupPending bool          `json:"remoteCleanupPending"`
	LastSeen             time.Time     `json:"lastSeen"`
	Volumes              []Volume      `json:"volumes"`
	Services             []Service     `json:"services"`
}

// Clone returns a deep copy so callers cannot mutate engine state.
func (d Device) Clone() Device {
	out := d
	out.Volumes = append([]Volume(nil), d.Volumes...)
	out.Services = append([]Service(nil), d.Services...)
	return out
}

// VolumeByMount returns the volume mounted at mount.
func (d Device) VolumeByMount(mount string) (Volume, bool) {
	for _, v := range d.Volumes {
		if v.Mount == mount {
			return v, true
		}
	}
	return Volume{}, false
}

// ServiceByName returns the service called name.
func (d Device) ServiceByName(name string) (Service, bool) {
	for _, s := range d.Services {
		if s.Name == name {
			return s, true
		}
	}
	return Service{}, false
}
