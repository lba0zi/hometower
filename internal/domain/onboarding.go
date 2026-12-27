package domain

import (
	"fmt"
	"strings"
	"time"
)

// LeadState describes what the operator decided about a discovery lead.
type LeadState string

const (
	// LeadPending is a lead that was only seen; nothing was decided yet.
	LeadPending LeadState = "pending"
	// LeadIgnored is a lead the operator chose to hide.
	LeadIgnored LeadState = "ignored"
	// LeadUnsupported is a lead the operator marked as not supported.
	LeadUnsupported LeadState = "unsupported"
	// LeadAdopted is a lead that became a device.
	LeadAdopted LeadState = "adopted"
)

// Valid reports whether s is a known lead state.
func (s LeadState) Valid() bool {
	switch s {
	case LeadPending, LeadIgnored, LeadUnsupported, LeadAdopted:
		return true
	default:
		return false
	}
}

// DiscoveryLead is a hint that a device may exist. A lead is never trusted
// and never paired automatically: it only becomes a device after the operator
// registers it and confirms its host key.
//
// DeviceName, Vendor, MACPrefix, DeviceKind, OSHint, ProtocolHint, Services
// and Sources are optional enrichment fields. Older records that predate them
// simply decode with empty values, so the JSON stays backward compatible.
type DiscoveryLead struct {
	ID            string         `json:"id"`
	DeviceName    string         `json:"deviceName,omitempty"`
	Hostname      string         `json:"hostname"`
	Address       string         `json:"address"`
	Port          int            `json:"port"`
	ServiceType   string         `json:"serviceType"`
	Source        string         `json:"source"`
	Vendor        string         `json:"vendor,omitempty"`
	MACPrefix     string         `json:"macPrefix,omitempty"`
	DeviceKind    string         `json:"deviceKind,omitempty"`
	OSHint        OSFamily       `json:"osHint,omitempty"`
	ProtocolHint  DeviceProtocol `json:"protocolHint,omitempty"`
	RandomizedMAC bool           `json:"randomizedMac,omitempty"`
	Services      []string       `json:"services,omitempty"`
	Sources       []string       `json:"sources,omitempty"`
	// Alias, Group, KindOverride and OSOverride are operator corrections.
	// A scan never overwrites them, and they are empty until the operator
	// edits the lead.
	Alias        string   `json:"alias,omitempty"`
	Group        string   `json:"group,omitempty"`
	KindOverride string   `json:"kindOverride,omitempty"`
	OSOverride   OSFamily `json:"osOverride,omitempty"`
	// Evidence records why HomeTower assigned the trusted name, type, OS and
	// vendor hints. It is shown in the console so an operator can disagree.
	Evidence []string `json:"evidence,omitempty"`
	// DiscoveredAt is kept for backward compatibility and is refreshed on
	// every successful observation. LastDiscoveredAt is the same timestamp
	// under its clearer name.
	DiscoveredAt     time.Time `json:"discoveredAt"`
	LastDiscoveredAt time.Time `json:"lastDiscoveredAt,omitempty"`
	State            LeadState `json:"state"`
	Note             string    `json:"note,omitempty"`
}

// CleanupVerification records how the removal of a device key from the
// remote account was confirmed.
//
// The two sources are deliberately distinct: a machine verified removal and an
// operator claim never look the same in the ledger, in the API or in the UI.
type CleanupVerification string

const (
	// CleanupVerificationNone means no cleanup was confirmed yet.
	CleanupVerificationNone CleanupVerification = ""
	// CleanupVerificationRemote means HomeTower removed the key from the remote
	// account itself and read the account file back to confirm it is gone.
	CleanupVerificationRemote CleanupVerification = "remote_verified"
	// CleanupVerificationOperator means an operator declared that the key was
	// removed by hand. It is a claim, not a machine verified fact.
	CleanupVerificationOperator CleanupVerification = "operator_declared"
)

// Valid reports whether v is one of the known verification sources.
func (v CleanupVerification) Valid() bool {
	switch v {
	case CleanupVerificationNone, CleanupVerificationRemote, CleanupVerificationOperator:
		return true
	default:
		return false
	}
}

// OSFamily is the operating system family of a managed device.
//
// The family decides which fixed, read-only inspection commands HomeTower runs
// against a device; it never decides whether a command may run at all.
type OSFamily string

const (
	// OSFamilyLinux is a Linux device, inspected through GNU coreutils and
	// systemd.
	OSFamilyLinux OSFamily = "linux"
	// OSFamilyMacOS is a macOS device, inspected through BSD df and launchd.
	OSFamilyMacOS OSFamily = "macos"
	// OSFamilyWindows is a Windows device.
	OSFamilyWindows OSFamily = "windows"
	// OSFamilyAndroid is an Android device.
	OSFamilyAndroid OSFamily = "android"
)

// Valid reports whether f is one of the known OS families.
func (f OSFamily) Valid() bool {
	switch f {
	case OSFamilyLinux, OSFamilyMacOS, OSFamilyWindows, OSFamilyAndroid:
		return true
	default:
		return false
	}
}

// String returns the wire form of the family.
func (f OSFamily) String() string { return string(f) }

// NormalizeOSFamily turns operator input into a known family. An empty value
// means "not stated yet" and normalizes to linux, which is what every device
// registered before the family existed was.
//
// An unknown value is an error: HomeTower never guesses which fixed command
// belongs to a device it does not understand.
func NormalizeOSFamily(value string) (OSFamily, error) {
	trimmed := strings.ToLower(strings.TrimSpace(value))
	if trimmed == "" {
		return OSFamilyLinux, nil
	}
	family := OSFamily(trimmed)
	if !family.Valid() {
		return "", fmt.Errorf("unknown os family %q", value)
	}
	return family, nil
}

// DeviceProtocol is the transport HomeTower uses to reach a device.
type DeviceProtocol string

const (
	// ProtocolSSH is an SSH connection with a per device key.
	ProtocolSSH DeviceProtocol = "ssh"
	// ProtocolADBTLS is an ADB connection secured by TLS.
	ProtocolADBTLS DeviceProtocol = "adb-tls"
	// ProtocolADBTCP is a plain ADB connection over TCP.
	ProtocolADBTCP DeviceProtocol = "adb-tcp"
)

// Valid reports whether p is one of the known protocols.
func (p DeviceProtocol) Valid() bool {
	switch p {
	case ProtocolSSH, ProtocolADBTLS, ProtocolADBTCP:
		return true
	default:
		return false
	}
}

// String returns the wire form of the protocol.
func (p DeviceProtocol) String() string { return string(p) }

// NormalizeProtocol turns operator input into a known protocol. An empty value
// normalizes to ssh.
func NormalizeProtocol(value string) (DeviceProtocol, error) {
	trimmed := strings.ToLower(strings.TrimSpace(value))
	if trimmed == "" {
		return ProtocolSSH, nil
	}
	protocol := DeviceProtocol(trimmed)
	if !protocol.Valid() {
		return "", fmt.Errorf("unknown protocol %q", value)
	}
	return protocol, nil
}

// NormalizeDeviceTarget normalizes and validates an OS family and protocol
// pair. Android is only reachable over adb-tls or adb-tcp; every other known
// family is only reachable over ssh.
func NormalizeDeviceTarget(osFamily, protocol string) (OSFamily, DeviceProtocol, error) {
	family, err := NormalizeOSFamily(osFamily)
	if err != nil {
		return "", "", err
	}
	transport, err := NormalizeProtocol(protocol)
	if err != nil {
		return "", "", err
	}
	if family == OSFamilyAndroid {
		if transport != ProtocolADBTLS && transport != ProtocolADBTCP {
			return "", "", fmt.Errorf("the os family %q requires adb-tls or adb-tcp, not %q", family, transport)
		}
	} else if transport != ProtocolSSH {
		return "", "", fmt.Errorf("the os family %q requires ssh, not %q", family, transport)
	}
	return family, transport, nil
}

// SSHProfileOpenWrt selects OpenWrt's root Dropbear key file. Only an
// explicit local owner choice may set it. Empty means the existing layout.
const SSHProfileOpenWrt = "openwrt"

func ValidSSHProfile(profile string, family OSFamily, transport DeviceProtocol, username string) bool {
	return profile == "" || (profile == SSHProfileOpenWrt && family == OSFamilyLinux && transport == ProtocolSSH && username == "root")
}

// OnboardDevice is a device in the real takeover ledger.
//
// It is a different type from Device on purpose: the demo engine keeps its own
// synthetic model, and nothing in the demo path ever constructs one of these.
type OnboardDevice struct {
	ID         string `json:"id"`
	Code       string `json:"code"`
	Alias      string `json:"alias"`
	Address    string `json:"address"`
	Port       int    `json:"port"`
	Username   string `json:"username"`
	SSHProfile string `json:"sshProfile,omitempty"`
	Platform   string `json:"platform,omitempty"`

	// OSFamily is the operating system family of the device. It decides
	// which fixed read-only command an inspection runs, and it is detected
	// from the remote "uname -srm" answer during verification.
	OSFamily OSFamily `json:"osFamily"`
	// Protocol is the transport used to reach the device.
	Protocol DeviceProtocol `json:"protocol"`

	Adoption     AdoptionState `json:"adoption"`
	Reachability Reachability  `json:"reachability"`

	// Group is an operator chosen display group. Paused temporarily refuses
	// new device operations and agent access without revoking the binding.
	Group    string    `json:"group,omitempty"`
	Paused   bool      `json:"paused"`
	PausedAt time.Time `json:"pausedAt,omitempty"`

	// CredentialStatus and LastFailure are derived presentation fields. They
	// are never persisted in the ledger.
	CredentialStatus CredentialStatus  `json:"credentialStatus,omitempty"`
	LastFailure      *OperationFailure `json:"lastFailure,omitempty"`

	// HostKeyAlgorithm and HostKeyFingerprint are the binding the operator
	// confirmed. They are empty until a host key was confirmed.
	HostKeyAlgorithm   string    `json:"hostKeyAlgorithm,omitempty"`
	HostKeyFingerprint string    `json:"hostKeyFingerprint,omitempty"`
	HostKeyConfirmedAt time.Time `json:"hostKeyConfirmedAt,omitempty"`

	// ObservedAlgorithm, ObservedFingerprint and ObservedAt hold the last
	// probe result. An observation is never a binding.
	ObservedAlgorithm   string    `json:"observedAlgorithm,omitempty"`
	ObservedFingerprint string    `json:"observedFingerprint,omitempty"`
	ObservedAt          time.Time `json:"observedAt,omitempty"`

	// KeyRef points at the credential in the system keyring. The private key
	// itself is never part of this record.
	KeyRef     string `json:"keyRef,omitempty"`
	PublicKey  string `json:"publicKey,omitempty"`
	KeyComment string `json:"keyComment,omitempty"`

	UnsupportedReason    string `json:"unsupportedReason,omitempty"`
	RemoteCleanupPending bool   `json:"remoteCleanupPending"`
	CleanupNote          string `json:"cleanupNote,omitempty"`

	// CleanupVerification tells how the removal of the device key from the
	// remote account was confirmed: by HomeTower reading the account file back
	// (remote_verified) or by an operator declaring a manual removal
	// (operator_declared). It stays empty while a cleanup is pending.
	CleanupVerification CleanupVerification `json:"cleanupVerification,omitempty"`

	Source    string    `json:"source"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
	LastSeen  time.Time `json:"lastSeen,omitempty"`
}

// Bound reports whether a host key was confirmed for this device.
func (d OnboardDevice) Bound() bool { return d.HostKeyFingerprint != "" }

// Clone returns a copy of the device.
func (d OnboardDevice) Clone() OnboardDevice { return d }
