package discovery

import (
	"strings"

	"github.com/lba0zi/hometower/internal/domain"
)

// Device kinds are normalized categories shown in the console.
const (
	DeviceKindComputer = "computer"
	DeviceKindServer   = "server"
	DeviceKindPhone    = "phone"
	DeviceKindTV       = "tv"
	DeviceKindNetwork  = "network"
	DeviceKindUnknown  = "unknown"
)

// Discovery source names used in Lead.Sources.
const (
	SourceMDNS    = "mdns"
	SourceSSDP    = "ssdp"
	SourceARP     = "arp"
	SourceNetBIOS = "netbios"
	SourceRDNS    = "rdns"
)

// serviceTag turns a DNS-SD service type into a short friendly tag.
func serviceTag(service string) string {
	switch strings.ToLower(strings.TrimSpace(service)) {
	case DefaultQuery:
		return "SSH"
	case SFTPService:
		return "SFTP"
	case ADBTLSService:
		return "ADB TLS"
	case ADBTLSPairingService:
		return "ADB Pairing"
	case WorkstationService:
		return "Workstation"
	case SMBService:
		return "SMB"
	case RFBService:
		return "VNC"
	case HTTPService:
		return "HTTP"
	case DeviceInfoService:
		return "Device Info"
	case AirPlayService:
		return "AirPlay"
	case "_ipp._tcp.local.":
		return "IPP"
	case "_ipps._tcp.local.":
		return "IPPS"
	case "_raop._tcp.local.":
		return "AirTunes"
	case "_hap._tcp.local.":
		return "HomeKit"
	case "_companion-link._tcp.local.":
		return "Companion Link"
	case "_googlezone._tcp.local.":
		return "Cast Group"
	case "_matter._tcp.local.":
		return "Matter"
	case GoogleCastService:
		return "Google Cast"
	default:
		return ""
	}
}

// protocolHintFromService maps a management service type to a suggested
// transport. Presence-only services leave the hint empty.
func protocolHintFromService(service string) domain.DeviceProtocol {
	switch strings.ToLower(strings.TrimSpace(service)) {
	case DefaultQuery, SFTPService:
		return domain.ProtocolSSH
	case ADBTLSService, ADBTLSPairingService:
		return domain.ProtocolADBTLS
	default:
		return ""
	}
}

// osHintFromTXT reads the best-effort operating system from mDNS TXT hints.
func osHintFromTXT(txt map[string]string) domain.OSFamily {
	if len(txt) == 0 {
		return ""
	}
	value := strings.ToLower(strings.TrimSpace(txt["os"]))
	switch {
	case value == "":
		return ""
	case strings.HasPrefix(value, "macos"), strings.HasPrefix(value, "mac os"), strings.HasPrefix(value, "darwin"):
		return domain.OSFamilyMacOS
	case strings.Contains(value, "android"):
		return domain.OSFamilyAndroid
	case strings.HasPrefix(value, "windows"), value == "win32", value == "win64":
		return domain.OSFamilyWindows
	case strings.Contains(value, "linux"), strings.HasPrefix(value, "ubuntu "), strings.HasPrefix(value, "debian "), strings.HasPrefix(value, "fedora "), strings.HasPrefix(value, "truenas scale"), strings.HasPrefix(value, "openwrt"), strings.HasPrefix(value, "istoreos"):
		return domain.OSFamilyLinux
	default:
		return ""
	}
}

// osHintFromService guesses the operating system from a DNS-SD service.
//
// SMB/NetBIOS presence services say nothing reliable about the operating
// system: printers, routers, switches, cameras and generic network appliances
// advertise SMB or a workgroup name while running firmware of any kind.
func osHintFromService(service string) domain.OSFamily {
	switch strings.ToLower(strings.TrimSpace(service)) {
	case AirPlayService, DeviceInfoService:
		return domain.OSFamilyMacOS
	case ADBTLSService, ADBTLSPairingService, GoogleCastService:
		return domain.OSFamilyAndroid
	case DefaultQuery, SFTPService:
		return domain.OSFamilyLinux
	default:
		return ""
	}
}

// deviceKindFromHints picks the clearest normalized category from the
// observed services, vendor and OS hints.
func deviceKindFromHints(services []string, vendor string, osHint domain.OSFamily, txt map[string]string) string {
	has := func(tag string) bool {
		for _, item := range services {
			if strings.EqualFold(item, tag) {
				return true
			}
		}
		return false
	}
	vendorLower := strings.ToLower(vendor)

	if has("ADB TLS") || has("ADB Pairing") {
		if has("Google Cast") {
			return DeviceKindTV
		}
		return DeviceKindPhone
	}
	if has("Google Cast") {
		return DeviceKindTV
	}
	if vendorLower == "synology" || vendorLower == "qnap" {
		return DeviceKindServer
	}
	if has("Router") || has("Printer") {
		return DeviceKindNetwork
	}
	if has("Workstation") || has("VNC") {
		return DeviceKindComputer
	}
	if has("AirPlay") || has("Device Info") {
		model := strings.ToLower(strings.TrimSpace(txt["model"]))
		if strings.Contains(model, "mac") {
			return DeviceKindComputer
		}
		if osHint == domain.OSFamilyMacOS || vendorLower == "apple" {
			// An Apple TV advertises AirPlay without a computer service.
			if has("AirPlay") && !has("SSH") {
				return DeviceKindTV
			}
			return DeviceKindComputer
		}
		if osHint == domain.OSFamilyAndroid {
			return DeviceKindTV
		}
	}
	if vendorLower == "raspberry pi" {
		return DeviceKindServer
	}
	if vendorLower == "tp-link" || vendorLower == "netgear" || vendorLower == "mikrotik" || vendorLower == "ubiquiti" {
		return DeviceKindNetwork
	}
	if has("SMB") || has("SFTP") {
		return DeviceKindServer
	}
	if has("SSH") {
		if osHint == domain.OSFamilyWindows || osHint == domain.OSFamilyMacOS || osHint == domain.OSFamilyLinux {
			return DeviceKindComputer
		}
		// SSH alone identifies a service, not a server or an OS.
		return DeviceKindUnknown
	}
	if has("DLNA") {
		deviceType := strings.ToLower(strings.TrimSpace(txt["deviceType"]))
		if strings.Contains(deviceType, "mediaserver") {
			return DeviceKindServer
		}
		return DeviceKindTV
	}
	if has("HTTP") && vendorLower == "" {
		return DeviceKindNetwork
	}
	if osHint == domain.OSFamilyAndroid {
		return DeviceKindPhone
	}
	if osHint == domain.OSFamilyWindows || osHint == domain.OSFamilyMacOS || osHint == domain.OSFamilyLinux {
		return DeviceKindComputer
	}
	if vendorLower == "apple" || vendorLower == "microsoft" || vendorLower == "lenovo" ||
		vendorLower == "dell" || vendorLower == "hp" || vendorLower == "asus" || vendorLower == "intel" {
		return DeviceKindComputer
	}
	switch strings.ToLower(strings.TrimSpace(txt["upnpKind"])) {
	case DeviceKindTV, DeviceKindNetwork, DeviceKindComputer, DeviceKindPhone:
		return strings.ToLower(strings.TrimSpace(txt["upnpKind"]))
	case DeviceKindServer:
		return DeviceKindServer
	}
	return DeviceKindUnknown
}

// linuxNASVendors are vendors whose hardware runs a Linux based NAS or
// appliance firmware. NetBIOS and SMB are file sharing services these devices
// commonly advertise, not evidence that the device runs Windows, so their OS
// and kind hints must win over a Windows hint derived from SMB or NetBIOS.
var linuxNASVendors = map[string]bool{
	"synology":    true,
	"qnap":        true,
	"truenas":     true,
	"asustor":     true,
	"terramaster": true,
}

func hasServiceTag(services []string, wants ...string) bool {
	for _, service := range services {
		for _, want := range wants {
			if strings.EqualFold(strings.TrimSpace(service), want) {
				return true
			}
		}
	}
	return false
}

func isLinuxNASVendor(vendorLower string, lead Lead) bool {
	if linuxNASVendors[vendorLower] {
		return true
	}
	if vendorLower != "ugreen" {
		return false
	}
	// UGREEN builds both NAS appliances and other Linux devices; only treat
	// it as a NAS server when a server/SSH signal is present.
	return hasServiceTag(lead.Services, "SSH", "SFTP") ||
		lead.ProtocolHint == domain.ProtocolSSH ||
		lead.Port == 22 ||
		strings.EqualFold(strings.TrimSpace(lead.ServiceType), DefaultQuery) ||
		strings.EqualFold(strings.TrimSpace(lead.ServiceType), SFTPService)
}

// hasWindowsDefaultHostname reports whether a lead carries a default Windows
// computer hostname such as DESKTOP-*, LAPTOP-*, TABLET-*, WIN-*.
func hasWindowsDefaultHostname(lead Lead) bool {
	for _, candidate := range []string{shortHostname(lead.Hostname), shortHostname(lead.DeviceName)} {
		hostname := strings.ToLower(strings.TrimSpace(candidate))
		if hostname == "" {
			continue
		}
		for _, prefix := range []string{"desktop-", "laptop-", "tablet-", "win-"} {
			if strings.HasPrefix(hostname, prefix) {
				return true
			}
		}

	}
	return false
}

// hasNonWindowsMDNSSignal reports whether the lead advertises mDNS services
// that point at macOS/iOS or Android devices rather than Windows.
func hasNonWindowsMDNSSignal(lead Lead) bool {
	serviceType := strings.ToLower(strings.TrimSpace(lead.ServiceType))
	if strings.HasPrefix(serviceType, "_airplay") ||
		strings.HasPrefix(serviceType, "_device-info") ||
		strings.HasPrefix(serviceType, "_adb") {
		return true
	}
	for _, service := range lead.Services {
		lowered := strings.ToLower(strings.TrimSpace(service))
		switch lowered {
		case "airplay", "device info", "adb tls", "adb pairing", "adb tcp", "google cast":
			return true
		}
		if strings.HasPrefix(lowered, "_airplay") ||
			strings.HasPrefix(lowered, "_device-info") ||
			strings.HasPrefix(lowered, "_adb") {
			return true
		}
	}
	return false
}

func isNetworkVendor(vendorLower string) bool {
	switch vendorLower {
	case "tp-link", "netgear", "mikrotik", "ubiquiti":
		return true
	default:
		return false
	}
}

// inferMetadata computes the OS hint and normalized device kind of a lead.
//
// Precedence is deliberate:
//  1. Linux based NAS and embedded vendors win over every service hint because
//     they commonly advertise SMB, NetBIOS and the workgroup browser while
//     running Linux.
//  2. Network appliances (printers, routers, switches, cameras and generic
//     appliances) never take a Windows OS hint from NetBIOS/SMB alone; they
//     keep only an explicit TXT OS or vendor match.
//  3. A Windows-style default hostname is weak evidence. Hardware names
//     such as Surface do not identify the operating system.
//  4. A host named through NetBIOS without a reliable OS signal keeps its OS
//     hint unknown rather than guessing Windows.
//  5. An open SSH port never turns a known Windows/macOS computer into a server.
func inferMetadata(lead Lead) (domain.OSFamily, string) {
	vendorLower := strings.ToLower(strings.TrimSpace(lead.Vendor))
	osHint := lead.OSHint
	if vendorHint := osHintFromVendor(lead.Vendor); vendorHint != "" {
		if osHint == "" || isLinuxNASVendor(vendorLower, lead) || vendorLower == "raspberry pi" {
			osHint = vendorHint
		}
	}

	// Specific model hints take precedence over a manufacturer's OUI.
	model := strings.ToLower(strings.TrimSpace(lead.TXT["model"]))
	os := strings.ToLower(strings.TrimSpace(lead.TXT["os"]))
	switch {
	case strings.HasPrefix(os, "truenas scale"):
		return domain.OSFamilyLinux, DeviceKindServer
	case strings.HasPrefix(os, "truenas core"):
		return "", DeviceKindServer
	case strings.HasPrefix(model, "macbook"), strings.HasPrefix(model, "macmini"), strings.HasPrefix(model, "imac"):
		return osHintFromTXT(lead.TXT), DeviceKindComputer
	case strings.HasPrefix(model, "chromecast"):
		return osHintFromTXT(lead.TXT), DeviceKindTV
	case strings.HasPrefix(os, "openwrt"), strings.HasPrefix(os, "istoreos"):
		return domain.OSFamilyLinux, DeviceKindNetwork
	case strings.HasPrefix(model, "iphone"), strings.HasPrefix(model, "ipad"), strings.HasPrefix(os, "ios"), strings.HasPrefix(os, "ipados"):
		return "", DeviceKindPhone
	case strings.HasPrefix(model, "appletv"), strings.HasPrefix(os, "tvos"):
		return "", DeviceKindTV
	}
	// 1. Linux based NAS and embedded hardware precedence.
	if isLinuxNASVendor(vendorLower, lead) {
		return domain.OSFamilyLinux, DeviceKindServer
	}
	if vendorLower == "raspberry pi" {
		kind := deviceKindFromHints(lead.Services, lead.Vendor, domain.OSFamilyLinux, lead.TXT)
		if kind != DeviceKindComputer {
			kind = DeviceKindServer
		}
		return domain.OSFamilyLinux, kind
	}

	// 3. Windows default/standard hostname patterns. A network appliance
	// (printer, router, switch, camera or generic appliance) is exempt: its
	// OS must come from a reliable signal, not from NetBIOS/SMB.
	kind := deviceKindFromHints(lead.Services, lead.Vendor, osHint, lead.TXT)
	isAppliance := kind == DeviceKindNetwork ||
		hasServiceTag(lead.Services, "Router", "Printer") ||
		isNetworkVendor(vendorLower)
	if isAppliance && osHintFromTXT(lead.TXT) == "" && osHintFromVendor(lead.Vendor) == "" {
		osHint = ""
	}
	if isAppliance {
		return osHint, kind
	}
	if explicit := osHintFromTXT(lead.TXT); explicit != "" {
		osHint = explicit
	}
	if hasWindowsDefaultHostname(lead) {
		if osHint == "" {
			osHint = domain.OSFamilyWindows
		}
		return osHint, DeviceKindComputer
	}
	// The same hardware ships with Windows or can be repurposed for Linux.
	for _, name := range []string{lead.Hostname, lead.DeviceName} {
		base := strings.ToLower(shortHostname(name))
		if base == "surface" || strings.HasPrefix(base, "surface-") || strings.HasPrefix(base, "surface ") {
			if osHint == domain.OSFamilyWindows && osHintFromTXT(lead.TXT) == "" {
				osHint = ""
			}
			return osHint, DeviceKindComputer
		}
	}

	// 4. NetBIOS/name fallback: NetBIOS or SMB alone never proves Windows.
	// Only an explicit TXT OS, vendor table match or Windows default hostname
	// is a reliable OS signal.
	if osHint == domain.OSFamilyWindows && osHintFromTXT(lead.TXT) == "" && osHintFromVendor(lead.Vendor) == "" {
		osHint = ""
	}
	if hasSource(lead, SourceNetBIOS) && osHint == "" && !hasNonWindowsMDNSSignal(lead) {
		if kind == DeviceKindUnknown {
			kind = DeviceKindComputer
		}
		return osHint, kind
	}

	// 5. Open SSH on a known Windows or macOS computer is not a server signal.
	if kind == DeviceKindServer &&
		(osHint == domain.OSFamilyWindows || osHint == domain.OSFamilyMacOS) &&
		hasServiceTag(lead.Services, "SSH") {
		kind = DeviceKindComputer
	}
	return osHint, kind
}

// friendlyInstanceName strips the service suffix from a DNS-SD instance
// name, for example "John's MacBook._airplay._tcp.local." becomes
// "John's MacBook".
func friendlyInstanceName(instance, service string) string {
	name := strings.TrimSuffix(strings.TrimSpace(instance), ".")
	trimmedService := strings.TrimSuffix(strings.TrimSpace(service), ".")
	if trimmedService != "" {
		if len(name) >= len(trimmedService)+1 &&
			strings.EqualFold(name[len(name)-len(trimmedService)-1:], "."+trimmedService) {
			name = name[:len(name)-len(trimmedService)-1]
		} else if strings.EqualFold(name, trimmedService) {
			name = ""
		}
	}
	// A single label followed by a trailing dot was already trimmed above.
	return strings.TrimSpace(name)
}

// shortHostname returns the first label of a DNS name, for example
// "DESKTOP-928NHMA.lan." becomes "DESKTOP-928NHMA".
func shortHostname(name string) string {
	trimmed := strings.TrimSuffix(strings.TrimSpace(name), ".")
	if trimmed == "" {
		return ""
	}
	if index := strings.Index(trimmed, "."); index > 0 {
		return trimmed[:index]
	}
	return trimmed
}

func appendUnique(values []string, items ...string) []string {
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		found := false
		for _, existing := range values {
			if strings.EqualFold(existing, item) {
				found = true
				break
			}
		}
		if !found {
			values = append(values, item)
		}
	}
	return values
}
