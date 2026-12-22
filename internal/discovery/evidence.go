package discovery

import (
	"strings"

	"github.com/lba0zi/hometower/internal/domain"
)

// LeadEvidence returns a stable, human readable list explaining why a lead
// received its trusted name, kind, vendor and OS hint. The console shows it
// next to the device so an operator can correct a wrong inference.
func LeadEvidence(lead Lead) []string {
	evidence := make([]string, 0, 8)
	add := func(value string) {
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		for _, existing := range evidence {
			if strings.EqualFold(existing, value) {
				return
			}
		}
		evidence = append(evidence, value)
	}
	sources := lead.Sources
	if len(sources) == 0 && lead.Source != "" {
		sources = []string{lead.Source}
	}
	for _, source := range sources {
		add("source:" + strings.ToLower(strings.TrimSpace(source)))
	}
	if lead.DeviceName != "" {
		if lead.fallbackName || isFallbackName(lead.DeviceName) {
			add("name:fallback")
		} else {
			add("name:" + nameSource(lead))
		}
	}
	if strings.TrimSpace(lead.Hostname) != "" {
		add("hostname")
	}
	if strings.TrimSpace(lead.Vendor) != "" {
		add("vendor:" + lead.Vendor)
	}
	if strings.TrimSpace(lead.MACPrefix) != "" {
		add("mac-prefix:" + lead.MACPrefix)
	}
	for _, service := range lead.Services {
		add("service:" + service)
	}
	if lead.Port > 0 {
		add("port:" + itoa(lead.Port))
	}
	if lead.ProtocolHint != "" {
		add("protocol:" + string(lead.ProtocolHint))
	}
	if lead.OSHint != "" {
		add("os:" + osEvidence(lead))
	}
	if strings.EqualFold(strings.TrimSpace(lead.TXT["model"]), "MacBookPro") ||
		strings.Contains(strings.ToLower(lead.TXT["model"]), "mac") {
		add("model:" + lead.TXT["model"])
	}
	if kind := strings.TrimSpace(lead.DeviceKind); kind != "" {
		add("kind:" + kind)
	}
	return evidence
}

func isFallbackName(name string) bool {
	trimmed := strings.TrimSpace(name)
	return trimmed == "" || trimmed == "局域网设备" ||
		strings.HasPrefix(trimmed, "局域网设备 (") ||
		strings.HasSuffix(trimmed, " 设备") ||
		strings.Contains(trimmed, " 设备 (")
}

func nameSource(lead Lead) string {
	switch {
	case hasSource(lead, SourceMDNS):
		return "mdns"
	case hasSource(lead, SourceSSDP):
		return "ssdp"
	case hasSource(lead, SourceNetBIOS):
		return "netbios"
	case hasSource(lead, SourceRDNS):
		return "rdns"
	default:
		return "provider"
	}
}

func osEvidence(lead Lead) string {
	if osHintFromTXT(lead.TXT) == lead.OSHint {
		return "txt"
	}
	if osHintFromVendor(lead.Vendor) == lead.OSHint {
		return "vendor"
	}
	if lead.OSHint == domain.OSFamilyWindows && hasWindowsDefaultHostname(lead) {
		return "windows-hostname"
	}
	if lead.OSHint == domain.OSFamilyMacOS && (strings.EqualFold(lead.DeviceName, "mac") ||
		hasServiceTag(lead.Services, "AirPlay", "Device Info")) {
		return "mac-service"
	}
	if hasSource(lead, SourceMDNS) {
		return "mdns-service"
	}
	if strings.TrimSpace(lead.TXT["os"]) != "" {
		return "txt"
	}
	return "service"
}

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	digits := make([]byte, 0, 6)
	for value > 0 {
		digits = append([]byte{byte('0' + value%10)}, digits...)
		value /= 10
	}
	return string(digits)
}
