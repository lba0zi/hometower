package discovery

import (
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/lba0zi/hometower/internal/domain"
)

func normalizeAddress(address string) string {
	trimmed := strings.TrimSpace(address)
	if trimmed == "" {
		return ""
	}
	if ip := net.ParseIP(trimmed); ip != nil {
		return ip.String()
	}
	return trimmed
}

func osHintFromVendor(vendor string) domain.OSFamily {
	switch strings.ToLower(strings.TrimSpace(vendor)) {
	case "apple":
		return domain.OSFamilyMacOS
	case "microsoft":
		return domain.OSFamilyWindows
	case "raspberry pi", "synology", "qnap", "truenas", "asustor", "terramaster", "ugreen":
		return domain.OSFamilyLinux
	default:
		return ""
	}
}

func protocolPriority(protocol domain.DeviceProtocol) int {
	switch protocol {
	case domain.ProtocolADBTLS:
		return 3
	case domain.ProtocolSSH:
		return 2
	case domain.ProtocolADBTCP:
		return 1
	default:
		return 0
	}
}

func isManagementServiceType(service string) bool {
	switch strings.ToLower(strings.TrimSpace(service)) {
	case DefaultQuery, SFTPService, ADBTLSService, ADBTLSPairingService:
		return true
	default:
		return false
	}
}

func lastOctet(address string) string {
	ip := net.ParseIP(strings.TrimSpace(address))
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d", v4[3])
	}
	if v6 := ip.To16(); v6 != nil {
		return fmt.Sprintf("%x", v6[14:16])
	}
	return ""
}

func hasSource(lead Lead, source string) bool {
	for _, item := range lead.Sources {
		if strings.EqualFold(item, source) {
			return true
		}
	}
	return strings.EqualFold(lead.Source, source)
}

func effectiveNamePriority(lead Lead) int {
	if lead.namePriority > 0 {
		return lead.namePriority
	}
	if lead.fallbackName {
		return 0
	}
	switch {
	case hasSource(lead, SourceMDNS):
		return 4
	case hasSource(lead, SourceSSDP):
		return 3
	case hasSource(lead, SourceNetBIOS):
		return 3
	case hasSource(lead, SourceRDNS):
		return 2
	case lead.DeviceName != "":
		return 1
	default:
		return 0
	}
}

func effectiveHostnamePriority(lead Lead) int {
	if lead.hostnamePriority > 0 {
		return lead.hostnamePriority
	}
	switch {
	case hasSource(lead, SourceMDNS):
		return 4
	case hasSource(lead, SourceNetBIOS):
		return 3
	case hasSource(lead, SourceRDNS):
		return 2
	case lead.Hostname != "":
		return 1
	default:
		return 0
	}
}

func effectiveOSPriority(lead Lead) int {
	if lead.osPriority > 0 {
		return lead.osPriority
	}
	if hasSource(lead, SourceMDNS) {
		return 3
	}
	if lead.OSHint != "" {
		return 1
	}
	return 0
}

func effectivePortPriority(lead Lead) int {
	if lead.portPriority > 0 {
		return lead.portPriority
	}
	if hasSource(lead, SourceMDNS) {
		return 3
	}
	switch lead.Port {
	case 22:
		return 2
	case 5555:
		return 1
	case 0:
		return 0
	default:
		return 1
	}
}

func mergeInto(dst *Lead, src Lead) {
	srcNamePriority := effectiveNamePriority(src)
	dstNamePriority := effectiveNamePriority(*dst)
	if src.DeviceName != "" && srcNamePriority >= dstNamePriority {
		if srcNamePriority > dstNamePriority || dst.DeviceName == "" {
			dst.DeviceName = src.DeviceName
			dst.namePriority = srcNamePriority
			dst.fallbackName = src.fallbackName
		}
	}
	srcHostnamePriority := effectiveHostnamePriority(src)
	dstHostnamePriority := effectiveHostnamePriority(*dst)
	if src.Hostname != "" && srcHostnamePriority >= dstHostnamePriority {
		if srcHostnamePriority > dstHostnamePriority || dst.Hostname == "" {
			dst.Hostname = src.Hostname
			dst.hostnamePriority = srcHostnamePriority
		}
	}
	if dst.Vendor == "" && src.Vendor != "" {
		dst.Vendor = src.Vendor
	}
	if dst.MACPrefix == "" && src.MACPrefix != "" {
		dst.MACPrefix = src.MACPrefix
	}
	if src.RandomizedMAC && !dst.RandomizedMAC {
		dst.RandomizedMAC = true
	}
	srcOSPriority := effectiveOSPriority(src)
	dstOSPriority := effectiveOSPriority(*dst)
	if src.OSHint != "" && srcOSPriority > dstOSPriority {
		dst.OSHint = src.OSHint
		dst.osPriority = srcOSPriority
	}
	if dst.ServiceType == "" || (isManagementServiceType(src.ServiceType) && !isManagementServiceType(dst.ServiceType)) {
		dst.ServiceType = src.ServiceType
	}
	if len(src.TXT) > 0 {
		if dst.TXT == nil {
			dst.TXT = map[string]string{}
		}
		for key, value := range src.TXT {
			if _, ok := dst.TXT[key]; !ok {
				dst.TXT[key] = value
			}
		}
	}
	srcPriority := protocolPriority(src.ProtocolHint)
	dstPriority := protocolPriority(dst.ProtocolHint)
	srcPortPriority := effectivePortPriority(src)
	dstPortPriority := effectivePortPriority(*dst)
	switch {
	case srcPriority > dstPriority:
		dst.ProtocolHint = src.ProtocolHint
		if src.Port > 0 {
			dst.Port = src.Port
			dst.portPriority = srcPortPriority
		}
	case srcPriority == dstPriority && srcPriority > 0:
		if src.Port > 0 && (dst.Port == 0 || srcPortPriority > dstPortPriority) {
			dst.Port = src.Port
			dst.portPriority = srcPortPriority
		}
	case src.ProtocolHint == "" && src.Port > 0 && srcPortPriority > dstPortPriority:
		dst.Port = src.Port
		dst.portPriority = srcPortPriority
	}
	dst.Services = appendUnique(dst.Services, src.Services...)
	dst.Sources = appendUnique(dst.Sources, src.Sources...)
}

func finalizeLead(lead Lead) Lead {
	lead.Address = normalizeAddress(lead.Address)
	if lead.Vendor == "" {
		model := strings.ToLower(strings.TrimSpace(lead.TXT["model"]))
		switch {
		case strings.HasPrefix(model, "macbook"), strings.HasPrefix(model, "imac"), strings.HasPrefix(model, "macmini"), strings.HasPrefix(model, "iphone"), strings.HasPrefix(model, "ipad"), strings.HasPrefix(model, "appletv"):
			lead.Vendor = "Apple"
		case strings.HasPrefix(model, "chromecast"):
			lead.Vendor = "Google"
		case strings.HasPrefix(model, "raspberry pi "):
			lead.Vendor = "Raspberry Pi"
		case strings.HasPrefix(model, "surface "):
			lead.Vendor = "Microsoft"
		}
	}
	if lead.DeviceName == "" {
		switch {
		case lead.Vendor != "":
			lead.DeviceName = lead.Vendor + " 设备"
		case lead.Address != "" && lead.Hostname != "":
			lead.DeviceName = shortHostname(lead.Hostname)
		case lead.Address != "":
			// The fallback name must never embed the address: the address is
			// kept only in its own field for local console display.
			lead.DeviceName = "局域网设备"
		case lead.Hostname != "":
			lead.DeviceName = shortHostname(lead.Hostname)
		default:
			lead.DeviceName = "局域网设备"
		}
		lead.fallbackName = true
	}
	if lead.MACPrefix != "" && IsRandomizedMAC(lead.MACPrefix) {
		lead.RandomizedMAC = true
	}
	if lead.ProtocolHint == "" && lead.ServiceType != "" {
		lead.ProtocolHint = protocolHintFromService(lead.ServiceType)
	}
	if lead.ProtocolHint != "" && lead.Port == 0 {
		switch lead.ProtocolHint {
		case domain.ProtocolSSH:
			lead.Port = 22
		case domain.ProtocolADBTCP:
			lead.Port = 5555
		}
	}
	if len(lead.Services) == 0 && lead.ServiceType != "" {
		if tag := serviceTag(lead.ServiceType); tag != "" {
			lead.Services = []string{tag}
		}
	}
	lead.OSHint, lead.DeviceKind = inferMetadata(lead)
	if len(lead.Sources) == 0 && lead.Source != "" {
		lead.Sources = []string{lead.Source}
	}
	if lead.Source == "" && len(lead.Sources) > 0 {
		lead.Source = lead.Sources[0]
	}
	return lead
}

// Lead priority tiers used for deterministic smart sorting.
const (
	leadTierManageable = 0 // a management protocol (SSH or ADB) was detected
	leadTierNamed      = 1 // a real hostname or friendly device name
	leadTierVendor     = 2 // a recognized hardware vendor
	leadTierUnknown    = 3 // a non-randomized unknown MAC device
	leadTierRandomized = 4 // a randomized MAC anonymous device
)

// leadPriorityTier assigns one deterministic smart-sort tier to a lead.
func leadPriorityTier(lead Lead) int {
	if lead.ProtocolHint != "" {
		return leadTierManageable
	}
	if strings.TrimSpace(lead.Hostname) != "" ||
		(!lead.fallbackName && strings.TrimSpace(lead.DeviceName) != "") {
		return leadTierNamed
	}
	if strings.TrimSpace(lead.Vendor) != "" {
		return leadTierVendor
	}
	if lead.RandomizedMAC {
		return leadTierRandomized
	}
	return leadTierUnknown
}

// sortLeadsDeterministic orders leads by smart priority: manageable devices
// first, then real names, then recognized vendors, then unknown non-randomized
// MACs, and finally anonymous randomized MAC devices. Inside a tier, more
// services come first, then the name alphabetically, then the address.
func sortLeadsDeterministic(leads []Lead) {
	sort.SliceStable(leads, func(i, j int) bool {
		a, b := leads[i], leads[j]
		tierA, tierB := leadPriorityTier(a), leadPriorityTier(b)
		if tierA != tierB {
			return tierA < tierB
		}
		if len(a.Services) != len(b.Services) {
			return len(a.Services) > len(b.Services)
		}
		nameA := strings.ToLower(strings.TrimSpace(a.DeviceName))
		nameB := strings.ToLower(strings.TrimSpace(b.DeviceName))
		if nameA != nameB {
			return nameA < nameB
		}
		if a.Address != b.Address {
			return a.Address < b.Address
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		if a.Hostname != b.Hostname {
			return a.Hostname < b.Hostname
		}
		if a.ServiceType != b.ServiceType {
			return a.ServiceType < b.ServiceType
		}
		return a.Source < b.Source
	})
}

// mergeLeads merges mDNS, SSDP and neighbor-derived leads by normalized IP
// address, keeping the richest friendly name and combining services and
// discovery sources. It accepts any number of lead groups.
func mergeLeads(groups ...[]Lead) []Lead {
	total := 0
	for _, group := range groups {
		total += len(group)
	}
	merged := make(map[string]*Lead, total)
	extras := make([]Lead, 0, 4)
	add := func(item Lead) {
		key := normalizeAddress(item.Address)
		if key == "" {
			extras = append(extras, finalizeLead(item))
			return
		}
		item.Address = key
		if existing, ok := merged[key]; ok {
			mergeInto(existing, item)
			return
		}
		copied := item
		copied.Services = append([]string(nil), item.Services...)
		copied.Sources = append([]string(nil), item.Sources...)
		if item.TXT != nil {
			copied.TXT = make(map[string]string, len(item.TXT))
			for k, v := range item.TXT {
				copied.TXT[k] = v
			}
		}
		merged[key] = &copied
	}
	for _, group := range groups {
		for _, item := range group {
			add(item)
		}
	}
	leads := make([]Lead, 0, len(merged)+len(extras))
	for _, item := range merged {
		leads = append(leads, finalizeLead(*item))
	}
	leads = append(leads, extras...)
	sortLeadsDeterministic(leads)
	return leads
}
