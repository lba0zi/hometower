package discovery

import (
	"testing"

	"github.com/lba0zi/hometower/internal/domain"
)

func TestInferMetadataPrefersLinuxNASOverSMBNetBIOS(t *testing.T) {
	const address = "192.0.2.50"
	leads := mergeLeads(
		[]Lead{{
			Address:     address,
			DeviceName:  "HomeNAS",
			Hostname:    "homenas.local",
			Port:        445,
			ServiceType: SMBService,
			Source:      SourceMDNS,
			Sources:     []string{SourceMDNS},
			Services:    []string{"SMB"},
			// SMB over mDNS wrongly suggested Windows; the vendor table must
			// still win for a Synology NAS.
			OSHint:     domain.OSFamilyWindows,
			osPriority: 3,
		}},
		[]Lead{{
			Address:    address,
			Hostname:   "HomeNAS",
			DeviceName: "HomeNAS",
			Vendor:     "Synology",
			MACPrefix:  "00:11:32",
			Services:   []string{"SSH"},
			Sources:    []string{SourceARP, SourceNetBIOS},
			Source:     SourceARP,
		}},
		[]Lead{{
			Address:      address,
			ProtocolHint: domain.ProtocolSSH,
			Port:         22,
			Services:     []string{"SSH"},
			Sources:      []string{SourceARP},
			Source:       SourceARP,
		}},
	)
	if len(leads) != 1 {
		t.Fatalf("expected one merged lead, got %+v", leads)
	}
	lead := leads[0]
	if lead.OSHint != domain.OSFamilyLinux {
		t.Fatalf("Synology NAS must infer linux, got %q", lead.OSHint)
	}
	if lead.DeviceKind != DeviceKindServer {
		t.Fatalf("Synology NAS must infer server, got %q", lead.DeviceKind)
	}
	if lead.ProtocolHint != domain.ProtocolSSH || lead.Port != 22 {
		t.Fatalf("SSH protocol and port must win: %+v", lead)
	}
	if lead.Vendor != "Synology" {
		t.Fatalf("vendor must be kept: %q", lead.Vendor)
	}
	for _, want := range []string{SourceMDNS, SourceARP, SourceNetBIOS} {
		if !hasItem(lead.Sources, want) {
			t.Fatalf("source %q missing: %+v", want, lead.Sources)
		}
	}
}

func TestInferMetadataWindowsTabletWithSSHAndNetBIOS(t *testing.T) {
	const address = "192.0.2.51"
	leads := mergeLeads(
		[]Lead{{
			Address:    address,
			Hostname:   "TABLET-TEST01",
			DeviceName: "TABLET-TEST01",
			Source:     SourceNetBIOS,
			Sources:    []string{SourceNetBIOS},
		}},
		[]Lead{{
			Address:      address,
			ProtocolHint: domain.ProtocolSSH,
			Port:         22,
			Services:     []string{"SSH"},
			Sources:      []string{SourceARP},
			Source:       SourceARP,
		}},
	)
	if len(leads) != 1 {
		t.Fatalf("expected one merged lead, got %+v", leads)
	}
	lead := leads[0]
	if lead.OSHint != domain.OSFamilyWindows {
		t.Fatalf("TABLET-TEST01 must infer windows, got %q", lead.OSHint)
	}
	if lead.DeviceKind != DeviceKindComputer {
		t.Fatalf("TABLET-TEST01 must infer computer, got %q", lead.DeviceKind)
	}
	if lead.ProtocolHint != domain.ProtocolSSH || lead.Port != 22 {
		t.Fatalf("SSH protocol and port must be kept: %+v", lead)
	}
}

func TestInferMetadataWindowsDesktopFromNetBIOS(t *testing.T) {
	const address = "192.0.2.52"
	leads := mergeLeads([]Lead{{
		Address:    address,
		Hostname:   "DESKTOP-TEST02",
		DeviceName: "DESKTOP-TEST02",
		Source:     SourceNetBIOS,
		Sources:    []string{SourceARP, SourceNetBIOS},
	}})
	if len(leads) != 1 {
		t.Fatalf("expected one lead, got %+v", leads)
	}
	lead := leads[0]
	if lead.OSHint != domain.OSFamilyWindows || lead.DeviceKind != DeviceKindComputer {
		t.Fatalf("DESKTOP-TEST02 must infer windows computer, got os=%q kind=%q", lead.OSHint, lead.DeviceKind)
	}
}

func TestInferMetadataSynologyNASStaysLinuxServer(t *testing.T) {
	const address = "192.0.2.53"
	leads := mergeLeads([]Lead{{
		Address:    address,
		Hostname:   "HomeNAS",
		DeviceName: "HomeNAS",
		Vendor:     "Synology",
		MACPrefix:  "00:11:32",
		Source:     SourceARP,
		Sources:    []string{SourceARP, SourceNetBIOS},
		Services:   []string{"SSH"},
	}}, []Lead{{
		Address:      address,
		ProtocolHint: domain.ProtocolSSH,
		Port:         22,
		Services:     []string{"SSH"},
		Source:       SourceARP,
		Sources:      []string{SourceARP},
	}})
	if len(leads) != 1 {
		t.Fatalf("expected one lead, got %+v", leads)
	}
	lead := leads[0]
	if lead.OSHint != domain.OSFamilyLinux || lead.DeviceKind != DeviceKindServer {
		t.Fatalf("Synology NAS must stay linux server, got os=%q kind=%q", lead.OSHint, lead.DeviceKind)
	}
}

func TestSurfaceNameDoesNotChooseWindows(t *testing.T) {
	for _, item := range []struct {
		name, txt string
		want      domain.OSFamily
	}{
		{"surface-go2-m3", "", ""}, {"Surface", "Windows", domain.OSFamilyWindows}, {"SURFACE-GO2", "Linux", domain.OSFamilyLinux},
		{"DESKTOP-TEST", "Linux", domain.OSFamilyLinux}, {"LAPTOP-TEST", "macOS", domain.OSFamilyMacOS},
	} {
		hint, kind := inferMetadata(Lead{Hostname: item.name, TXT: map[string]string{"os": item.txt}, Services: []string{"SSH"}})
		if hint != item.want || kind != DeviceKindComputer {
			t.Errorf("name %s hint=%s kind=%s", item.name, hint, kind)
		}
	}
}
