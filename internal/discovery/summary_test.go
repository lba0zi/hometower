package discovery

import (
	"testing"
	"time"
)

func TestLastScanSummary(t *testing.T) {
	raw := []Lead{{Address: "192.0.2.1", DeviceName: "局域网设备"}, {Address: "192.0.2.1", Hostname: "office.local"}, {Address: "192.0.2.2", DeviceKind: DeviceKindTV}, {Address: "192.0.2.3", DeviceName: "192.0.2.3", DeviceKind: DeviceKindUnknown}, {Address: "192.0.2.4", DeviceName: "vendor", fallbackName: true}}
	s := Summarize(raw, map[string]bool{"192.0.2.1": true, "192.0.2.5": true}, time.Now())
	if s.Total != 4 || s.Identified != 2 || s.Named != 1 || s.ManagedMatches != 1 {
		t.Fatal(s)
	}
}
func TestLANAdaptersAndPresence(t *testing.T) {
	for _, name := range []string{"docker0", "br-abcd01234567", "veth000", "vEthernet (WSL)", "virbr0"} {
		if !virtualAdapter(name) {
			t.Error(name)
		}
	}
	for _, name := range []string{"br-lan", "wlan0", "en0", "Ethernet"} {
		if virtualAdapter(name) {
			t.Error(name)
		}
	}
	for _, service := range []string{"_ipp._tcp.local.", "_hap._tcp.local.", "_raop._tcp.local."} {
		if !hasItem(DefaultQueries(), service) || serviceTag(service) == "" || protocolHintFromService(service) != "" {
			t.Error(service)
		}
	}
}
