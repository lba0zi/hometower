package discovery

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
)

func TestLANCacheExpiresStaleObservationsOverPeriodicScans(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	cache := newEnrichmentCache(enrichmentCacheTTL)
	cache.now = func() time.Time { return now }
	ip := dotted(10, 0, 0, 80)
	var reverseCalls atomic.Int32
	lan := &LAN{
		Timeout: time.Second,
		Neighbors: NeighborFunc(func(context.Context) ([]Neighbor, error) {
			return []Neighbor{{Address: ip, MAC: "B8:27:EB:01:02:03"}}, nil
		}),
		Reverse: ReverseFunc(func(context.Context, string) (string, error) {
			reverseCalls.Add(1)
			return "box.lan", nil
		}),
		LocalNetworks: func() ([]*net.IPNet, []net.IP) {
			return []*net.IPNet{mustNetwork(dotted(10, 0, 0, 0), 16)}, nil
		},
		cache: cache,
	}
	lan.SetEnabled(true)

	for minute := 0; minute <= 7; minute++ {
		now = now.Add(time.Minute)
		leads, err := lan.Scan(context.Background())
		if err != nil {
			t.Fatalf("minute %d scan: %v", minute, err)
		}
		if len(leads) != 1 || leads[0].DeviceName != "box" {
			t.Fatalf("minute %d: reverse DNS name missing: %+v", minute, leads)
		}
	}
	// The observation at minute 0 expires after 5 minutes of scans that only
	// read it; the entry is queried again at minute 5 and cached until
	// minute 10. A cached read must never renew the original expiry.
	if calls := reverseCalls.Load(); calls != 2 {
		t.Fatalf("stale cache entry must expire and be re-queried exactly once, got %d lookups", calls)
	}
}

func TestLANEnrichmentUsesBoundedWorkerPoolAndStopsOnCancel(t *testing.T) {
	neighbors := make([]Neighbor, 0, 80)
	for i := 0; i < 80; i++ {
		neighbors = append(neighbors, Neighbor{
			Address: dotted(10, 0, 1, 1+i),
			MAC:     "B8:27:EB:01:02:03",
		})
	}
	var active, peak atomic.Int32
	release := make(chan struct{})
	var once sync.Once
	releaseAll := func() { once.Do(func() { close(release) }) }
	lan := &LAN{
		Timeout: 5 * time.Second,
		Neighbors: NeighborFunc(func(context.Context) ([]Neighbor, error) {
			return neighbors, nil
		}),
		Reverse: ReverseFunc(func(ctx context.Context, _ string) (string, error) {
			current := active.Add(1)
			defer active.Add(-1)
			for {
				observed := peak.Load()
				if current <= observed || peak.CompareAndSwap(observed, current) {
					break
				}
			}
			select {
			case <-release:
			case <-ctx.Done():
			}
			return "box.lan", nil
		}),
		LocalNetworks: func() ([]*net.IPNet, []net.IP) {
			return []*net.IPNet{mustNetwork(dotted(10, 0, 0, 0), 16)}, nil
		},
	}
	lan.SetEnabled(true)
	done := make(chan error, 1)
	go func() {
		_, err := lan.Scan(context.Background())
		done <- err
	}()
	deadline := time.Now().Add(2 * time.Second)
	for peak.Load() < enrichWorkers && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if peak.Load() > enrichWorkers {
		t.Fatalf("neighbor enrichment pool must be bounded at %d, got %d", enrichWorkers, peak.Load())
	}
	if peak.Load() != enrichWorkers {
		releaseAll()
		t.Fatalf("expected %d concurrent enrichment workers, saw %d", enrichWorkers, peak.Load())
	}
	releaseAll()
	if err := <-done; err != nil {
		t.Fatalf("scan: %v", err)
	}

	// A canceled scan must not start any enrichment lookup.
	var canceledCalls atomic.Int32
	canceledLAN := &LAN{
		Timeout: time.Second,
		Neighbors: NeighborFunc(func(context.Context) ([]Neighbor, error) {
			return neighbors, nil
		}),
		Reverse: ReverseFunc(func(context.Context, string) (string, error) {
			canceledCalls.Add(1)
			return "box.lan", nil
		}),
		LocalNetworks: func() ([]*net.IPNet, []net.IP) {
			return []*net.IPNet{mustNetwork(dotted(10, 0, 0, 0), 16)}, nil
		},
	}
	canceledLAN.SetEnabled(true)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := canceledLAN.Scan(ctx); err != nil {
		t.Fatalf("canceled scan should return cleanly: %v", err)
	}
	if canceledCalls.Load() != 0 {
		t.Fatalf("a canceled scan must not query enrichment, got %d", canceledCalls.Load())
	}
}

func TestMetadataDoesNotAssignWindowsToNetworkAppliances(t *testing.T) {
	cases := []struct {
		name string
		lead Lead
	}{
		{
			name: "printer",
			lead: Lead{
				DeviceName: "Office Printer", Hostname: "printer.local", Vendor: "Brother",
				Services: []string{"Printer", "SMB"}, ServiceType: SMBService,
				Sources: []string{SourceNetBIOS, SourceMDNS, SourceARP}, Source: SourceNetBIOS,
				OSHint: domain.OSFamilyWindows,
			},
		},
		{
			name: "router",
			lead: Lead{
				DeviceName: "Home Router", Hostname: "router.local", Vendor: "TP-Link",
				Services: []string{"Router", "SMB"}, ServiceType: SMBService,
				Sources: []string{SourceNetBIOS, SourceARP}, Source: SourceNetBIOS,
				OSHint: domain.OSFamilyWindows,
			},
		},
		{
			name: "generic appliance",
			lead: Lead{
				DeviceName: "Switch", Hostname: "switch", Vendor: "Netgear",
				Services: []string{"SMB"}, Sources: []string{SourceNetBIOS}, Source: SourceNetBIOS,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			osHint, kind := inferMetadata(tc.lead)
			if osHint == domain.OSFamilyWindows {
				t.Fatalf("%s must not be labelled windows from SMB/NetBIOS alone: os=%q kind=%q", tc.name, osHint, kind)
			}
			if kind != DeviceKindNetwork {
				t.Fatalf("%s should stay a network appliance, got kind=%q", tc.name, kind)
			}
		})
	}

	// A printer from SSDP with a non-Windows vendor also stays without a
	// Windows hint.
	printer := leadFromSSDP(ssdpResponse{
		Address:  dotted(192, 0, 2, 82),
		Location: "http://" + dotted(192, 0, 2, 82) + "/desc.xml",
		Server:   "Brother UPnP/1.0",
	}, deviceDescription{
		DeviceType:   "urn:schemas-upnp-org:device:Printer:1",
		FriendlyName: "Office Printer",
		Manufacturer: "Brother",
		ModelName:    "HL-L2350DW",
	}, true)
	if printer.OSHint == domain.OSFamilyWindows || printer.DeviceKind != DeviceKindNetwork {
		t.Fatalf("printer must not infer windows: os=%q kind=%q", printer.OSHint, printer.DeviceKind)
	}

	// SMB over mDNS alone does not assign an OS hint.
	leads := leadsFromServiceRecords([]string{SMBService}, []record{
		{name: SMBService, typ: typePTR, ptr: "Office Printer." + SMBService},
		{name: "Office Printer." + SMBService, typ: typeSRV, target: "printer.local.", port: 445},
		{name: "printer.local.", typ: typeA, ip: net.IPv4(192, 0, 2, 83)},
	})
	if len(leads) != 1 {
		t.Fatalf("expected one SMB lead, got %+v", leads)
	}
	if leads[0].OSHint == domain.OSFamilyWindows {
		t.Fatalf("SMB alone must not assign windows: %+v", leads[0])
	}
}

func TestMDNSRejectsControlCharactersAndMojibakeLabels(t *testing.T) {
	bad := [][]byte{
		{4, 'b', 'a', 'd', 0x01, 0},
		{2, 0xC4, 0xE3, 0}, // GBK-like invalid UTF-8
		{2, 0xCE, 0xB1, 0}, // valid UTF-8 Greek alpha (mojibake)
		{2, 0xC0, 0xAF, 0}, // overlong UTF-8 encoding
	}
	for _, msg := range bad {
		if _, _, err := readName(msg, 0); err == nil {
			t.Fatalf("malformed mDNS label must be rejected: %v", msg)
		}
	}
	// A clean UTF-8 Latin label still decodes.
	valid := []byte{5, 'C', 'a', 'f', 0xC3, 0xA9, 0}
	name, _, err := readName(valid, 0)
	if err != nil || name != "Café." {
		t.Fatalf("clean UTF-8 label must decode, got %q (%v)", name, err)
	}
	// A full malformed response packet fixture is rejected by parseMessage.
	packet := []byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	packet = append(packet, 4, 'b', 'a', 'd', 0x01, 0)
	packet = append(packet, 0, 12, 0, 1)
	if _, err := parseMessage(packet); err == nil {
		t.Fatal("a malformed mDNS packet fixture must be rejected")
	}
}
