package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
)

type scannerFunc func(ctx context.Context) ([]Lead, error)

func (f scannerFunc) Scan(ctx context.Context) ([]Lead, error) { return f(ctx) }

func hasItem(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

func TestLANScanMergesAndIdentifiesDevices(t *testing.T) {
	ip1 := dotted(10, 0, 0, 5)
	ip2 := dotted(10, 0, 0, 6)
	ip3 := dotted(10, 0, 0, 7)
	lan := &LAN{
		Timeout: 2 * time.Second,
		MDNS: scannerFunc(func(context.Context) ([]Lead, error) {
			return []Lead{
				{
					Address: ip1, Hostname: "pi.local", DeviceName: "Pi Home", Port: 2222,
					ServiceType: DefaultQuery, Source: SourceMDNS, Services: []string{"SSH"},
					Sources: []string{SourceMDNS}, ProtocolHint: domain.ProtocolSSH, OSHint: domain.OSFamilyLinux,
				},
				{
					Address: ip1, Hostname: "pi.local", DeviceName: "Pi Home",
					ServiceType: WorkstationService, Source: SourceMDNS, Services: []string{"Workstation"},
					Sources: []string{SourceMDNS}, OSHint: domain.OSFamilyLinux,
				},
			}, nil
		}),
		Neighbors: NeighborFunc(func(context.Context) ([]Neighbor, error) {
			return []Neighbor{
				{Address: ip1, MAC: "B8:27:EB:01:02:03"},
				{Address: ip2, MAC: "00:11:32:AA:BB:CC"},
				{Address: ip3, MAC: "02:00:00:00:00:01"},
			}, nil
		}),
		Reverse: ReverseFunc(func(_ context.Context, ip string) (string, error) {
			switch ip {
			case ip1:
				return "pi.lan", nil
			case ip3:
				return "mybox.lan", nil
			default:
				return "", nil
			}
		}),
		NetBIOS: NetBIOSFunc(func(_ context.Context, ip string) (string, error) {
			switch ip {
			case ip1:
				return "PI-NETBIOS", nil
			case ip2:
				return "NAS-HOME", nil
			default:
				return "", nil
			}
		}),
		Ports: PortProbeFunc(func(_ context.Context, ip string, port int) bool {
			if port == 22 && (ip == ip1 || ip == ip2) {
				return true
			}
			return false
		}),
		LocalNetworks: func() ([]*net.IPNet, []net.IP) {
			return []*net.IPNet{mustNetwork(dotted(10, 0, 0, 0), 24)}, nil
		},
	}
	lan.SetEnabled(true)

	leads, err := lan.Scan(context.Background())
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(leads) != 3 {
		t.Fatalf("expected three merged leads, got %+v", leads)
	}
	byIP := map[string]Lead{}
	for _, lead := range leads {
		byIP[lead.Address] = lead
	}

	first := byIP[ip1]
	if first.DeviceName != "Pi Home" || first.Hostname != "pi.local" {
		t.Fatalf("mDNS friendly name must win: %+v", first)
	}
	if first.Vendor != "Raspberry Pi" || first.MACPrefix != "B8:27:EB" {
		t.Fatalf("vendor and OUI prefix missing: %+v", first)
	}
	if first.Port != 2222 || first.ProtocolHint != domain.ProtocolSSH {
		t.Fatalf("mDNS SSH port must win over the default 22: %+v", first)
	}
	if first.DeviceKind != DeviceKindComputer || first.OSHint != domain.OSFamilyLinux {
		t.Fatalf("unexpected kind/os: %+v", first)
	}
	for _, want := range []string{"SSH", "Workstation"} {
		if !hasItem(first.Services, want) {
			t.Fatalf("service %q missing: %+v", want, first.Services)
		}
	}
	for _, want := range []string{SourceMDNS, SourceARP, SourceNetBIOS, SourceRDNS} {
		if !hasItem(first.Sources, want) {
			t.Fatalf("source %q missing: %+v", want, first.Sources)
		}
	}

	second := byIP[ip2]
	if second.DeviceName != "NAS-HOME" || second.Hostname != "NAS-HOME" {
		t.Fatalf("NetBIOS name must be used when mDNS is silent: %+v", second)
	}
	if second.Vendor != "Synology" || second.MACPrefix != "00:11:32" {
		t.Fatalf("Synology vendor missing: %+v", second)
	}
	if second.DeviceKind != DeviceKindServer || second.OSHint != domain.OSFamilyLinux {
		t.Fatalf("NAS must be identified as a Linux server: %+v", second)
	}
	if second.ProtocolHint != domain.ProtocolSSH || second.Port != 22 || !hasItem(second.Services, "SSH") {
		t.Fatalf("SSH port probe not reflected: %+v", second)
	}
	if !hasItem(second.Sources, SourceARP) || !hasItem(second.Sources, SourceNetBIOS) {
		t.Fatalf("sources missing: %+v", second.Sources)
	}

	third := byIP[ip3]
	if third.DeviceName != "mybox" || third.Hostname != "mybox.lan" {
		t.Fatalf("reverse DNS short name must be used: %+v", third)
	}
	if third.Vendor != "" || third.MACPrefix != "02:00:00" {
		t.Fatalf("an unknown OUI must keep only its prefix: %+v", third)
	}
	if !hasItem(third.Sources, SourceARP) || !hasItem(third.Sources, SourceRDNS) {
		t.Fatalf("reverse DNS source missing: %+v", third.Sources)
	}
}

func TestLANScanFallbackNamesAndFiltering(t *testing.T) {
	localIP := dotted(10, 0, 0, 5)
	otherIP := dotted(10, 0, 1, 5)
	outsideIP := dotted(198, 51, 100, 5)
	lan := &LAN{
		Timeout: time.Second,
		MDNS:    scannerFunc(func(context.Context) ([]Lead, error) { return nil, nil }),
		Neighbors: NeighborFunc(func(context.Context) ([]Neighbor, error) {
			return []Neighbor{
				{Address: localIP, MAC: "3C:22:FB:01:02:03"},
				{Address: otherIP, MAC: "02:00:00:00:00:01"},
				{Address: outsideIP, MAC: "3C:22:FB:01:02:03"},
			}, nil
		}),
		Reverse: ReverseFunc(func(context.Context, string) (string, error) { return "", nil }),
		NetBIOS: NetBIOSFunc(func(context.Context, string) (string, error) { return "", errors.New("silent") }),
		Ports:   PortProbeFunc(func(context.Context, string, int) bool { return false }),
		LocalNetworks: func() ([]*net.IPNet, []net.IP) {
			return []*net.IPNet{mustNetwork(dotted(10, 0, 0, 0), 16)}, nil
		},
	}
	lan.SetEnabled(true)
	leads, err := lan.Scan(context.Background())
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(leads) != 2 {
		t.Fatalf("expected two in-subnet private leads, got %+v", leads)
	}
	byIP := map[string]Lead{}
	for _, lead := range leads {
		byIP[lead.Address] = lead
	}
	if byIP[localIP].DeviceName != "Apple 设备" {
		t.Fatalf("vendor fallback name wrong: %q", byIP[localIP].DeviceName)
	}
	if byIP[otherIP].DeviceName != "局域网设备" {
		t.Fatalf("generic fallback name wrong: %q", byIP[otherIP].DeviceName)
	}
	for _, lead := range leads {
		if strings.Contains(lead.DeviceName, lead.Address) {
			t.Fatalf("a fallback device name must never embed the raw address: %+v", lead)
		}
	}
}

func TestLANScanNeedsToBeEnabled(t *testing.T) {
	lan := &LAN{MDNS: scannerFunc(func(context.Context) ([]Lead, error) { return nil, nil })}
	if _, err := lan.Scan(context.Background()); !errors.Is(err, ErrDisabled) {
		t.Fatalf("expected ErrDisabled, got %v", err)
	}
}

func TestLANScanToleratesOneFailingSource(t *testing.T) {
	ip := dotted(10, 0, 0, 5)
	lan := &LAN{
		Timeout: time.Second,
		MDNS: scannerFunc(func(context.Context) ([]Lead, error) {
			return nil, errors.New("mdns socket unavailable")
		}),
		Neighbors: NeighborFunc(func(context.Context) ([]Neighbor, error) {
			return []Neighbor{{Address: ip, MAC: "B8:27:EB:01:02:03"}}, nil
		}),
		Reverse: ReverseFunc(func(context.Context, string) (string, error) { return "", nil }),
		NetBIOS: NetBIOSFunc(func(context.Context, string) (string, error) { return "", errors.New("silent") }),
		Ports:   PortProbeFunc(func(context.Context, string, int) bool { return false }),
		LocalNetworks: func() ([]*net.IPNet, []net.IP) {
			return []*net.IPNet{mustNetwork(dotted(10, 0, 0, 0), 24)}, nil
		},
	}
	lan.SetEnabled(true)
	leads, err := lan.Scan(context.Background())
	if err != nil || len(leads) != 1 {
		t.Fatalf("one failing source must not drop the other: %+v %v", leads, err)
	}

	lan.Neighbors = NeighborFunc(func(context.Context) ([]Neighbor, error) {
		return nil, errors.New("arp unavailable")
	})
	if _, err := lan.Scan(context.Background()); err == nil {
		t.Fatal("both sources failing must report an error")
	}
}

func TestAutoScannerRunsImmediatelyThenPeriodicallyAndPauses(t *testing.T) {
	var enabled atomic.Bool
	var count atomic.Int32
	reached := make(chan struct{}, 16)
	auto := &AutoScanner{
		Interval: 15 * time.Millisecond,
		Timeout:  time.Second,
		Enabled:  enabled.Load,
		Scan: func(context.Context) error {
			count.Add(1)
			select {
			case reached <- struct{}{}:
			default:
			}
			return nil
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		auto.Run(ctx)
	}()

	// Paused: no scan may run.
	select {
	case <-reached:
		t.Fatal("a paused auto scanner must not scan")
	case <-time.After(50 * time.Millisecond):
	}
	if count.Load() != 0 {
		t.Fatalf("paused scanner ran %d times", count.Load())
	}

	enabled.Store(true)
	select {
	case <-reached:
	case <-time.After(time.Second):
		t.Fatal("enabling discovery must trigger a scan on the next tick")
	}
	// Wait for at least one more periodic scan.
	before := count.Load()
	deadline := time.Now().Add(time.Second)
	for count.Load() <= before && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if count.Load() <= before {
		t.Fatal("the periodic scan did not run")
	}

	enabled.Store(false)
	time.Sleep(30 * time.Millisecond) // let an in-flight tick settle
	base := count.Load()
	time.Sleep(60 * time.Millisecond)
	if count.Load() != base {
		t.Fatalf("paused scanner kept scanning: %d -> %d", base, count.Load())
	}

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run did not stop when the context was cancelled")
	}
}

type blockingProvider struct {
	started chan struct{}
	release chan struct{}
	calls   atomic.Int32
}

func (p *blockingProvider) Name() string { return "blocking" }

func (p *blockingProvider) Scan(ctx context.Context) ([]Lead, error) {
	p.calls.Add(1)
	select {
	case p.started <- struct{}{}:
	default:
	}
	select {
	case <-p.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return []Lead{{Address: "192.0.2.10", DeviceName: "node", Source: "static"}}, nil
}

func TestServiceCoalescesConcurrentScans(t *testing.T) {
	provider := &blockingProvider{started: make(chan struct{}, 1), release: make(chan struct{})}
	service := NewService(provider)
	service.SetEnabled(true)

	var wg sync.WaitGroup
	results := make([][]Lead, 3)
	errs := make([]error, 3)
	for i := 0; i < 3; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], errs[i] = service.Scan(context.Background())
		}()
	}
	select {
	case <-provider.started:
	case <-time.After(time.Second):
		t.Fatal("the provider never started")
	}
	if running, failed := service.Activity(); !running || failed {
		t.Error("the provider is running")
	}
	time.Sleep(20 * time.Millisecond)
	close(provider.release)
	wg.Wait()
	if running, failed := service.Activity(); running || failed {
		t.Error("provider activity did not settle after completion")
	}

	if provider.calls.Load() != 1 {
		t.Fatalf("concurrent scans must coalesce into one provider call, got %d", provider.calls.Load())
	}
	for i := range results {
		if errs[i] != nil || len(results[i]) != 1 || results[i][0].DeviceName != "node" {
			t.Fatalf("caller %d got unexpected result %+v %v", i, results[i], errs[i])
		}
	}
}

func TestActivityIsPassiveAndDistinguishesFailure(t *testing.T) {
	p := &blockingProvider{started: make(chan struct{}, 1), release: make(chan struct{})}
	s := NewService(p)
	s.SetEnabled(true)
	if running, failed := s.Activity(); running || failed || p.calls.Load() != 0 {
		t.Fatal("enabled idle service must not start a scan")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Scan(ctx); err == nil {
		t.Fatal("expected cancellation")
	}
	if running, failed := s.Activity(); running || !failed || p.calls.Load() != 1 {
		t.Fatal("expected a settled failure without retries")
	}
	close(p.release)
	if _, err := s.Scan(context.Background()); err != nil {
		t.Fatal(err)
	}
	if running, failed := s.Activity(); running || failed || p.calls.Load() != 2 {
		t.Fatal("recovery did not clear failure")
	}
}

func TestLANEnrichRunsPerHostProbesInParallel(t *testing.T) {
	ip := dotted(10, 0, 0, 30)
	var started atomic.Int32
	var failed atomic.Bool
	ready := make(chan struct{})
	var once sync.Once
	barrier := func(ctx context.Context) {
		if started.Add(1) == 4 {
			once.Do(func() { close(ready) })
		}
		select {
		case <-ready:
		case <-ctx.Done():
			failed.Store(true)
		}
	}
	lan := &LAN{
		Timeout: time.Second,
		Neighbors: NeighborFunc(func(context.Context) ([]Neighbor, error) {
			return []Neighbor{{Address: ip, MAC: "B8:27:EB:01:02:03"}}, nil
		}),
		Reverse: ReverseFunc(func(ctx context.Context, _ string) (string, error) {
			barrier(ctx)
			return "pi.lan", nil
		}),
		NetBIOS: NetBIOSFunc(func(ctx context.Context, _ string) (string, error) {
			barrier(ctx)
			return "PI-NODE", nil
		}),
		Ports: PortProbeFunc(func(ctx context.Context, _ string, port int) bool {
			barrier(ctx)
			return port == 22
		}),
		LocalNetworks: func() ([]*net.IPNet, []net.IP) {
			return []*net.IPNet{mustNetwork(dotted(10, 0, 0, 0), 24)}, nil
		},
	}
	lan.SetEnabled(true)
	leads, err := lan.Scan(context.Background())
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if failed.Load() {
		t.Fatal("per-host reverse DNS, NetBIOS and both port probes must run in parallel")
	}
	if len(leads) != 1 || leads[0].DeviceName != "PI-NODE" || leads[0].Hostname != "PI-NODE" {
		t.Fatalf("unexpected lead %+v", leads)
	}
	if leads[0].ProtocolHint != domain.ProtocolSSH || leads[0].Port != 22 {
		t.Fatalf("parallel SSH probe missing: %+v", leads[0])
	}
	if !hasItem(leads[0].Sources, SourceRDNS) || !hasItem(leads[0].Sources, SourceNetBIOS) {
		t.Fatalf("parallel name sources missing: %+v", leads[0].Sources)
	}
}

func TestLANEnrichUsesBoundedHighConcurrency(t *testing.T) {
	neighbors := make([]Neighbor, 0, 30)
	for i := 1; i <= 30; i++ {
		neighbors = append(neighbors, Neighbor{
			Address: dotted(10, 0, 0, i),
			MAC:     fmt.Sprintf("B8:27:EB:00:00:%02X", i),
		})
	}
	var active, maxActive atomic.Int32
	lan := &LAN{
		Timeout: 2 * time.Second,
		Neighbors: NeighborFunc(func(context.Context) ([]Neighbor, error) {
			return neighbors, nil
		}),
		Ports: PortProbeFunc(func(context.Context, string, int) bool {
			current := active.Add(1)
			for {
				previous := maxActive.Load()
				if current <= previous || maxActive.CompareAndSwap(previous, current) {
					break
				}
			}
			time.Sleep(35 * time.Millisecond)
			active.Add(-1)
			return false
		}),
		LocalNetworks: func() ([]*net.IPNet, []net.IP) {
			return []*net.IPNet{mustNetwork(dotted(10, 0, 0, 0), 24)}, nil
		},
	}
	lan.SetEnabled(true)
	leads, err := lan.Scan(context.Background())
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(leads) != 30 {
		t.Fatalf("expected all 30 hosts enriched, got %d", len(leads))
	}
	if got := maxActive.Load(); got < 16 {
		t.Fatalf("expected high host concurrency, peak active probes was only %d", got)
	}
}

func TestLANEnrichmentCachePreservesNamesAndRefreshesPorts(t *testing.T) {
	ip := dotted(10, 0, 0, 40)
	var reverseCalls, netbiosCalls atomic.Int32
	var port22 atomic.Bool
	lan := &LAN{
		Timeout: time.Second,
		Neighbors: NeighborFunc(func(context.Context) ([]Neighbor, error) {
			return []Neighbor{{Address: ip, MAC: "B8:27:EB:AA:BB:CC"}}, nil
		}),
		Reverse: ReverseFunc(func(context.Context, string) (string, error) {
			if reverseCalls.Add(1) > 1 {
				return "", errors.New("udp packet dropped")
			}
			return "box.lan", nil
		}),
		NetBIOS: NetBIOSFunc(func(context.Context, string) (string, error) {
			if netbiosCalls.Add(1) > 1 {
				return "", errors.New("udp packet dropped")
			}
			return "BOX", nil
		}),
		Ports: PortProbeFunc(func(_ context.Context, _ string, port int) bool {
			return port == 22 && port22.Load()
		}),
		LocalNetworks: func() ([]*net.IPNet, []net.IP) {
			return []*net.IPNet{mustNetwork(dotted(10, 0, 0, 0), 24)}, nil
		},
	}
	lan.SetEnabled(true)
	first, err := lan.Scan(context.Background())
	if err != nil || len(first) != 1 {
		t.Fatalf("first scan: %+v %v", first, err)
	}
	if first[0].DeviceName != "BOX" || first[0].Hostname != "BOX" {
		t.Fatalf("first scan names missing: %+v", first[0])
	}
	if first[0].ProtocolHint != "" {
		t.Fatalf("port 22 was closed in the first scan: %+v", first[0])
	}

	port22.Store(true)
	second, err := lan.Scan(context.Background())
	if err != nil || len(second) != 1 {
		t.Fatalf("second scan: %+v %v", second, err)
	}
	if second[0].DeviceName != "BOX" || second[0].Hostname != "BOX" {
		t.Fatalf("cached names must survive a flaky second scan: %+v", second[0])
	}
	if !hasItem(second[0].Sources, SourceRDNS) || !hasItem(second[0].Sources, SourceNetBIOS) {
		t.Fatalf("cached name sources must be preserved: %+v", second[0].Sources)
	}
	if second[0].ProtocolHint != domain.ProtocolSSH || second[0].Port != 22 {
		t.Fatalf("port reachability must refresh on every scan: %+v", second[0])
	}
	if reverseCalls.Load() != 1 || netbiosCalls.Load() != 1 {
		t.Fatalf("cached name lookups must not repeat, got reverse=%d netbios=%d",
			reverseCalls.Load(), netbiosCalls.Load())
	}
}

func TestLANSSDPCachePreservesDetailsWhenPacketDrops(t *testing.T) {
	ip := dotted(10, 0, 0, 45)
	var scans atomic.Int32
	lan := &LAN{
		Timeout: time.Second,
		SSDP: scannerFunc(func(context.Context) ([]Lead, error) {
			if scans.Add(1) == 1 {
				return []Lead{{
					Address: ip, DeviceName: "Living Room TV", Source: SourceSSDP,
					Sources: []string{SourceSSDP}, Services: []string{"UPnP", "DLNA"},
					DeviceKind: DeviceKindTV, namePriority: 3,
				}}, nil
			}
			return nil, nil
		}),
		Neighbors: NeighborFunc(func(context.Context) ([]Neighbor, error) {
			return []Neighbor{{Address: ip, MAC: "90:09:D0:01:02:03"}}, nil
		}),
		LocalNetworks: func() ([]*net.IPNet, []net.IP) {
			return []*net.IPNet{mustNetwork(dotted(10, 0, 0, 0), 24)}, nil
		},
	}
	lan.SetEnabled(true)
	first, err := lan.Scan(context.Background())
	if err != nil || len(first) != 1 {
		t.Fatalf("first scan: %+v %v", first, err)
	}
	if first[0].DeviceName != "Living Room TV" || !hasItem(first[0].Sources, SourceSSDP) {
		t.Fatalf("SSDP details missing in first scan: %+v", first[0])
	}
	second, err := lan.Scan(context.Background())
	if err != nil || len(second) != 1 {
		t.Fatalf("second scan: %+v %v", second, err)
	}
	if second[0].DeviceName != "Living Room TV" || !hasItem(second[0].Sources, SourceSSDP) {
		t.Fatalf("cached SSDP details must survive a dropped response: %+v", second[0])
	}
}

func TestEnrichmentCacheExpiresEntries(t *testing.T) {
	current := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	cache := newEnrichmentCache(5 * time.Minute)
	cache.now = func() time.Time { return current }
	key := enrichmentCacheKey(dotted(10, 0, 0, 50), "B8:27:EB")
	cache.putNames(key, "box.lan", "BOX")
	if entry, ok := cache.get(key); !ok || entry.reverse != "box.lan" || entry.netbios != "BOX" {
		t.Fatalf("entry must be cached: %+v %v", entry, ok)
	}
	current = current.Add(5*time.Minute + time.Second)
	if _, ok := cache.get(key); ok {
		t.Fatal("an expired cache entry must not be returned")
	}
}

func TestRandomizedMACLeadHasNoVendor(t *testing.T) {
	ip := dotted(10, 0, 0, 60)
	lan := &LAN{
		Timeout: time.Second,
		Neighbors: NeighborFunc(func(context.Context) ([]Neighbor, error) {
			return []Neighbor{{Address: ip, MAC: "E6:60:F4:01:02:03"}}, nil
		}),
		LocalNetworks: func() ([]*net.IPNet, []net.IP) {
			return []*net.IPNet{mustNetwork(dotted(10, 0, 0, 0), 24)}, nil
		},
	}
	lan.SetEnabled(true)
	leads, err := lan.Scan(context.Background())
	if err != nil || len(leads) != 1 {
		t.Fatalf("scan: %+v %v", leads, err)
	}
	lead := leads[0]
	if !lead.RandomizedMAC {
		t.Fatalf("randomized MAC not detected: %+v", lead)
	}
	if lead.Vendor != "" || lead.MACPrefix != "E6:60:F4" {
		t.Fatalf("a randomized MAC must keep its prefix and never get a vendor: %+v", lead)
	}
}

func TestMergeLeadsSmartPrioritySort(t *testing.T) {
	leads := mergeLeads(
		[]Lead{
			{Address: dotted(192, 0, 2, 10), DeviceName: "Bravo SSH", ProtocolHint: domain.ProtocolSSH,
				Services: []string{"SSH", "Workstation"}},
			{Address: dotted(192, 0, 2, 11), DeviceName: "Alpha SSH", ProtocolHint: domain.ProtocolSSH,
				Services: []string{"SSH"}},
		},
		[]Lead{
			{Address: dotted(192, 0, 2, 12), Hostname: "alpha.local", DeviceName: "Alpha",
				Services: []string{"Workstation"}},
			{Address: dotted(192, 0, 2, 13), Hostname: "beta.local", DeviceName: "Beta",
				Services: []string{"Workstation", "SMB"}},
		},
		[]Lead{
			{Address: dotted(192, 0, 2, 14), Vendor: "Raspberry Pi", MACPrefix: "B8:27:EB"},
			{Address: dotted(192, 0, 2, 15), MACPrefix: "00:DE:AD"},
			{Address: dotted(192, 0, 2, 16), MACPrefix: "E6:60:F4", RandomizedMAC: true},
		},
	)
	if len(leads) != 7 {
		t.Fatalf("expected seven leads, got %+v", leads)
	}
	if leads[0].DeviceName != "Bravo SSH" || leads[1].DeviceName != "Alpha SSH" {
		t.Fatalf("manageable devices must sort first by service count: %+v", leads[:2])
	}
	if leads[2].DeviceName != "Beta" || leads[3].DeviceName != "Alpha" {
		t.Fatalf("named devices must sort next by service count: %+v", leads[2:4])
	}
	if leads[4].Vendor != "Raspberry Pi" {
		t.Fatalf("vendor device must come third: %+v", leads[4])
	}
	if leads[5].MACPrefix != "00:DE:AD" || leads[5].RandomizedMAC {
		t.Fatalf("unknown non-randomized MAC must come next: %+v", leads[5])
	}
	if leads[6].MACPrefix != "E6:60:F4" || !leads[6].RandomizedMAC || leads[6].Vendor != "" {
		t.Fatalf("randomized MAC must be at the bottom without a vendor: %+v", leads[6])
	}
}
