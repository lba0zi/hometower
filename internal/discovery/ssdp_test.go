package discovery

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func textResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestSSDPScanSendsMSearchAndParsesResponses(t *testing.T) {
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })
	queries := make(chan string, 16)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, readErr := server.ReadFrom(buf)
			if readErr != nil {
				return
			}
			queries <- string(buf[:n])
			// Respond twice with the same USN to exercise deduplication.
			response := "HTTP/1.1 200 OK\r\n" +
				"CACHE-CONTROL: max-age=60\r\n" +
				"LOCATION: http://127.0.0.1:9/desc.xml\r\n" +
				"SERVER: Linux/5.15 UPnP/1.1 DemoBox/1.0\r\n" +
				"ST: upnp:rootdevice\r\n" +
				"USN: uuid:demo-device::upnp:rootdevice\r\n\r\n"
			_, _ = server.WriteTo([]byte(response), addr)
		}
	}()

	scanner := NewSSDP(120 * time.Millisecond)
	scanner.Target = server.LocalAddr().String()
	scanner.ListenAddress = "127.0.0.1:0"
	scanner.SetEnabled(true)
	leads, err := scanner.Scan(context.Background())
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(leads) != 1 {
		t.Fatalf("expected one deduplicated SSDP lead, got %+v", leads)
	}
	lead := leads[0]
	if lead.Address != "127.0.0.1" {
		t.Fatalf("the response source address must be used, got %q", lead.Address)
	}
	if lead.Source != SourceSSDP || !hasItem(lead.Sources, SourceSSDP) {
		t.Fatalf("source tagging missing: %+v", lead)
	}
	if lead.TXT["server"] != "Linux/5.15 UPnP/1.1 DemoBox/1.0" {
		t.Fatalf("SERVER header not preserved: %+v", lead.TXT)
	}
	if !hasItem(lead.Services, "UPnP") {
		t.Fatalf("UPnP service tag missing: %+v", lead.Services)
	}

	seenST := map[string]bool{}
	for i := 0; i < 2; i++ {
		select {
		case query := <-queries:
			if !strings.HasPrefix(query, "M-SEARCH * HTTP/1.1") {
				t.Fatalf("unexpected M-SEARCH request: %q", query)
			}
			for _, want := range []string{"HOST: " + SSDPAddress, "MAN: \"ssdp:discover\"", "MX: 1"} {
				if !strings.Contains(query, want) {
					t.Fatalf("query %q is missing %q", query, want)
				}
			}
			for _, st := range []string{"upnp:rootdevice", "ssdp:all"} {
				if strings.Contains(query, "ST: "+st) {
					seenST[st] = true
				}
			}
		case <-time.After(time.Second):
			t.Fatal("the scanner did not send both M-SEARCH queries")
		}
	}
	if !seenST["upnp:rootdevice"] || !seenST["ssdp:all"] {
		t.Fatalf("both search targets are required, got %v", seenST)
	}
}

func TestSSDPRefusesToScanWhileDisabled(t *testing.T) {
	scanner := NewSSDP(0)
	if scanner.Enabled() {
		t.Fatal("the SSDP provider must start disabled")
	}
	if _, err := scanner.Scan(context.Background()); err != ErrDisabled {
		t.Fatalf("expected ErrDisabled, got %v", err)
	}
}

func TestParseSSDPResponseHeadersAreCaseInsensitive(t *testing.T) {
	raw := "HTTP/1.1 200 OK\r\n" +
		"location: http://example/device.xml\r\n" +
		"Server: TestServer/1.0\r\n" +
		"st: upnp:rootdevice\r\n" +
		"usn: uuid:1234\r\n\r\n"
	resp, ok := parseSSDPResponse([]byte(raw))
	if !ok {
		t.Fatal("a valid response must parse")
	}
	if resp.Location != "http://example/device.xml" || resp.Server != "TestServer/1.0" ||
		resp.ST != "upnp:rootdevice" || resp.USN != "uuid:1234" {
		t.Fatalf("unexpected parsed response %+v", resp)
	}
	if _, ok := parseSSDPResponse([]byte("NOTIFY * HTTP/1.1\r\nHOST: x\r\n")); ok {
		t.Fatal("a non 200 response must be refused")
	}
	if _, ok := parseSSDPResponse([]byte("HTTP/1.1 404 Not Found\r\nServer: x\r\n")); ok {
		t.Fatal("a 404 response must be refused")
	}
}

func TestSSDPFetchesDescriptionAndBuildsLead(t *testing.T) {
	networkIP := dotted(10, 2, 3, 4)
	var requested string
	scanner := &SSDP{
		LocalNetworks: func() ([]*net.IPNet, []net.IP) {
			return []*net.IPNet{mustNetwork(dotted(10, 2, 3, 0), 24)}, nil
		},
		HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			requested = req.URL.String()
			return textResponse(http.StatusOK, `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <specVersion><major>1</major><minor>0</minor></specVersion>
  <device>
    <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
    <friendlyName> Living Room TV </friendlyName>
    <manufacturer>Samsung Electronics</manufacturer>
    <modelName>Smart TV 55</modelName>
  </device>
</root>`), nil
		})},
	}
	location := fmt.Sprintf("http://%s:49152/desc.xml", networkIP)
	desc, ok := scanner.fetchDescription(context.Background(), location, networkIP)
	if !ok {
		t.Fatal("a private local description URL must be fetched")
	}
	if requested != location {
		t.Fatalf("unexpected request URL %q", requested)
	}
	if desc.FriendlyName != "Living Room TV" || desc.Manufacturer != "Samsung Electronics" ||
		desc.ModelName != "Smart TV 55" || !strings.Contains(desc.DeviceType, "MediaRenderer") {
		t.Fatalf("unexpected description %+v", desc)
	}

	lead := leadFromSSDP(ssdpResponse{
		Address:  networkIP,
		Location: location,
		Server:   "Samsung UPnP/1.0",
		ST:       "upnp:rootdevice",
		USN:      "uuid:tv-1",
	}, desc, true)
	if lead.DeviceName != "Living Room TV" || lead.Vendor != "Samsung Electronics" {
		t.Fatalf("description fields not mapped: %+v", lead)
	}
	if lead.DeviceKind != DeviceKindTV {
		t.Fatalf("MediaRenderer must be classified as tv, got %q", lead.DeviceKind)
	}
	for _, want := range []string{"UPnP", "DLNA"} {
		if !hasItem(lead.Services, want) {
			t.Fatalf("service %q missing: %+v", want, lead.Services)
		}
	}
	if lead.Source != SourceSSDP || !hasItem(lead.Sources, SourceSSDP) {
		t.Fatalf("source tagging missing: %+v", lead)
	}
}

func TestClassifyUPnPMapsKindsAndServices(t *testing.T) {
	cases := []struct {
		name     string
		desc     deviceDescription
		kind     string
		services []string
	}{
		{
			name:     "router",
			desc:     deviceDescription{DeviceType: "urn:schemas-upnp-org:device:InternetGatewayDevice:1", FriendlyName: "Home Router", Manufacturer: "TP-Link"},
			kind:     DeviceKindNetwork,
			services: []string{"UPnP", "Router"},
		},
		{
			name:     "printer",
			desc:     deviceDescription{DeviceType: "urn:schemas-upnp-org:device:Printer:1", FriendlyName: "Office Printer", Manufacturer: "Brother"},
			kind:     DeviceKindNetwork,
			services: []string{"UPnP", "Printer"},
		},
		{
			name:     "media renderer",
			desc:     deviceDescription{DeviceType: "urn:schemas-upnp-org:device:MediaRenderer:1", FriendlyName: "Bedroom TV"},
			kind:     DeviceKindTV,
			services: []string{"UPnP", "DLNA"},
		},
		{
			name:     "media server",
			desc:     deviceDescription{DeviceType: "urn:schemas-upnp-org:device:MediaServer:1", FriendlyName: "Home NAS"},
			kind:     DeviceKindServer,
			services: []string{"UPnP", "DLNA"},
		},
		{
			name:     "computer",
			desc:     deviceDescription{DeviceType: "urn:schemas-upnp-org:device:Basic:1", FriendlyName: "Office Desktop Computer"},
			kind:     DeviceKindComputer,
			services: []string{"UPnP"},
		},
		{
			name:     "phone",
			desc:     deviceDescription{DeviceType: "urn:schemas-upnp-org:device:Basic:1", FriendlyName: "Android Phone"},
			kind:     DeviceKindPhone,
			services: []string{"UPnP"},
		},
		{
			name:     "unknown",
			desc:     deviceDescription{DeviceType: "urn:schemas-upnp-org:device:Basic:1", FriendlyName: "Mystery Box"},
			kind:     DeviceKindUnknown,
			services: []string{"UPnP"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lead := leadFromSSDP(ssdpResponse{Address: "127.0.0.1", Server: "Test/1.0"}, tc.desc, true)
			if lead.DeviceKind != tc.kind {
				t.Fatalf("kind = %q, want %q (lead %+v)", lead.DeviceKind, tc.kind, lead)
			}
			for _, want := range tc.services {
				if !hasItem(lead.Services, want) {
					t.Fatalf("service %q missing: %+v", want, lead.Services)
				}
			}
		})
	}
}

func TestSSDPDescriptionGuardRejectsUnsafeURLs(t *testing.T) {
	var calls atomic.Int32
	scanner := &SSDP{
		LocalNetworks: func() ([]*net.IPNet, []net.IP) {
			return []*net.IPNet{mustNetwork(dotted(10, 2, 3, 0), 24)}, nil
		},
		HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			calls.Add(1)
			return textResponse(http.StatusOK, "<root><device><friendlyName>ok</friendlyName></device></root>"), nil
		})},
	}
	unsafe := []string{
		"https://" + dotted(10, 2, 3, 4) + "/desc.xml",
		"http://8.8.8.8/desc.xml",
		"http://127.0.0.1/desc.xml",
		"http://[::1]/desc.xml",
		"http://169.254.1.1/desc.xml",
		"http://" + dotted(10, 2, 9, 4) + "/desc.xml",
		"http://example.local/desc.xml",
		"ftp://" + dotted(10, 2, 3, 4) + "/desc.xml",
		"http://user@" + dotted(10, 2, 3, 4) + "/desc.xml",
	}
	for _, location := range unsafe {
		if _, ok := scanner.fetchDescription(context.Background(), location, dotted(10, 2, 3, 4)); ok {
			t.Fatalf("unsafe location must be refused: %q", location)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("no unsafe URL may trigger an HTTP request, got %d", calls.Load())
	}

	// Loopback must stay refused even when a local network list contains it.
	loopbackScanner := &SSDP{
		LocalNetworks: func() ([]*net.IPNet, []net.IP) {
			return []*net.IPNet{mustNetwork("127.0.0.0", 8)}, nil
		},
		HTTPClient: scanner.HTTPClient,
	}
	if _, ok := loopbackScanner.fetchDescription(context.Background(), "http://127.0.0.1/desc.xml", "127.0.0.1"); ok {
		t.Fatal("loopback must never be fetched")
	}
	if calls.Load() != 0 {
		t.Fatalf("loopback must not trigger an HTTP request, got %d", calls.Load())
	}

	valid := fmt.Sprintf("http://%s/desc.xml", dotted(10, 2, 3, 4))
	if _, ok := scanner.fetchDescription(context.Background(), valid, dotted(10, 2, 3, 4)); !ok {
		t.Fatal("a private LAN description URL on a local network must be accepted")
	}
	if calls.Load() != 1 {
		t.Fatalf("expected exactly one safe fetch, got %d", calls.Load())
	}
}

func TestSSDPFetchRefusesRedirectsAndOversizedBodies(t *testing.T) {
	networks := func() ([]*net.IPNet, []net.IP) {
		return []*net.IPNet{mustNetwork(dotted(10, 2, 3, 0), 24)}, nil
	}
	location := fmt.Sprintf("http://%s/desc.xml", dotted(10, 2, 3, 4))

	var redirectCalls atomic.Int32
	redirectScanner := &SSDP{
		LocalNetworks: networks,
		HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			redirectCalls.Add(1)
			resp := textResponse(http.StatusFound, "")
			resp.Header.Set("Location", fmt.Sprintf("http://%s/other.xml", dotted(10, 2, 3, 5)))
			resp.Request = req
			return resp, nil
		})},
	}
	if _, ok := redirectScanner.fetchDescription(context.Background(), location, dotted(10, 2, 3, 4)); ok {
		t.Fatal("a redirect must never be accepted")
	}
	if redirectCalls.Load() != 1 {
		t.Fatalf("a redirect must not be followed, got %d requests", redirectCalls.Load())
	}

	oversized := "<root><device><friendlyName>" + strings.Repeat("A", ssdpMaxDescriptionBytes) +
		"</friendlyName></device></root>"
	bigScanner := &SSDP{
		LocalNetworks: networks,
		HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return textResponse(http.StatusOK, oversized), nil
		})},
	}
	if _, ok := bigScanner.fetchDescription(context.Background(), location, dotted(10, 2, 3, 4)); ok {
		t.Fatal("a description larger than 64 KiB must be refused")
	}
}

func TestSSDPMergesWithMDNSAndARP(t *testing.T) {
	ip := dotted(192, 0, 2, 20)
	mdns := []Lead{{
		Address: ip, Hostname: "tv.local", DeviceName: "TV", ServiceType: HTTPService,
		Source: SourceMDNS, Sources: []string{SourceMDNS}, Services: []string{"HTTP"},
		namePriority: 4, hostnamePriority: 4,
	}}
	ssdp := []Lead{{
		Address: ip, DeviceName: "Living Room TV", Source: SourceSSDP,
		Sources: []string{SourceSSDP}, Vendor: "Samsung", DeviceKind: DeviceKindTV,
		Services: []string{"UPnP", "DLNA"}, namePriority: 3,
	}}
	arp := []Lead{{
		Address: ip, DeviceName: "NAS-HOME", Hostname: "NAS-HOME", Source: SourceARP,
		Sources: []string{SourceARP, SourceNetBIOS}, Vendor: "Samsung",
		MACPrefix: "90:09:D0", namePriority: 3, hostnamePriority: 3,
	}}
	merged := mergeLeads(mdns, ssdp, arp)
	if len(merged) != 1 {
		t.Fatalf("leads for the same IP must merge, got %+v", merged)
	}
	lead := merged[0]
	if lead.DeviceName != "TV" {
		t.Fatalf("the highest priority mDNS name must win, got %q", lead.DeviceName)
	}
	for _, source := range []string{SourceMDNS, SourceSSDP, SourceARP, SourceNetBIOS} {
		if !hasItem(lead.Sources, source) {
			t.Fatalf("source %q missing after merge: %+v", source, lead.Sources)
		}
	}
	for _, service := range []string{"HTTP", "UPnP", "DLNA"} {
		if !hasItem(lead.Services, service) {
			t.Fatalf("service %q missing after merge: %+v", service, lead.Services)
		}
	}
}

func TestSSDPFallbackNameDoesNotMaskRealNames(t *testing.T) {
	ip := dotted(192, 0, 2, 21)
	ssdpLead := leadFromSSDP(ssdpResponse{Address: ip, Server: "Test/1.0"}, deviceDescription{}, false)
	if !ssdpLead.fallbackName {
		t.Fatalf("an SSDP response without XML must use the fallback name: %+v", ssdpLead)
	}
	merged := mergeLeads(
		[]Lead{ssdpLead},
		[]Lead{{
			Address: ip, DeviceName: "Office NAS", Hostname: "office-nas.local",
			Source: SourceARP, Sources: []string{SourceARP, SourceNetBIOS},
			namePriority: 3, hostnamePriority: 3,
		}},
	)
	if len(merged) != 1 || merged[0].DeviceName != "Office NAS" || merged[0].Hostname != "office-nas.local" {
		t.Fatalf("a real neighbor name must beat an SSDP fallback name: %+v", merged)
	}
	if !hasItem(merged[0].Sources, SourceSSDP) || !hasItem(merged[0].Sources, SourceNetBIOS) {
		t.Fatalf("merged sources missing: %+v", merged[0].Sources)
	}
}

func TestSSDPDescriptionGuardBindsResponderAndNeverFetchesOwnIP(t *testing.T) {
	var calls atomic.Int32
	v4Net := mustNetwork(dotted(10, 2, 3, 0), 24)
	ownIP := net.ParseIP(dotted(10, 2, 3, 9))
	scanner := &SSDP{
		LocalNetworks: func() ([]*net.IPNet, []net.IP) {
			return []*net.IPNet{v4Net}, []net.IP{ownIP}
		},
		HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			calls.Add(1)
			return textResponse(http.StatusOK, "<root><device><friendlyName>ok</friendlyName></device></root>"), nil
		})},
	}
	location := "http://" + dotted(10, 2, 3, 4) + "/desc.xml"
	if _, ok := scanner.fetchDescription(context.Background(), location, dotted(10, 2, 3, 5)); ok {
		t.Fatal("a LOCATION on a different responder IP must be refused")
	}
	ownLocation := "http://" + dotted(10, 2, 3, 9) + "/desc.xml"
	if _, ok := scanner.fetchDescription(context.Background(), ownLocation, dotted(10, 2, 3, 9)); ok {
		t.Fatal("the controller's own address must never be fetched")
	}
	if calls.Load() != 0 {
		t.Fatalf("mismatched or own addresses must trigger no request, got %d", calls.Load())
	}
	if _, ok := scanner.fetchDescription(context.Background(), location, dotted(10, 2, 3, 4)); !ok {
		t.Fatal("the matching responder private LAN address must be accepted")
	}
	if _, ok := scanner.fetchDescription(context.Background(), location, "::ffff:"+dotted(10, 2, 3, 4)); !ok {
		t.Fatal("an IPv4-mapped IPv6 responder must match after Unmap")
	}
	if calls.Load() != 2 {
		t.Fatalf("expected exactly two accepted fetches, got %d", calls.Load())
	}

	_, v6Net, err := net.ParseCIDR("fd12::/64")
	if err != nil {
		t.Fatalf("parse IPv6 network: %v", err)
	}
	v6Scanner := &SSDP{
		LocalNetworks: func() ([]*net.IPNet, []net.IP) {
			return []*net.IPNet{v6Net}, nil
		},
		HTTPClient: scanner.HTTPClient,
	}
	v6Location := "http://[fd12::7]:8080/desc.xml"
	if _, ok := v6Scanner.fetchDescription(context.Background(), v6Location, "fd12::7"); !ok {
		t.Fatal("a matching IPv6 ULA responder must be accepted")
	}
}

func TestSSDPTransportIgnoresProxyEnvironment(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:9")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9")
	t.Setenv("ALL_PROXY", "http://127.0.0.1:9")
	client := (&SSDP{}).httpClient()
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected a dedicated *http.Transport, got %T", client.Transport)
	}
	if transport.Proxy != nil {
		t.Fatal("SSDP must ignore HTTP_PROXY/HTTPS_PROXY/ALL_PROXY")
	}
}

func TestSSDPUniqueResponseCapAndCancellationAtCapacity(t *testing.T) {
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, addr, readErr := server.ReadFrom(buf); readErr != nil {
				return
			} else {
				for i := 0; i < ssdpMaxResponses+80; i++ {
					response := "HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nUSN: uuid:cap-" + fmt.Sprintf("%03d", i) + "\r\n\r\n"
					_, _ = server.WriteTo([]byte(response), addr)
				}
			}
		}
	}()
	scanner := NewSSDP(250 * time.Millisecond)
	scanner.Target = server.LocalAddr().String()
	scanner.ListenAddress = "127.0.0.1:0"
	scanner.SetEnabled(true)
	leads, err := scanner.Scan(context.Background())
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(leads) > ssdpMaxResponses {
		t.Fatalf("unique responses must be capped at %d, got %d", ssdpMaxResponses, len(leads))
	}
	if len(leads) == 0 {
		t.Fatal("expected some capped responses")
	}

	var calls atomic.Int32
	fetchScanner := &SSDP{
		LocalNetworks: func() ([]*net.IPNet, []net.IP) {
			return []*net.IPNet{mustNetwork(dotted(10, 2, 3, 0), 24)}, nil
		},
		HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			calls.Add(1)
			return textResponse(http.StatusOK, "<root><device><friendlyName>ok</friendlyName></device></root>"), nil
		})},
	}
	responses := make([]ssdpResponse, 0, ssdpMaxResponses+50)
	for i := 0; i < ssdpMaxResponses+50; i++ {
		responses = append(responses, ssdpResponse{
			Address:  dotted(10, 2, 3, 4),
			Location: fmt.Sprintf("http://%s:%d/desc.xml", dotted(10, 2, 3, 4), 8000+i),
			USN:      fmt.Sprintf("uuid:%03d", i),
		})
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	result := fetchScanner.leadsFromResponses(canceled, responses)
	if len(result) > ssdpMaxResponses {
		t.Fatalf("leadsFromResponses must cap at %d, got %d", ssdpMaxResponses, len(result))
	}
	if calls.Load() != 0 {
		t.Fatalf("a canceled context must not fetch descriptions, got %d", calls.Load())
	}
}

func TestSSDPFetchUsesBoundedWorkerPool(t *testing.T) {
	var active, peak atomic.Int32
	release := make(chan struct{})
	scanner := &SSDP{
		LocalNetworks: func() ([]*net.IPNet, []net.IP) {
			return []*net.IPNet{mustNetwork(dotted(10, 2, 3, 0), 24)}, nil
		},
		HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			current := active.Add(1)
			for {
				observed := peak.Load()
				if current <= observed || peak.CompareAndSwap(observed, current) {
					break
				}
			}
			<-release
			active.Add(-1)
			return textResponse(http.StatusOK, "<root><device><friendlyName>ok</friendlyName></device></root>"), nil
		})},
	}
	responses := make([]ssdpResponse, 0, 60)
	for i := 0; i < 60; i++ {
		responses = append(responses, ssdpResponse{
			Address:  dotted(10, 2, 3, 4),
			Location: fmt.Sprintf("http://%s:%d/desc.xml", dotted(10, 2, 3, 4), 9000+i),
			USN:      fmt.Sprintf("uuid:pool-%03d", i),
		})
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		scanner.leadsFromResponses(context.Background(), responses)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for peak.Load() < ssdpFetchWorkers && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if peak.Load() > ssdpFetchWorkers {
		t.Fatalf("the fetch worker pool must stay bounded at %d, got %d", ssdpFetchWorkers, peak.Load())
	}
	close(release)
	wg.Wait()
	if peak.Load() != ssdpFetchWorkers {
		t.Fatalf("expected %d concurrent workers, saw %d", ssdpFetchWorkers, peak.Load())
	}
}
