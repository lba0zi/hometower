package discovery

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

// SSDPAddress is the UPnP/SSDP multicast endpoint.
const SSDPAddress = "239.255.255.250:1900"

const (
	// ssdpMaxTimeout bounds how long one scan listens for responses.
	ssdpMaxTimeout = 2 * time.Second
	// ssdpDescriptionTimeout bounds fetching one XML device description.
	ssdpDescriptionTimeout = 500 * time.Millisecond
	// ssdpMaxDescriptionBytes caps the XML body read from a device.
	ssdpMaxDescriptionBytes = 64 << 10
	// ssdpMaxResponses caps the unique responses retained by one scan.
	ssdpMaxResponses = 256
	// ssdpFetchWorkers is the fixed number of description fetch workers.
	ssdpFetchWorkers = 6
)

// SSDPScanner is the UPnP/SSDP source the LAN provider composes.
type SSDPScanner interface {
	Scan(ctx context.Context) ([]Lead, error)
}

// SSDP is the pure-Go UPnP/SSDP discovery source.
//
// It sends the standard M-SEARCH request to the SSDP multicast address and
// reads responses for a short window. A device description is only fetched
// from an http URL on a private address that matches the local interface
// networks; redirects are never followed, loopback and public addresses are
// always refused, and the body is capped at 64 KiB.
type SSDP struct {
	// Timeout bounds how long responses are collected.
	Timeout time.Duration
	// Target overrides the multicast destination, for loopback tests only.
	Target string
	// ListenAddress overrides the local bind address. Empty means ":0".
	ListenAddress string
	// LocalNetworks reports the local interface networks and addresses.
	LocalNetworks func() (networks []*net.IPNet, own []net.IP)
	// HTTPClient is an optional transport injection for tests. Its transport
	// is reused, but timeout and redirect refusal are always enforced.
	HTTPClient *http.Client

	mu      sync.Mutex
	enabled bool

	transportOnce sync.Once
	transport     *http.Transport
}

// NewSSDP returns a disabled SSDP provider with a two second collection window.
func NewSSDP(timeout time.Duration) *SSDP {
	if timeout <= 0 || timeout > ssdpMaxTimeout {
		timeout = ssdpMaxTimeout
	}
	return &SSDP{Timeout: timeout, LocalNetworks: localInterfaceNetworks}
}

// Name identifies the source.
func (s *SSDP) Name() string { return "ssdp" }

// SetEnabled switches the provider on or off.
func (s *SSDP) SetEnabled(enabled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enabled = enabled
}

// Enabled reports whether the provider may scan.
func (s *SSDP) Enabled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enabled
}

type ssdpResponse struct {
	StatusLine string
	Location   string
	Server     string
	ST         string
	USN        string
	Address    string
}

func (r ssdpResponse) key() string {
	if usn := strings.ToLower(strings.TrimSpace(r.USN)); usn != "" {
		return usn
	}
	if location := strings.ToLower(strings.TrimSpace(r.Location)); location != "" {
		return location
	}
	return strings.ToLower(strings.TrimSpace(r.Server)) + "|" + strings.ToLower(strings.TrimSpace(r.ST))
}

// Scan sends both M-SEARCH queries and returns one lead per responding device.
func (s *SSDP) Scan(ctx context.Context) ([]Lead, error) {
	if !s.Enabled() {
		return nil, ErrDisabled
	}
	timeout := s.Timeout
	if timeout <= 0 || timeout > ssdpMaxTimeout {
		timeout = ssdpMaxTimeout
	}
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}

	// An unconnected socket is required so unicast responses from each
	// device's own address are accepted.
	conn, err := net.ListenPacket("udp4", localBind(ctx, s.listenAddress()))
	if err != nil {
		return nil, fmt.Errorf("discovery: open the SSDP socket: %w", err)
	}
	defer conn.Close()
	stop := closeOnCancel(ctx, conn)
	defer stop()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, fmt.Errorf("discovery: set the SSDP deadline: %w", err)
	}
	target, err := net.ResolveUDPAddr("udp4", s.target())
	if err != nil {
		return nil, fmt.Errorf("discovery: resolve the SSDP endpoint: %w", err)
	}
	for _, st := range []string{"upnp:rootdevice", "ssdp:all"} {
		if _, err := conn.WriteTo(encodeMSearch(st), target); err != nil {
			return nil, fmt.Errorf("discovery: send the SSDP query: %w", err)
		}
	}

	responses := make([]ssdpResponse, 0, 8)
	seen := map[string]bool{}
	buf := make([]byte, 8192)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			break
		}
		parsed, ok := parseSSDPResponse(buf[:n])
		if !ok {
			continue
		}
		ip := responseIP(addr)
		if ip == "" || !allowedSource(ctx, ip) {
			continue
		}
		parsed.Address = ip
		key := parsed.key()
		if seen[key] {
			continue
		}
		seen[key] = true
		responses = append(responses, parsed)
		if len(responses) >= ssdpMaxResponses {
			break
		}
	}
	return s.leadsFromResponses(ctx, responses), nil
}

func (s *SSDP) target() string {
	if strings.TrimSpace(s.Target) == "" {
		return SSDPAddress
	}
	return s.Target
}

func (s *SSDP) listenAddress() string {
	if strings.TrimSpace(s.ListenAddress) == "" {
		return ":0"
	}
	return s.ListenAddress
}

func responseIP(addr net.Addr) string {
	switch value := addr.(type) {
	case *net.UDPAddr:
		if value != nil && value.IP != nil {
			return value.IP.String()
		}
	case *net.IPAddr:
		if value != nil && value.IP != nil {
			return value.IP.String()
		}
	default:
		if addr != nil {
			host, _, err := net.SplitHostPort(addr.String())
			if err == nil {
				if ip := net.ParseIP(host); ip != nil {
					return ip.String()
				}
			}
		}
	}
	return ""
}

func encodeMSearch(st string) []byte {
	var b strings.Builder
	b.WriteString("M-SEARCH * HTTP/1.1\r\n")
	b.WriteString("HOST: " + SSDPAddress + "\r\n")
	b.WriteString("MAN: \"ssdp:discover\"\r\n")
	b.WriteString("MX: 1\r\n")
	b.WriteString("ST: " + st + "\r\n")
	b.WriteString("\r\n")
	return []byte(b.String())
}

// parseSSDPResponse parses one HTTP response datagram from a device.
func parseSSDPResponse(raw []byte) (ssdpResponse, bool) {
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	if len(lines) == 0 {
		return ssdpResponse{}, false
	}
	first := strings.TrimSpace(lines[0])
	if !strings.HasPrefix(first, "HTTP/") {
		return ssdpResponse{}, false
	}
	fields := strings.Fields(first)
	if len(fields) < 2 || fields[1] != "200" {
		return ssdpResponse{}, false
	}
	resp := ssdpResponse{StatusLine: first}
	for _, line := range lines[1:] {
		index := strings.Index(line, ":")
		if index <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:index]))
		value := strings.TrimSpace(line[index+1:])
		switch key {
		case "location":
			resp.Location = value
		case "server":
			resp.Server = value
		case "st":
			resp.ST = value
		case "usn":
			resp.USN = value
		}
	}
	if resp.Location == "" && resp.Server == "" && resp.ST == "" && resp.USN == "" {
		return ssdpResponse{}, false
	}
	return resp, true
}

type deviceDescription struct {
	FriendlyName string
	Manufacturer string
	ModelName    string
	DeviceType   string
}

type xmlDeviceDescription struct {
	XMLName xml.Name `xml:"root"`
	Device  struct {
		DeviceType   string `xml:"deviceType"`
		FriendlyName string `xml:"friendlyName"`
		Manufacturer string `xml:"manufacturer"`
		ModelName    string `xml:"modelName"`
	} `xml:"device"`
}

// parseDeviceDescription extracts the device fields from a UPnP description.
func parseDeviceDescription(body []byte) (deviceDescription, error) {
	var root xmlDeviceDescription
	if err := xml.Unmarshal(body, &root); err != nil {
		return deviceDescription{}, err
	}
	clean := func(value string) string {
		value = strings.TrimSpace(value)
		if len(value) > 160 {
			value = strings.TrimSpace(value[:160])
		}
		return value
	}
	desc := deviceDescription{
		FriendlyName: clean(root.Device.FriendlyName),
		Manufacturer: clean(root.Device.Manufacturer),
		ModelName:    clean(root.Device.ModelName),
		DeviceType:   clean(root.Device.DeviceType),
	}
	if desc.FriendlyName == "" && desc.Manufacturer == "" && desc.ModelName == "" && desc.DeviceType == "" {
		return desc, errors.New("discovery: empty UPnP device description")
	}
	return desc, nil
}

func normalizeNetip(value string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// allowedDescriptionURL validates a description URL against the strict SSRF
// guard: http only, a literal private LAN IP that belongs to a local
// interface network, never loopback or a public address, never a hostname
// that would require DNS resolution, never the controller's own address and
// always the exact IP the SSDP datagram came from.
func (s *SSDP) allowedDescriptionURL(raw, responderIP string) (string, bool) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed == nil {
		return "", false
	}
	if !strings.EqualFold(parsed.Scheme, "http") {
		return "", false
	}
	if parsed.User != nil {
		return "", false
	}
	host := parsed.Hostname()
	if host == "" {
		return "", false
	}
	ip, ok := normalizeNetip(host)
	if !ok {
		return "", false
	}
	responder, ok := normalizeNetip(responderIP)
	if !ok || ip != responder {
		return "", false
	}
	netIP := net.IP(ip.AsSlice())
	if !isPrivateLANIP(netIP) {
		return "", false
	}
	var (
		networks []*net.IPNet
		own      []net.IP
	)
	if s.LocalNetworks != nil {
		networks, own = s.LocalNetworks()
	}
	for _, ownIP := range own {
		if ownIP != nil {
			if ownAddr, ok := netip.AddrFromSlice(ownIP); ok && ownAddr.Unmap() == ip {
				return "", false
			}
		}
	}
	if !ipInNetworks(netIP, networks) {
		return "", false
	}
	return parsed.String(), true
}

func isPrivateLANIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		switch {
		case v4[0] == 10:
			return true
		case v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31:
			return true
		case v4[0] == 192 && v4[1] == 168:
			return true
		default:
			return false
		}
	}
	if v6 := ip.To16(); v6 != nil {
		// Unique local addresses fc00::/7.
		return v6[0]&0xfe == 0xfc
	}
	return false
}

func ipInNetworks(ip net.IP, networks []*net.IPNet) bool {
	for _, network := range networks {
		if network != nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *SSDP) httpClient() *http.Client {
	var transport http.RoundTripper
	if s.HTTPClient != nil && s.HTTPClient.Transport != nil {
		transport = s.HTTPClient.Transport
	} else {
		s.transportOnce.Do(func() {
			dialer := &net.Dialer{Timeout: ssdpDescriptionTimeout}
			// One-shot description fetches must never leave an idle keep-alive
			// TCP socket behind. Keep-alives are disabled and the transport is
			// reused with a short idle timeout as a second line of defence.
			s.transport = &http.Transport{
				Proxy:               nil,
				DialContext:         dialer.DialContext,
				DisableKeepAlives:   true,
				IdleConnTimeout:     time.Second,
				MaxIdleConns:        1,
				MaxIdleConnsPerHost: 1,
			}
		})
		transport = s.transport
	}
	return &http.Client{
		Transport: transport,
		Timeout:   ssdpDescriptionTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// fetchDescription safely fetches and parses one UPnP device description.
func (s *SSDP) fetchDescription(ctx context.Context, location, responderIP string) (deviceDescription, bool) {
	allowed, ok := s.allowedDescriptionURL(location, responderIP)
	if !ok {
		return deviceDescription{}, false
	}
	fetchCtx, cancel := context.WithTimeout(ctx, ssdpDescriptionTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, allowed, nil)
	if err != nil {
		return deviceDescription{}, false
	}
	client := s.httpClient()
	if closer, ok := client.Transport.(interface{ CloseIdleConnections() }); ok {
		defer closer.CloseIdleConnections()
	}
	resp, err := client.Do(req)
	if err != nil {
		return deviceDescription{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return deviceDescription{}, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, ssdpMaxDescriptionBytes+1))
	if err != nil || len(body) > ssdpMaxDescriptionBytes {
		return deviceDescription{}, false
	}
	desc, err := parseDeviceDescription(body)
	if err != nil {
		return deviceDescription{}, false
	}
	return desc, true
}

func (s *SSDP) leadsFromResponses(ctx context.Context, responses []ssdpResponse) []Lead {
	if len(responses) == 0 {
		return nil
	}
	if len(responses) > ssdpMaxResponses {
		responses = responses[:ssdpMaxResponses]
	}
	type result struct {
		resp ssdpResponse
		desc deviceDescription
		ok   bool
	}
	results := make([]result, len(responses))
	jobs := make(chan int, len(responses))
	for index := range responses {
		results[index] = result{resp: responses[index]}
		if strings.TrimSpace(responses[index].Location) == "" {
			continue
		}
		jobs <- index
	}
	close(jobs)
	workers := ssdpFetchWorkers
	if workers > len(responses) {
		workers = len(responses)
	}
	var wg sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				if ctx.Err() != nil {
					return
				}
				resp := responses[index]
				desc, ok := s.fetchDescription(ctx, resp.Location, resp.Address)
				results[index] = result{resp: resp, desc: desc, ok: ok}
			}
		}()
	}
	wg.Wait()

	leads := make([]Lead, 0, len(responses))
	for _, item := range results {
		if item.resp.Address == "" {
			continue
		}
		leads = append(leads, leadFromSSDP(item.resp, item.desc, item.ok))
	}
	return mergeLeads(leads)
}

func leadFromSSDP(resp ssdpResponse, desc deviceDescription, hasDesc bool) Lead {
	txt := map[string]string{}
	if resp.Server != "" {
		txt["server"] = resp.Server
	}
	if resp.Location != "" {
		txt["location"] = resp.Location
	}
	if hasDesc {
		if desc.ModelName != "" {
			txt["model"] = desc.ModelName
		}
		if desc.DeviceType != "" {
			txt["deviceType"] = desc.DeviceType
		}
	}
	lead := Lead{
		Address: normalizeAddress(resp.Address),
		Source:  SourceSSDP,
		Sources: []string{SourceSSDP},
		TXT:     txt,
	}
	if len(txt) == 0 {
		lead.TXT = nil
	}
	if hasDesc {
		name := strings.TrimSpace(desc.FriendlyName)
		if name == "" {
			switch {
			case desc.Manufacturer != "" && desc.ModelName != "":
				name = desc.Manufacturer + " " + desc.ModelName
			case desc.ModelName != "":
				name = desc.ModelName
			default:
				name = desc.Manufacturer
			}
		}
		if name != "" {
			lead.DeviceName = name
			lead.namePriority = 3
		}
		if manufacturer := strings.TrimSpace(desc.Manufacturer); manufacturer != "" {
			lead.Vendor = manufacturer
			if hint := osHintFromVendor(manufacturer); hint != "" {
				lead.OSHint = hint
				lead.osPriority = 2
			}
		}
	}
	kind, services := classifyUPnP(desc, hasDesc)
	lead.DeviceKind = kind
	lead.Services = services
	if kind != "" && kind != DeviceKindUnknown && lead.TXT != nil {
		lead.TXT["upnpKind"] = kind
	}
	if kind == DeviceKindPhone {
		lead.OSHint = "android"
		lead.osPriority = 2
	}
	return finalizeLead(lead)
}

// classifyUPnP maps a UPnP device type and manufacturer/model hints to a
// normalized device kind and short service tags.
func classifyUPnP(desc deviceDescription, hasDesc bool) (string, []string) {
	services := []string{"UPnP"}
	if !hasDesc {
		return DeviceKindUnknown, services
	}
	haystack := strings.ToLower(strings.Join([]string{
		desc.DeviceType, desc.Manufacturer, desc.ModelName, desc.FriendlyName,
	}, " "))
	deviceType := strings.ToLower(desc.DeviceType)
	containsAny := func(value string, needles ...string) bool {
		for _, needle := range needles {
			if strings.Contains(value, needle) {
				return true
			}
		}
		return false
	}
	if containsAny(haystack, "mediarenderer", "mediaserver", "dlna", "digital media") {
		services = appendUnique(services, "DLNA")
	}
	switch {
	case containsAny(deviceType, "internetgatewaydevice", "wandevice", "wanconnectiondevice") ||
		containsAny(haystack, "router", "gateway", "access point", "wireless extender", "mesh wifi", "modem"):
		services = appendUnique(services, "Router")
		return DeviceKindNetwork, services
	case containsAny(haystack, "printer", "print server"):
		services = appendUnique(services, "Printer")
		return DeviceKindNetwork, services
	case containsAny(deviceType, "mediarenderer") ||
		containsAny(haystack, "smart tv", "television", "android tv", "google tv", "google cast", "chromecast"):
		return DeviceKindTV, services
	case containsAny(deviceType, "mediaserver") ||
		containsAny(haystack, "nas", "network attached storage", "network storage", "file server"):
		return DeviceKindServer, services
	case containsAny(haystack, "phone", "mobile", "android", "iphone"):
		return DeviceKindPhone, services
	case containsAny(haystack, "computer", "desktop", "laptop", "notebook", "workstation", "windows", "macbook"):
		return DeviceKindComputer, services
	case containsAny(deviceType, "printer", "scanner"):
		services = appendUnique(services, "Printer")
		return DeviceKindNetwork, services
	default:
		return DeviceKindUnknown, services
	}
}
