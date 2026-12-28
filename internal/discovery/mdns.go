package discovery

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// MulticastAddress is the mDNS endpoint. A scan only ever sends to it, and
// only when an operator switched discovery on.
const MulticastAddress = "224.0.0.251:5353"

// DefaultQuery is the DNS-SD service hometower looks for first.
const DefaultQuery = "_ssh._tcp.local."

// Android 11+ wireless debugging advertises a connect endpoint and, while a
// pairing dialogue is open, a pairing endpoint.
const (
	ADBTLSService        = "_adb-tls-connect._tcp.local."
	ADBTLSPairingService = "_adb-tls-pairing._tcp.local."
)

// Common local network presence and naming services. They do not by
// themselves make a device manageable; they let HomeTower show a friendly
// name, model and device category for devices that never advertise SSH.
const (
	SFTPService        = "_sftp-ssh._tcp.local."
	WorkstationService = "_workstation._tcp.local."
	SMBService         = "_smb._tcp.local."
	RFBService         = "_rfb._tcp.local."
	HTTPService        = "_http._tcp.local."
	DeviceInfoService  = "_device-info._tcp.local."
	AirPlayService     = "_airplay._tcp.local."
	GoogleCastService  = "_googlecast._tcp.local."
)

// DefaultQueries is the ordered list of DNS-SD service types one default
// scan asks for. The management services stay first so existing callers
// that only understand SSH and ADB still see their answers first.
func DefaultQueries() []string {
	return []string{
		DefaultQuery,
		ADBTLSService,
		ADBTLSPairingService,
		SFTPService,
		WorkstationService,
		SMBService,
		RFBService,
		HTTPService,
		DeviceInfoService,
		AirPlayService,
		GoogleCastService,
		"_ipp._tcp.local.",
		"_ipps._tcp.local.",
		"_raop._tcp.local.",
		"_hap._tcp.local.",
		"_companion-link._tcp.local.",
		"_googlezone._tcp.local.",
		"_matter._tcp.local.",
	}
}

// DNS record types used here.
const (
	typeA    uint16 = 1
	typePTR  uint16 = 12
	typeTXT  uint16 = 16
	typeAAAA uint16 = 28
	typeSRV  uint16 = 33
)

// classINUnicast is the DNS class IN with the QU (unicast response) bit set,
// which asks a responder to answer directly to the source port of the query.
const classINUnicast uint16 = 0x8001

var errBadMessage = errors.New("discovery: malformed mDNS message")

// MDNS is the optional local mDNS provider.
//
// It is disabled until SetEnabled(true) is called, and it is only ever
// constructed by the real takeover mode. A scan sends one multicast query and
// reads the answers for a short window; it never connects to a device.
type MDNS struct {
	// Timeout bounds one scan.
	Timeout time.Duration
	// Query is the DNS-SD service name.
	Query string
	// Target overrides the destination of the query. Empty means
	// MulticastAddress. It exists so a test can point a scan at a loopback
	// socket without ever touching a real multicast group.
	Target string
	// ListenAddress overrides the local bind address. Empty means ":0".
	ListenAddress string

	mu      sync.Mutex
	enabled bool
}

// NewMDNS returns a disabled provider.
func NewMDNS(timeout time.Duration) *MDNS {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	return &MDNS{Timeout: timeout, Query: DefaultQuery}
}

// Name identifies the provider.
func (m *MDNS) Name() string { return "mdns" }

// SetEnabled switches the provider on or off.
func (m *MDNS) SetEnabled(enabled bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.enabled = enabled
}

// Enabled reports whether the provider may scan.
func (m *MDNS) Enabled() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.enabled
}

func (m *MDNS) query() string {
	if strings.TrimSpace(m.Query) == "" {
		return DefaultQuery
	}
	return m.Query
}

// queries returns the DNS-SD services one scan asks for. An explicitly set
// custom query is honoured on its own; the default scan asks for the
// management services and the common LAN presence services in one pass.
func (m *MDNS) queries() []string {
	if strings.TrimSpace(m.Query) == "" || strings.EqualFold(m.query(), DefaultQuery) {
		return DefaultQueries()
	}
	return []string{m.query()}
}

// Scan sends one mDNS query and returns the leads it can resolve.
func (m *MDNS) Scan(ctx context.Context) ([]Lead, error) {
	if !m.Enabled() {
		return nil, ErrDisabled
	}
	timeout := m.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}

	// An unconnected socket is mandatory here. A connected UDP socket only
	// accepts datagrams whose source address is the multicast group, so the
	// unicast answer of a real device, which comes from its own address,
	// would be dropped by the kernel.
	conn, err := net.ListenPacket("udp4", localBind(ctx, m.listenAddress()))
	if err != nil {
		return nil, fmt.Errorf("discovery: open the mDNS socket: %w", err)
	}
	defer conn.Close()
	stop := closeOnCancel(ctx, conn)
	defer stop()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, fmt.Errorf("discovery: set the mDNS deadline: %w", err)
	}
	target, err := net.ResolveUDPAddr("udp4", m.target())
	if err != nil {
		return nil, fmt.Errorf("discovery: resolve the mDNS endpoint: %w", err)
	}
	services := m.queries()
	for _, service := range services {
		if _, err := conn.WriteTo(encodeQuery(service, typePTR), target); err != nil {
			return nil, fmt.Errorf("discovery: send the mDNS query: %w", err)
		}
	}

	records := make([]record, 0, 16)
	buf := make([]byte, 4096)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			break
		}
		if !allowedSource(ctx, responseIP(addr)) {
			continue
		}
		parsed, err := parseMessage(buf[:n])
		if err != nil {
			continue
		}
		records = append(records, parsed...)
	}
	return leadsFromServiceRecords(services, records), nil
}

func (m *MDNS) target() string {
	if strings.TrimSpace(m.Target) == "" {
		return MulticastAddress
	}
	return m.Target
}

func (m *MDNS) listenAddress() string {
	if strings.TrimSpace(m.ListenAddress) == "" {
		return ":0"
	}
	return m.ListenAddress
}

// closeOnCancel closes conn as soon as ctx is done, so a read that is waiting
// for an answer is interrupted immediately. The returned function stops the
// watcher and must be called once the scan settled.
func closeOnCancel(ctx context.Context, conn net.PacketConn) func() {
	stop := make(chan struct{})
	settled := make(chan struct{})
	go func() {
		defer close(settled)
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-stop:
		}
	}()
	return func() {
		close(stop)
		<-settled
	}
}

type record struct {
	name   string
	typ    uint16
	ptr    string
	port   int
	target string
	ip     net.IP
	txt    []string
}

// addressRank scores one address for the same host name: an IPv4 address
// wins, a routable IPv6 address comes next, and a link-local IPv6 address is
// only used when nothing better was announced.
func addressRank(ip net.IP) int {
	switch {
	case ip == nil:
		return 0
	case ip.To4() != nil:
		return 3
	case ip.IsLinkLocalUnicast():
		return 1
	default:
		return 2
	}
}

// leadsFromRecords turns DNS-SD answers for one service into leads.
func leadsFromRecords(service string, records []record) []Lead {
	return leadsFromServiceRecords([]string{service}, records)
}

// leadsFromServiceRecords turns DNS-SD answers for one or more services into
// leads. Each lead keeps the service type of the PTR record it came from, so
// an SSH host and an Android wireless debugging endpoint never look alike.
func leadsFromServiceRecords(services []string, records []record) []Lead {
	wanted := make(map[string]bool, len(services))
	for _, service := range services {
		wanted[strings.ToLower(service)] = true
	}
	type ptrEntry struct {
		service  string
		instance string
	}
	ptrs := make([]ptrEntry, 0, 4)
	srv := map[string]record{}
	hosts := map[string]net.IP{}
	txts := map[string]map[string]string{}

	for _, item := range records {
		switch item.typ {
		case typePTR:
			if wanted[strings.ToLower(item.name)] && item.ptr != "" {
				ptrs = append(ptrs, ptrEntry{service: item.name, instance: item.ptr})
			}
		case typeSRV:
			srv[strings.ToLower(item.name)] = item
		case typeTXT:
			key := strings.ToLower(item.name)
			if txts[key] == nil {
				txts[key] = map[string]string{}
			}
			for _, entry := range item.txt {
				parts := strings.SplitN(entry, "=", 2)
				if len(parts) != 2 {
					continue
				}
				k := strings.ToLower(strings.TrimSpace(parts[0]))
				if k != "" {
					txts[key][k] = strings.TrimSpace(parts[1])
				}
			}
		case typeA, typeAAAA:
			if item.ip == nil {
				continue
			}
			key := strings.ToLower(item.name)
			// A host may answer with both an A and an AAAA record, and the
			// order they arrive in is not defined. A link-local IPv6 address
			// cannot be reached from another host, so it must never replace
			// an IPv4 or a routable IPv6 answer for the same name.
			if current, ok := hosts[key]; ok && addressRank(current) >= addressRank(item.ip) {
				continue
			}
			hosts[key] = item.ip
		}
	}

	leads := make([]Lead, 0, len(ptrs))
	seen := map[string]bool{}
	for _, ptr := range ptrs {
		entry, ok := srv[strings.ToLower(ptr.instance)]
		if !ok {
			continue
		}
		address := ""
		if ip, ok := hosts[strings.ToLower(entry.target)]; ok {
			address = ip.String()
		}
		key := ptr.service + "|" + ptr.instance + "|" + address
		if seen[key] {
			continue
		}
		seen[key] = true
		txt := txts[strings.ToLower(ptr.instance)]
		hostname := strings.TrimSuffix(entry.target, ".")
		deviceName := friendlyInstanceName(ptr.instance, ptr.service)
		if deviceName == "" {
			deviceName = shortHostname(hostname)
		}
		osHint := osHintFromTXT(txt)
		if osHint == "" {
			osHint = osHintFromService(ptr.service)
		}
		services := []string{}
		if tag := serviceTag(ptr.service); tag != "" {
			services = append(services, tag)
		}
		leads = append(leads, Lead{
			Hostname:         hostname,
			DeviceName:       deviceName,
			Address:          address,
			Port:             entry.port,
			ServiceType:      ptr.service,
			Source:           SourceMDNS,
			DeviceKind:       deviceKindFromHints(services, "", osHint, txt),
			OSHint:           osHint,
			ProtocolHint:     protocolHintFromService(ptr.service),
			Services:         services,
			Sources:          []string{SourceMDNS},
			TXT:              txt,
			namePriority:     4,
			hostnamePriority: 4,
			portPriority:     3,
			osPriority:       3,
		})
	}
	return leads
}

func encodeName(name string) []byte {
	out := make([]byte, 0, len(name)+2)
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if label == "" {
			continue
		}
		if len(label) > 63 {
			label = label[:63]
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)
	return out
}

// encodeQuery builds a single question mDNS query.
func encodeQuery(name string, qtype uint16) []byte {
	msg := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(msg[4:6], 1) // one question
	msg = append(msg, encodeName(name)...)
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	msg = binary.BigEndian.AppendUint16(msg, classINUnicast)
	return msg
}

// parseMessage reads every answer, authority and additional record.
func parseMessage(msg []byte) ([]record, error) {
	if len(msg) < 12 {
		return nil, errBadMessage
	}
	questions := int(binary.BigEndian.Uint16(msg[4:6]))
	answers := int(binary.BigEndian.Uint16(msg[6:8]))
	authority := int(binary.BigEndian.Uint16(msg[8:10]))
	additional := int(binary.BigEndian.Uint16(msg[10:12]))

	offset := 12
	for i := 0; i < questions; i++ {
		_, next, err := readName(msg, offset)
		if err != nil {
			return nil, err
		}
		offset = next + 4
		if offset > len(msg) {
			return nil, errBadMessage
		}
	}

	total := answers + authority + additional
	records := make([]record, 0, total)
	for i := 0; i < total; i++ {
		name, next, err := readName(msg, offset)
		if err != nil {
			return records, err
		}
		offset = next
		if offset+10 > len(msg) {
			return records, errBadMessage
		}
		typ := binary.BigEndian.Uint16(msg[offset : offset+2])
		rdLength := int(binary.BigEndian.Uint16(msg[offset+8 : offset+10]))
		offset += 10
		if offset+rdLength > len(msg) {
			return records, errBadMessage
		}
		rdata := msg[offset : offset+rdLength]
		records = append(records, decodeRecord(msg, name, typ, rdata, offset))
		offset += rdLength
	}
	return records, nil
}

func decodeRecord(msg []byte, name string, typ uint16, rdata []byte, rdataOffset int) record {
	item := record{name: name, typ: typ}
	switch typ {
	case typePTR:
		if target, _, err := readName(msg, rdataOffset); err == nil {
			item.ptr = target
		}
	case typeSRV:
		if len(rdata) >= 6 {
			item.port = int(binary.BigEndian.Uint16(rdata[4:6]))
			if target, _, err := readName(msg, rdataOffset+6); err == nil {
				item.target = target
			}
		}
	case typeA:
		if len(rdata) == 4 {
			item.ip = net.IP(append([]byte(nil), rdata...))
		}
	case typeAAAA:
		if len(rdata) == 16 {
			item.ip = net.IP(append([]byte(nil), rdata...))
		}
	case typeTXT:
		offset := 0
		for offset < len(rdata) {
			length := int(rdata[offset])
			offset++
			if offset+length > len(rdata) {
				break
			}
			item.txt = append(item.txt, string(rdata[offset:offset+length]))
			offset += length
		}
	}
	return item
}

// isValidMDNSLabel reports whether a decoded DNS label is clean printable
// UTF-8 text. Legacy OEM codepages such as GBK/CP936 are not valid UTF-8 and
// two-byte sequences outside Latin letters are treated as mojibake, matching
// the NetBIOS name rule.
func isValidMDNSLabel(raw []byte) bool {
	if len(raw) == 0 || len(raw) > 63 || !utf8.Valid(raw) {
		return false
	}
	for _, b := range raw {
		if b < 0x20 || b == 0x7f {
			return false
		}
	}
	for _, r := range string(raw) {
		if r == utf8.RuneError || unicode.IsControl(r) {
			return false
		}
		if r >= 0x80 && r <= 0x7ff && !unicode.Is(unicode.Latin, r) {
			return false
		}
	}
	return true
}

// readName decodes a possibly compressed domain name and returns the offset
// that follows it in the original stream.
func readName(msg []byte, offset int) (string, int, error) {
	labels := make([]string, 0, 4)
	position := offset
	end := -1
	for hops := 0; hops < 64; hops++ {
		if position >= len(msg) {
			return "", 0, errBadMessage
		}
		length := int(msg[position])
		switch {
		case length == 0:
			position++
			if end < 0 {
				end = position
			}
			if len(labels) == 0 {
				return ".", end, nil
			}
			return strings.Join(labels, ".") + ".", end, nil
		case length&0xC0 == 0xC0:
			if position+1 >= len(msg) {
				return "", 0, errBadMessage
			}
			pointer := int(msg[position]&0x3F)<<8 | int(msg[position+1])
			if end < 0 {
				end = position + 2
			}
			if pointer >= len(msg) {
				return "", 0, errBadMessage
			}
			position = pointer
		default:
			position++
			if position+length > len(msg) {
				return "", 0, errBadMessage
			}
			label := msg[position : position+length]
			if !isValidMDNSLabel(label) {
				return "", 0, errBadMessage
			}
			labels = append(labels, string(label))
			position += length
		}
	}
	return "", 0, errBadMessage
}
