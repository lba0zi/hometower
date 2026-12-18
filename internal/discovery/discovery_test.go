package discovery

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"
)

func TestServiceIsOffUntilSwitchedOn(t *testing.T) {
	provider := NewStatic(Lead{Hostname: "node.local", Address: "127.0.0.1", Port: 22})
	service := NewService(provider)

	if service.Enabled() {
		t.Fatal("discovery must be off by default")
	}
	if _, err := service.Scan(context.Background()); !errors.Is(err, ErrDisabled) {
		t.Fatalf("expected ErrDisabled, got %v", err)
	}

	service.SetEnabled(true)
	leads, err := service.Scan(context.Background())
	if err != nil || len(leads) != 1 || leads[0].Hostname != "node.local" {
		t.Fatalf("unexpected scan result: %+v %v", leads, err)
	}

	service.SetEnabled(false)
	if _, err := service.Scan(context.Background()); !errors.Is(err, ErrDisabled) {
		t.Fatalf("switching discovery off must stop scanning, got %v", err)
	}
}

func TestServiceWithoutAProvider(t *testing.T) {
	service := NewService(nil)
	service.SetEnabled(true)
	if _, err := service.Scan(context.Background()); !errors.Is(err, ErrNoProvider) {
		t.Fatalf("expected ErrNoProvider, got %v", err)
	}
}

func TestMDNSRefusesToScanWhileDisabled(t *testing.T) {
	provider := NewMDNS(0)
	if provider.Enabled() {
		t.Fatal("the mDNS provider must start disabled")
	}
	if _, err := provider.Scan(context.Background()); !errors.Is(err, ErrDisabled) {
		t.Fatalf("expected ErrDisabled, got %v", err)
	}
}

func TestEncodeAndParseQuery(t *testing.T) {
	query := encodeQuery(DefaultQuery, typePTR)
	if len(query) < 12 {
		t.Fatal("a query needs a header")
	}
	if got := binary.BigEndian.Uint16(query[4:6]); got != 1 {
		t.Fatalf("expected exactly one question, got %d", got)
	}
	name, next, err := readName(query, 12)
	if err != nil {
		t.Fatalf("read name: %v", err)
	}
	if name != DefaultQuery {
		t.Fatalf("unexpected question name %q", name)
	}
	if binary.BigEndian.Uint16(query[next:next+2]) != typePTR {
		t.Fatal("the question must ask for a PTR record")
	}
}

// buildAnswer assembles a small mDNS answer with a compressed name.
func buildAnswer(service, instance, target string, port uint16, ip net.IP) []byte {
	msg := make([]byte, 12, 256)
	binary.BigEndian.PutUint16(msg[6:8], 1)   // one answer
	binary.BigEndian.PutUint16(msg[10:12], 2) // two additional records

	// PTR answer: service -> instance
	msg = append(msg, encodeName(service)...)
	msg = binary.BigEndian.AppendUint16(msg, typePTR)
	msg = binary.BigEndian.AppendUint16(msg, 1)
	msg = binary.BigEndian.AppendUint32(msg, 120)
	ptrData := encodeName(instance)
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(ptrData)))
	msg = append(msg, ptrData...)

	// SRV additional: instance -> target:port
	msg = append(msg, encodeName(instance)...)
	msg = binary.BigEndian.AppendUint16(msg, typeSRV)
	msg = binary.BigEndian.AppendUint16(msg, 1)
	msg = binary.BigEndian.AppendUint32(msg, 120)
	srvData := make([]byte, 6, 64)
	binary.BigEndian.PutUint16(srvData[4:6], port)
	srvData = append(srvData, encodeName(target)...)
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(srvData)))
	msg = append(msg, srvData...)

	// A additional: target -> ip
	msg = append(msg, encodeName(target)...)
	msg = binary.BigEndian.AppendUint16(msg, typeA)
	msg = binary.BigEndian.AppendUint16(msg, 1)
	msg = binary.BigEndian.AppendUint32(msg, 120)
	msg = binary.BigEndian.AppendUint16(msg, 4)
	msg = append(msg, ip.To4()...)

	return msg
}

func TestParseMessageBuildsLeads(t *testing.T) {
	ip := net.IPv4(127, 0, 0, 1)
	msg := buildAnswer(DefaultQuery, "node._ssh._tcp.local.", "node.local.", 2222, ip)

	records, err := parseMessage(msg)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(records) != 3 {
		t.Fatalf("expected three records, got %d", len(records))
	}

	leads := leadsFromRecords(DefaultQuery, records)
	if len(leads) != 1 {
		t.Fatalf("expected one lead, got %+v", leads)
	}
	lead := leads[0]
	if lead.Hostname != "node.local" || lead.Port != 2222 || lead.Address != "127.0.0.1" {
		t.Fatalf("unexpected lead %+v", lead)
	}
	if lead.Source != "mdns" || lead.ServiceType != DefaultQuery {
		t.Fatalf("unexpected lead metadata %+v", lead)
	}
}

// A host that answers with both an A and an AAAA record must end up with the
// IPv4 address. A link-local IPv6 address cannot be reached from another
// host, so it must never overwrite the better answer, whatever order the
// records arrive in.
func TestLeadsFromRecordsPrefersIPv4OverLinkLocalIPv6(t *testing.T) {
	const (
		instance = "node._ssh._tcp.local."
		target   = "node.local."
	)
	announcement := []record{
		{name: DefaultQuery, typ: typePTR, ptr: instance},
		{name: instance, typ: typeSRV, target: target, port: 2222},
	}
	ipv4 := record{name: target, typ: typeA, ip: net.IPv4(192, 0, 2, 10)}
	linkLocal := record{name: target, typ: typeAAAA, ip: net.ParseIP("fe80::1")}

	orders := map[string][]record{
		"IPv4 first":       {ipv4, linkLocal},
		"link-local first": {linkLocal, ipv4},
	}
	for name, addresses := range orders {
		t.Run(name, func(t *testing.T) {
			records := append(append([]record(nil), announcement...), addresses...)
			leads := leadsFromRecords(DefaultQuery, records)
			if len(leads) != 1 {
				t.Fatalf("expected one lead, got %+v", leads)
			}
			if leads[0].Address != "192.0.2.10" {
				t.Fatalf("the IPv4 address must win, got %q", leads[0].Address)
			}
			if leads[0].Hostname != "node.local" || leads[0].Port != 2222 {
				t.Fatalf("unexpected lead %+v", leads[0])
			}
		})
	}
}

// A routable IPv6 address beats a link-local one too, and a link-local
// address is still used when nothing better was announced.
func TestLeadsFromRecordsRanksRoutableIPv6AboveLinkLocal(t *testing.T) {
	const (
		instance = "node._ssh._tcp.local."
		target   = "node.local."
	)
	announcement := []record{
		{name: DefaultQuery, typ: typePTR, ptr: instance},
		{name: instance, typ: typeSRV, target: target, port: 2222},
	}
	linkLocal := record{name: target, typ: typeAAAA, ip: net.ParseIP("fe80::1")}
	routable := record{name: target, typ: typeAAAA, ip: net.ParseIP("2001:db8::10")}

	leads := leadsFromRecords(DefaultQuery, append(append([]record(nil), announcement...), linkLocal, routable))
	if len(leads) != 1 || leads[0].Address != "2001:db8::10" {
		t.Fatalf("the routable IPv6 address must win, got %+v", leads)
	}

	fallback := leadsFromRecords(DefaultQuery, append(append([]record(nil), announcement...), linkLocal))
	if len(fallback) != 1 || fallback[0].Address != "fe80::1" {
		t.Fatalf("a link-local address must still be used as a fallback, got %+v", fallback)
	}
}

func TestParseMessageRejectsGarbage(t *testing.T) {
	if _, err := parseMessage([]byte{1, 2, 3}); !errors.Is(err, errBadMessage) {
		t.Fatalf("expected errBadMessage, got %v", err)
	}
}
