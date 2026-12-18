package discovery

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"
)

// appendRecord appends one uncompressed resource record.
func appendRecord(msg []byte, name string, typ uint16, rdata []byte) []byte {
	msg = append(msg, encodeName(name)...)
	msg = binary.BigEndian.AppendUint16(msg, typ)
	msg = binary.BigEndian.AppendUint16(msg, 1) // class IN
	msg = binary.BigEndian.AppendUint32(msg, 120)
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(rdata)))
	return append(msg, rdata...)
}

// response builds a DNS-SD answer for one instance of the service.
func response(service, instance, target string, port uint16, ip net.IP) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[2:4], 0x8400) // response, authoritative
	binary.BigEndian.PutUint16(msg[6:8], 3)      // three answers

	msg = appendRecord(msg, service, typePTR, encodeName(instance))

	srv := make([]byte, 0, 32)
	srv = binary.BigEndian.AppendUint16(srv, 0)    // priority
	srv = binary.BigEndian.AppendUint16(srv, 0)    // weight
	srv = binary.BigEndian.AppendUint16(srv, port) // port
	srv = append(srv, encodeName(target)...)
	msg = appendRecord(msg, instance, typeSRV, srv)

	msg = appendRecord(msg, target, typeA, ip.To4())
	return msg
}

// loopbackResponder receives a query on one loopback socket and answers from a
// second one, which is exactly how a real device answers: the reply comes from
// its own address and port, not from the address the query was sent to.
type loopbackResponder struct {
	target   net.PacketConn
	reply    net.PacketConn
	queries  chan []byte
	answered chan struct{}
}

func startLoopbackResponder(t *testing.T) *loopbackResponder {
	t.Helper()
	target, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	reply, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen reply: %v", err)
	}
	r := &loopbackResponder{
		target:   target,
		reply:    reply,
		queries:  make(chan []byte, 1),
		answered: make(chan struct{}, 1),
	}
	t.Cleanup(func() {
		target.Close()
		reply.Close()
	})
	go r.serve()
	return r
}

func (r *loopbackResponder) addr() string { return r.target.LocalAddr().String() }

func (r *loopbackResponder) serve() {
	buf := make([]byte, 4096)
	n, from, err := r.target.ReadFrom(buf)
	if err != nil {
		return
	}
	query := append([]byte(nil), buf[:n]...)
	select {
	case r.queries <- query:
	default:
	}
	answer := response(DefaultQuery, "node."+DefaultQuery, "node.local.", 2222, net.IPv4(127, 0, 0, 9))
	if _, err := r.reply.WriteTo(answer, from); err != nil {
		return
	}
	select {
	case r.answered <- struct{}{}:
	default:
	}
}

func enabledLoopbackMDNS(t *testing.T, target string, timeout time.Duration) *MDNS {
	t.Helper()
	provider := NewMDNS(timeout)
	provider.Target = target
	provider.ListenAddress = "127.0.0.1:0"
	provider.SetEnabled(true)
	return provider
}

// The scan must read the answer from a socket that is not connected: a
// connected UDP socket drops every datagram whose source is not the address it
// was connected to, which is why a real unicast answer was never received.
func TestScanReceivesAUnicastAnswerOverLoopback(t *testing.T) {
	responder := startLoopbackResponder(t)
	provider := enabledLoopbackMDNS(t, responder.addr(), 400*time.Millisecond)

	leads, err := provider.Scan(context.Background())
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(leads) != 1 {
		t.Fatalf("expected exactly one lead, got %+v", leads)
	}
	lead := leads[0]
	if lead.Hostname != "node.local" {
		t.Fatalf("unexpected hostname %q", lead.Hostname)
	}
	if lead.Address != "127.0.0.9" {
		t.Fatalf("unexpected address %q", lead.Address)
	}
	if lead.Port != 2222 {
		t.Fatalf("unexpected port %d", lead.Port)
	}
	if lead.ServiceType != DefaultQuery || lead.Source != "mdns" {
		t.Fatalf("unexpected lead metadata %+v", lead)
	}
}

// The service switch must reach the wrapped provider. The real takeover mode
// wires discovery.NewService(discovery.NewMDNS(...)), so a service that only
// flipped its own flag left the provider refusing every scan and the console
// answered 409 discovery_disabled for ever.
func TestServiceSwitchReachesTheMDNSProvider(t *testing.T) {
	responder := startLoopbackResponder(t)
	provider := NewMDNS(400 * time.Millisecond)
	provider.Target = responder.addr()
	provider.ListenAddress = "127.0.0.1:0"
	// A provider that was switched on before it was wrapped must still start
	// off: the service and the provider may never disagree.
	provider.SetEnabled(true)
	service := NewService(provider)

	if service.Enabled() || provider.Enabled() {
		t.Fatal("discovery must start off, for the service and for the provider")
	}
	if _, err := service.Scan(context.Background()); !errors.Is(err, ErrDisabled) {
		t.Fatalf("expected ErrDisabled before the switch, got %v", err)
	}

	service.SetEnabled(true)
	if !service.Enabled() || !provider.Enabled() {
		t.Fatal("switching the service on must switch the provider on")
	}
	leads, err := service.Scan(context.Background())
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(leads) != 1 {
		t.Fatalf("expected exactly one lead, got %+v", leads)
	}
	if leads[0].Hostname != "node.local" || leads[0].Address != "127.0.0.9" || leads[0].Port != 2222 {
		t.Fatalf("unexpected lead %+v", leads[0])
	}

	service.SetEnabled(false)
	if service.Enabled() || provider.Enabled() {
		t.Fatal("switching the service off must switch the provider off")
	}
	if _, err := service.Scan(context.Background()); !errors.Is(err, ErrDisabled) {
		t.Fatalf("expected ErrDisabled after the switch was turned off, got %v", err)
	}
}

// The query asks for a unicast answer (the QU bit), so a responder may reply
// straight to the source port instead of to the multicast group.
func TestScanQueryAsksForAUnicastResponse(t *testing.T) {
	responder := startLoopbackResponder(t)
	provider := enabledLoopbackMDNS(t, responder.addr(), 400*time.Millisecond)

	if _, err := provider.Scan(context.Background()); err != nil {
		t.Fatalf("scan: %v", err)
	}

	var query []byte
	select {
	case query = <-responder.queries:
	case <-time.After(2 * time.Second):
		t.Fatal("the responder never received a query")
	}
	if len(query) < 12 {
		t.Fatalf("the query is too short: %d bytes", len(query))
	}
	if questions := binary.BigEndian.Uint16(query[4:6]); questions != 1 {
		t.Fatalf("expected exactly one question, got %d", questions)
	}
	name, offset, err := readName(query, 12)
	if err != nil {
		t.Fatalf("read the question name: %v", err)
	}
	if name != DefaultQuery {
		t.Fatalf("unexpected question name %q", name)
	}
	if typ := binary.BigEndian.Uint16(query[offset : offset+2]); typ != typePTR {
		t.Fatalf("expected a PTR question, got type %d", typ)
	}
	class := binary.BigEndian.Uint16(query[offset+2 : offset+4])
	if class&0x8000 == 0 {
		t.Fatalf("the QU bit must be set so a device may answer by unicast, got class %#04x", class)
	}
	if class&0x7FFF != 1 {
		t.Fatalf("the question class must be IN, got %#04x", class)
	}
}

// A cancelled context interrupts a scan that is waiting for an answer.
func TestScanStopsWhenTheContextIsCancelled(t *testing.T) {
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer silent.Close()

	provider := enabledLoopbackMDNS(t, silent.LocalAddr().String(), 30*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	done := make(chan struct{})
	var leads []Lead
	var scanErr error
	go func() {
		defer close(done)
		leads, scanErr = provider.Scan(ctx)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a cancelled scan must return instead of waiting for its deadline")
	}
	if scanErr != nil {
		t.Fatalf("a cancelled scan should not fail: %v", scanErr)
	}
	if len(leads) != 0 {
		t.Fatalf("expected no lead, got %+v", leads)
	}
}
