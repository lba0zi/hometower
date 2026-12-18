package discovery

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

// TestScanDiscoversAndroidWirelessDebuggingLeads answers the default scan
// (which asks for SSH and both Android wireless debugging service types) with
// one adb-tls-connect and one adb-tls-pairing instance over a loopback UDP
// socket.
func TestScanDiscoversAndroidWirelessDebuggingLeads(t *testing.T) {
	target, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	reply, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		target.Close()
		t.Fatalf("listen reply: %v", err)
	}
	t.Cleanup(func() {
		target.Close()
		reply.Close()
	})

	var seenMu sync.Mutex
	seen := map[string]bool{}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := target.ReadFrom(buf)
			if err != nil {
				return
			}
			query := make([]byte, n)
			copy(query, buf[:n])
			name, _, err := readName(query, 12)
			if err != nil {
				continue
			}
			seenMu.Lock()
			seen[name] = true
			seenMu.Unlock()
			switch name {
			case ADBTLSService:
				answer := response(ADBTLSService, "phone."+ADBTLSService, "phone.local.", 37001, net.IPv4(127, 0, 0, 10))
				_, _ = reply.WriteTo(answer, from)
			case ADBTLSPairingService:
				answer := response(ADBTLSPairingService, "pair."+ADBTLSPairingService, "pair.local.", 37002, net.IPv4(127, 0, 0, 11))
				_, _ = reply.WriteTo(answer, from)
			}
		}
	}()

	provider := enabledLoopbackMDNS(t, target.LocalAddr().String(), 500*time.Millisecond)
	leads, err := provider.Scan(context.Background())
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(leads) != 2 {
		t.Fatalf("expected two Android leads, got %+v", leads)
	}
	byService := map[string]Lead{}
	for _, lead := range leads {
		byService[lead.ServiceType] = lead
	}
	connect, ok := byService[ADBTLSService]
	if !ok {
		t.Fatalf("the _adb-tls-connect lead is missing: %+v", leads)
	}
	if connect.Hostname != "phone.local" || connect.Address != "127.0.0.10" || connect.Port != 37001 {
		t.Fatalf("unexpected connect lead: %+v", connect)
	}
	pairing, ok := byService[ADBTLSPairingService]
	if !ok {
		t.Fatalf("the _adb-tls-pairing lead is missing: %+v", leads)
	}
	if pairing.Hostname != "pair.local" || pairing.Address != "127.0.0.11" || pairing.Port != 37002 {
		t.Fatalf("unexpected pairing lead: %+v", pairing)
	}

	seenMu.Lock()
	defer seenMu.Unlock()
	for _, name := range []string{DefaultQuery, ADBTLSService, ADBTLSPairingService} {
		if !seen[name] {
			t.Fatalf("the scan must ask for %q, saw %v", name, seen)
		}
	}
}
