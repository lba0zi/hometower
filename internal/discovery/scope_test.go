package discovery

import (
	"context"
	"net"
	"testing"
)

func TestSelectedNetwork(t *testing.T) {
	a := &net.IPNet{IP: net.IPv4(10, 1, 0, 8), Mask: net.CIDRMask(24, 32)}
	b := &net.IPNet{IP: net.IPv4(10, 2, 0, 8), Mask: net.CIDRMask(24, 32)}
	nets := []*net.IPNet{a, b, {IP: net.IPv4(127, 0, 0, 1), Mask: a.Mask}}
	calls := 0
	l := &LAN{LocalNetworks: func() ([]*net.IPNet, []net.IP) { return nets, nil },
		MDNS: scannerFunc(func(ctx context.Context) ([]Lead, error) {
			calls++
			if localBind(ctx, ":0") != net.JoinHostPort(a.IP.String(), "0") || allowedSource(ctx, b.IP.String()) {
				t.Error("unexpected source scope")
			}
			return []Lead{{Address: net.IPv4(10, 1, 0, 42).String()}, {Address: net.IPv4(10, 2, 0, 42).String()}}, nil
		})}
	if len(l.Scope().Networks) != 2 || l.SelectNetwork("0.0.0.0/0") == nil || l.SelectNetwork(a.String()) != nil {
		t.Fatal("selection")
	}
	l.SetEnabled(true)
	if l.SelectNetwork("") == nil {
		t.Fatal("changed during discovery")
	}
	got, err := l.Scan(context.Background())
	if err != nil || len(got) != 1 || got[0].Address != net.IPv4(10, 1, 0, 42).String() {
		t.Fatalf("%v %v", got, err)
	}
	nets = nets[1:]
	if _, err = l.Scan(context.Background()); err == nil || calls != 1 {
		t.Fatal("broadened scope on disconnect")
	}
}

func TestFamilyEvidence(t *testing.T) {
	for _, v := range []struct{ name, vendor, model, os, kind, family string }{
		{"tablet", "Apple", "iPad14,1", "iPadOS", "phone", ""},
		{"handset", "Apple", "iPhone15,3", "iOS", "phone", ""},
		{"living-room", "Apple", "AppleTV6,2", "tvOS", "tv", ""},
		{"router", "", "", "OpenWrt 23", "network", "linux"},
		{"gateway", "", "", "iStoreOS", "network", "linux"},
		{"surface-go2", "Microsoft", "", "", "computer", ""},
		{"surface-go2", "Microsoft", "", "Linux", "computer", "linux"},
		{"surface-go2", "Microsoft", "", "Windows 11", "computer", "windows"},
	} {
		os, kind := inferMetadata(Lead{Hostname: v.name, Vendor: v.vendor, TXT: map[string]string{"os": v.os, "model": v.model}})
		if string(os) != v.family || kind != v.kind {
			t.Errorf("%s: %q %q", v.name, os, kind)
		}
	}
}

func TestNoLateResultAfterPauseAndResume(t *testing.T) {
	p := &blockingProvider{started: make(chan struct{}, 1), release: make(chan struct{})}
	s := NewService(p)
	s.SetEnabled(true)
	done := make(chan error, 1)
	go func() { _, err := s.Scan(context.Background()); done <- err }()
	<-p.started
	s.SetEnabled(false)
	s.SetEnabled(true)
	close(p.release)
	if err := <-done; err != ErrDisabled {
		t.Fatal("stale observation accepted", err)
	}
}
