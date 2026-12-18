package discovery

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestSSDPDescriptionFetchLeavesNoIdleConnections(t *testing.T) {
	scanner := &SSDP{
		LocalNetworks: func() ([]*net.IPNet, []net.IP) {
			return []*net.IPNet{mustNetwork(dotted(10, 2, 3, 0), 24)}, nil
		},
	}
	transport, ok := scanner.httpClient().Transport.(*http.Transport)
	if !ok {
		t.Fatal("the default SSDP client must use a dedicated *http.Transport")
	}
	if !transport.DisableKeepAlives || transport.Proxy != nil || transport.IdleConnTimeout != time.Second {
		t.Fatalf("the dedicated SSDP transport must disable keep-alives with a bounded idle timeout and no proxy: %+v", transport)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	var active atomic.Int32
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("<root><device><friendlyName>Test Box</friendlyName><manufacturer>Acme</manufacturer></device></root>"))
		}),
		ConnState: func(_ net.Conn, state http.ConnState) {
			switch state {
			case http.StateNew:
				active.Add(1)
			case http.StateClosed, http.StateHijacked:
				active.Add(-1)
			}
		},
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	dialer := &net.Dialer{Timeout: time.Second}
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", listener.Addr().String())
		},
	}}
	location := fmt.Sprintf("http://%s/desc.xml", dotted(10, 2, 3, 10))
	for i := 0; i < 8; i++ {
		scanner.HTTPClient = client
		if _, ok := scanner.fetchDescription(context.Background(), location, dotted(10, 2, 3, 10)); !ok {
			t.Fatalf("fetch %d failed", i)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for active.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := active.Load(); got != 0 {
		t.Fatalf("eight consecutive SSDP fetches left %d open connections behind", got)
	}
}
