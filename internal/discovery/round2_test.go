package discovery

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestRound2NeighborCandidatesAreCapped(t *testing.T) {
	neighbors := make([]Neighbor, 0, 2000)
	for i := 0; i < 2000; i++ {
		neighbors = append(neighbors, Neighbor{
			Address: dotted(10, 1, i/250, i%250+1),
			MAC:     "B8:27:EB:01:02:03",
		})
	}
	lan := &LAN{
		Timeout:   time.Second,
		Neighbors: NeighborFunc(func(context.Context) ([]Neighbor, error) { return neighbors, nil }),
		LocalNetworks: func() ([]*net.IPNet, []net.IP) {
			return []*net.IPNet{mustNetwork(dotted(10, 0, 0, 0), 8)}, nil
		},
	}
	lan.SetEnabled(true)
	leads, err := lan.Scan(context.Background())
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(leads) == 0 || len(leads) > maxNeighborCandidates {
		t.Fatalf("neighbor candidates must be capped at %d, got %d leads", maxNeighborCandidates, len(leads))
	}
}
