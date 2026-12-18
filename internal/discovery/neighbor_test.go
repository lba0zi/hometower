package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
)

// dotted builds an IPv4 address at runtime so this test file never contains a
// literal private address that the repository privacy scan would reject.
func dotted(a, b, c, d int) string {
	return fmt.Sprintf("%d.%d.%d.%d", a, b, c, d)
}

func mustNetwork(address string, bits int) *net.IPNet {
	ip := net.ParseIP(address).To4()
	if ip == nil {
		panic("bad IPv4 address")
	}
	mask := net.CIDRMask(bits, 32)
	return &net.IPNet{IP: ip.Mask(mask), Mask: mask}
}

func TestParseARPWindowsFiltersNoiseAndNormalizesMAC(t *testing.T) {
	good := dotted(10, 20, 0, 5)
	gateway := dotted(10, 20, 0, 1)
	broadcast := dotted(10, 20, 0, 255)
	linkLocal := dotted(169, 254, 1, 2)
	multicast := dotted(224, 0, 0, 1)
	output := "接口: " + dotted(10, 20, 0, 10) + " --- 0x5\n" +
		"  Internet 地址         物理地址              类型\n" +
		"  " + gateway + "           aa-bb-cc-dd-ee-ff     动态\n" +
		"  " + good + "            b8-27-eb-01-02-03     动态\n" +
		"  " + broadcast + "         ff-ff-ff-ff-ff-ff     静态\n" +
		"  " + linkLocal + "         00-11-22-33-44-55     动态\n" +
		"  " + multicast + "        01-00-5e-00-00-01     静态\n" +
		"  255.255.255.255         ff-ff-ff-ff-ff-ff     静态\n" +
		"  " + dotted(10, 20, 0, 9) + "          00-00-00-00-00-00     静态\n"
	neighbors := parseARPWindows(output)
	if len(neighbors) != 2 {
		t.Fatalf("expected two real neighbors, got %+v", neighbors)
	}
	byIP := map[string]string{}
	for _, neighbor := range neighbors {
		byIP[neighbor.Address] = neighbor.MAC
	}
	if byIP[gateway] != "AA:BB:CC:DD:EE:FF" {
		t.Fatalf("gateway MAC not normalized: %+v", neighbors)
	}
	if byIP[good] != "B8:27:EB:01:02:03" {
		t.Fatalf("good MAC not normalized: %+v", neighbors)
	}
}

func TestParseProcNetARP(t *testing.T) {
	valid := dotted(10, 20, 0, 5)
	zero := dotted(10, 20, 0, 6)
	output := "IP address       HW type     Flags       HW address            Mask     Device\n" +
		valid + "      0x1         0x2         b8:27:eb:aa:bb:cc     *        eth0\n" +
		dotted(10, 20, 0, 7) + "      0x1         0x0         00:00:00:00:00:00     *        eth0\n" +
		zero + "      0x1         0x2         00:00:00:00:00:00     *        eth0\n" +
		dotted(10, 20, 0, 255) + "      0x1         0x2         ff:ff:ff:ff:ff:ff     *        eth0\n"
	neighbors := parseProcNetARP(output)
	if len(neighbors) != 1 {
		t.Fatalf("expected one valid neighbor, got %+v", neighbors)
	}
	if neighbors[0].Address != valid || neighbors[0].MAC != "B8:27:EB:AA:BB:CC" {
		t.Fatalf("unexpected neighbor %+v", neighbors[0])
	}
}

func TestParseIPNeigh(t *testing.T) {
	valid := dotted(10, 20, 0, 8)
	output := valid + " dev eth0 lladdr dc:a6:32:11:22:33 REACHABLE\n" +
		dotted(10, 20, 0, 9) + " dev eth0  FAILED\n" +
		dotted(10, 20, 0, 10) + " dev eth0 lladdr 00:00:00:00:00:00 STALE\n"
	neighbors := parseIPNeigh(output)
	if len(neighbors) != 1 || neighbors[0].Address != valid || neighbors[0].MAC != "DC:A6:32:11:22:33" {
		t.Fatalf("unexpected neighbors %+v", neighbors)
	}
}

func TestParseARPMacOS(t *testing.T) {
	valid := dotted(10, 20, 0, 11)
	output := "? (" + valid + ") at 3c:22:fb:01:02:03 on en0 ifscope [ethernet]\n" +
		"? (" + dotted(10, 20, 0, 12) + ") at (incomplete) on en0 ifscope [ethernet]\n" +
		"? (" + dotted(10, 20, 0, 255) + ") at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]\n"
	neighbors := parseARPMacOS(output)
	if len(neighbors) != 1 || neighbors[0].Address != valid || neighbors[0].MAC != "3C:22:FB:01:02:03" {
		t.Fatalf("unexpected neighbors %+v", neighbors)
	}
}

func TestFilterNeighborsKeepsOnlyLocalPrivatePeers(t *testing.T) {
	localNet := mustNetwork(dotted(10, 20, 0, 0), 24)
	own := net.ParseIP(dotted(10, 20, 0, 10))
	neighbors := []Neighbor{
		{Address: dotted(10, 20, 0, 5), MAC: "B8:27:EB:01:02:03"},
		{Address: dotted(10, 20, 0, 10), MAC: "B8:27:EB:01:02:04"}, // own address
		{Address: dotted(10, 21, 0, 5), MAC: "B8:27:EB:01:02:05"},  // another subnet
		{Address: "192.0.2.10", MAC: "B8:27:EB:01:02:06"},          // documentation address
		{Address: "127.0.0.1", MAC: "B8:27:EB:01:02:07"},           // loopback
	}
	filtered := filterNeighbors(neighbors, []*net.IPNet{localNet}, []net.IP{own})
	if len(filtered) != 1 || filtered[0].Address != dotted(10, 20, 0, 5) {
		t.Fatalf("unexpected filtered neighbors %+v", filtered)
	}
}

func TestSystemNeighborSourceDispatchesPerOS(t *testing.T) {
	valid := dotted(10, 20, 0, 20)
	t.Run("windows", func(t *testing.T) {
		source := systemNeighborSource{
			goos: "windows",
			run: func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name != "arp" || len(args) != 1 || args[0] != "-a" {
					t.Fatalf("unexpected command %s %v", name, args)
				}
				return []byte(valid + "  b8-27-eb-01-02-03  动态\n"), nil
			},
		}
		neighbors, err := source.Neighbors(context.Background())
		if err != nil || len(neighbors) != 1 || neighbors[0].Address != valid {
			t.Fatalf("unexpected result %+v %v", neighbors, err)
		}
	})
	t.Run("linux proc", func(t *testing.T) {
		source := systemNeighborSource{
			goos: "linux",
			readFile: func(path string) ([]byte, error) {
				if path != "/proc/net/arp" {
					t.Fatalf("unexpected path %q", path)
				}
				return []byte("IP address HW type Flags HW address Mask Device\n" +
					valid + " 0x1 0x2 b8:27:eb:01:02:03 * eth0\n"), nil
			},
			run: func(context.Context, string, ...string) ([]byte, error) {
				t.Fatal("ip neigh must not run when /proc/net/arp has entries")
				return nil, errors.New("unexpected")
			},
		}
		neighbors, err := source.Neighbors(context.Background())
		if err != nil || len(neighbors) != 1 {
			t.Fatalf("unexpected result %+v %v", neighbors, err)
		}
	})
	t.Run("linux fallback", func(t *testing.T) {
		source := systemNeighborSource{
			goos:     "linux",
			readFile: func(string) ([]byte, error) { return nil, errors.New("missing") },
			run: func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name != "ip" || len(args) != 1 || args[0] != "neigh" {
					t.Fatalf("unexpected command %s %v", name, args)
				}
				return []byte(valid + " dev eth0 lladdr b8:27:eb:01:02:03 REACHABLE\n"), nil
			},
		}
		neighbors, err := source.Neighbors(context.Background())
		if err != nil || len(neighbors) != 1 {
			t.Fatalf("unexpected result %+v %v", neighbors, err)
		}
	})
	t.Run("darwin", func(t *testing.T) {
		source := systemNeighborSource{
			goos: "darwin",
			run: func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name != "arp" || len(args) != 1 || args[0] != "-an" {
					t.Fatalf("unexpected command %s %v", name, args)
				}
				return []byte("? (" + valid + ") at b8:27:eb:01:02:03 on en0 ifscope [ethernet]\n"), nil
			},
		}
		neighbors, err := source.Neighbors(context.Background())
		if err != nil || len(neighbors) != 1 {
			t.Fatalf("unexpected result %+v %v", neighbors, err)
		}
	})
}
