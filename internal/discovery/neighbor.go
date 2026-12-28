package discovery

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
)

// Neighbor is one local neighbor table entry: an address and its MAC.
type Neighbor struct {
	Address string
	MAC     string
}

// NeighborSource reads the operating system's existing local neighbor table.
// It must never send probe packets or trigger a scan by itself.
type NeighborSource interface {
	Neighbors(ctx context.Context) ([]Neighbor, error)
}

// NeighborFunc adapts a function to a NeighborSource.
type NeighborFunc func(ctx context.Context) ([]Neighbor, error)

// Neighbors implements NeighborSource.
func (f NeighborFunc) Neighbors(ctx context.Context) ([]Neighbor, error) {
	return f(ctx)
}

var (
	windowsARPLine = regexp.MustCompile(`(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})`)
	macOSARPLine   = regexp.MustCompile(`\((\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\)\s+at\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})`)
)

// formatMAC renders the normalized hex digits as AA:BB:CC:DD:EE:FF.
func formatMAC(mac string) string {
	normalized := normalizeMAC(mac)
	if normalized == "" {
		return ""
	}
	var out strings.Builder
	for i := 0; i < len(normalized); i += 2 {
		if i > 0 {
			out.WriteByte(':')
		}
		out.WriteString(normalized[i : i+2])
	}
	return out.String()
}

// isAllowedNeighborIP keeps only private LAN addresses (RFC1918 IPv4 and
// ULA IPv6). Loopback, multicast, broadcast, link-local and unspecified
// addresses are always refused.
func isAllowedNeighborIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsMulticast() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	if !ip.IsPrivate() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		if v4.Equal(net.IPv4bcast) || v4[3] == 255 {
			return false
		}
		if v4[0] >= 224 {
			return false
		}
	}
	return true
}

func neighborFromEntry(address, mac string) (Neighbor, bool) {
	ip := net.ParseIP(strings.TrimSpace(address))
	if !isAllowedNeighborIP(ip) {
		return Neighbor{}, false
	}
	if isBroadcastOrZeroMAC(mac) {
		return Neighbor{}, false
	}
	formatted := formatMAC(mac)
	if formatted == "" {
		return Neighbor{}, false
	}
	return Neighbor{Address: ip.String(), MAC: formatted}, true
}

// parseARPWindows parses `arp -a` output on Windows. It is locale independent
// because it matches the address/MAC shape rather than column headings.
func parseARPWindows(output string) []Neighbor {
	matches := windowsARPLine.FindAllStringSubmatch(output, -1)
	neighbors := make([]Neighbor, 0, len(matches))
	for _, match := range matches {
		if neighbor, ok := neighborFromEntry(match[1], match[2]); ok {
			neighbors = append(neighbors, neighbor)
		}
	}
	return neighbors
}

// parseProcNetARP parses Linux /proc/net/arp with zero subprocesses.
func parseProcNetARP(output string) []Neighbor {
	neighbors := make([]Neighbor, 0, 8)
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		if strings.EqualFold(fields[0], "IP") || strings.EqualFold(fields[0], "address") {
			continue
		}
		if fields[2] == "0x0" {
			// Incomplete entry: no resolved hardware address yet.
			continue
		}
		if neighbor, ok := neighborFromEntry(fields[0], fields[3]); ok {
			neighbors = append(neighbors, neighbor)
		}
	}
	return neighbors
}

// parseIPNeigh parses `ip neigh` output, the fallback when /proc/net/arp is
// unavailable or empty.
func parseIPNeigh(output string) []Neighbor {
	neighbors := make([]Neighbor, 0, 8)
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		mac := ""
		for i := 0; i+1 < len(fields); i++ {
			if strings.EqualFold(fields[i], "lladdr") {
				mac = fields[i+1]
				break
			}
		}
		if mac == "" {
			continue
		}
		if neighbor, ok := neighborFromEntry(fields[0], mac); ok {
			neighbors = append(neighbors, neighbor)
		}
	}
	return neighbors
}

// parseARPMacOS parses `arp -an` output on macOS. Entries with "(incomplete)"
// do not match the MAC pattern and are skipped.
func parseARPMacOS(output string) []Neighbor {
	matches := macOSARPLine.FindAllStringSubmatch(output, -1)
	neighbors := make([]Neighbor, 0, len(matches))
	for _, match := range matches {
		if neighbor, ok := neighborFromEntry(match[1], match[2]); ok {
			neighbors = append(neighbors, neighbor)
		}
	}
	return neighbors
}

// filterNeighbors keeps only allowed private LAN peers. When localNets is
// non-empty an entry must also belong to one of the host's active non-loopback
// interface networks. The host's own interface addresses are excluded.
func filterNeighbors(neighbors []Neighbor, localNets []*net.IPNet, ownIPs []net.IP) []Neighbor {
	seen := make(map[string]bool, len(neighbors))
	out := make([]Neighbor, 0, len(neighbors))
	for _, neighbor := range neighbors {
		ip := net.ParseIP(strings.TrimSpace(neighbor.Address))
		if !isAllowedNeighborIP(ip) {
			continue
		}
		if isOwnIP(ip, ownIPs) {
			continue
		}
		if len(localNets) > 0 && !inAnyNetwork(ip, localNets) {
			continue
		}
		normalized := ip.String()
		if seen[normalized] {
			continue
		}
		mac := formatMAC(neighbor.MAC)
		if mac == "" || isBroadcastOrZeroMAC(mac) {
			continue
		}
		seen[normalized] = true
		out = append(out, Neighbor{Address: normalized, MAC: mac})
	}
	return out
}

func isOwnIP(ip net.IP, ownIPs []net.IP) bool {
	for _, own := range ownIPs {
		if own != nil && own.Equal(ip) {
			return true
		}
	}
	return false
}

func inAnyNetwork(ip net.IP, networks []*net.IPNet) bool {
	for _, network := range networks {
		if network != nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

// systemNeighborSource reads the real operating system neighbor table. The
// command and file accessors are fields so a test can exercise the dispatch
// without running a command.
type systemNeighborSource struct {
	goos     string
	run      func(ctx context.Context, name string, args ...string) ([]byte, error)
	readFile func(path string) ([]byte, error)
}

func newSystemNeighborSource() systemNeighborSource {
	return systemNeighborSource{
		goos: runtime.GOOS,
		run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, name, args...)
			configureCommand(cmd)
			return cmd.Output()
		},
		readFile: os.ReadFile,
	}
}

// Neighbors reads the OS neighbor table locally. It never sends a packet.
func (s systemNeighborSource) Neighbors(ctx context.Context) ([]Neighbor, error) {
	osName := s.goos
	if osName == "" {
		osName = runtime.GOOS
	}
	switch osName {
	case "windows":
		output, err := s.run(ctx, "arp", "-a")
		if err != nil {
			return nil, fmt.Errorf("discovery: read the Windows ARP table: %w", err)
		}
		return parseARPWindows(string(output)), nil
	case "darwin":
		output, err := s.run(ctx, "arp", "-an")
		if err != nil {
			return nil, fmt.Errorf("discovery: read the macOS ARP table: %w", err)
		}
		return parseARPMacOS(string(output)), nil
	default:
		if s.readFile != nil {
			if output, err := s.readFile("/proc/net/arp"); err == nil {
				neighbors := parseProcNetARP(string(output))
				if len(neighbors) > 0 {
					return neighbors, nil
				}
			}
		}
		if s.run != nil {
			if output, err := s.run(ctx, "ip", "neigh"); err == nil {
				return parseIPNeigh(string(output)), nil
			}
		}
		return []Neighbor{}, nil
	}
}

// Exclude known container bridges and host-only adapters. A physical LAN
// may use any private prefix, so do not blacklist address ranges.
func virtualAdapter(name string) bool {
	name = strings.ToLower(name)
	if strings.HasPrefix(name, "br-") && len(name) == 15 && strings.Trim(name[3:], "abcdef0123456789") == "" {
		return true
	}
	for _, prefix := range []string{"docker", "veth", "virbr", "vmnet", "vboxnet", "podman", "cni", "vethernet (default switch", "vethernet (wsl", "vethernet (docker", "virtualbox host-only", "vmware network adapter"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// localInterfaceNetworks returns the host's active non-loopback networks and
// its own addresses.
func localInterfaceNetworks() ([]*net.IPNet, []net.IP) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, nil
	}
	networks := make([]*net.IPNet, 0, 4)
	own := make([]net.IP, 0, 8)
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || virtualAdapter(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch value := addr.(type) {
			case *net.IPNet:
				ip = value.IP
				if value.IP.IsLinkLocalUnicast() {
					continue
				}
				networks = append(networks, value)
			case *net.IPAddr:
				ip = value.IP
			}
			if ip != nil {
				own = append(own, ip)
			}
		}
	}
	return networks, own
}
