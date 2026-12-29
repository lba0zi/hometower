package discovery

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
)

// Scanner is the mDNS source the LAN provider composes.
type Scanner interface {
	Scan(ctx context.Context) ([]Lead, error)
}

// LAN is the cross-platform multi-source local LAN discovery provider.
//
// It combines expanded mDNS/DNS-SD answers, UPnP/SSDP answers, the operating
// system's existing neighbor/ARP table, reverse DNS, NetBIOS node status and
// a gentle TCP check for SSH and ADB. Every network source is an interface so
// tests can inject deterministic fakes and never touch a real network.
type LAN struct {
	systemScope   bool
	Timeout       time.Duration
	MDNS          Scanner
	SSDP          SSDPScanner
	Neighbors     NeighborSource
	Reverse       ReverseResolver
	NetBIOS       NetBIOSResolver
	Ports         PortProber
	LocalNetworks func() (networks []*net.IPNet, own []net.IP)

	mu       sync.Mutex
	enabled  bool
	selected string
	subset   string
	cache    *enrichmentCache
}

// NewLAN returns a disabled multi-source LAN provider with real OS sources.
func NewLAN(timeout time.Duration) *LAN {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	sideTimeout := timeout
	if sideTimeout > 2*time.Second {
		sideTimeout = 2 * time.Second
	}
	return &LAN{
		systemScope: true, Timeout: timeout,
		MDNS:          NewMDNS(sideTimeout),
		SSDP:          NewSSDP(sideTimeout),
		Neighbors:     newSystemNeighborSource(),
		Reverse:       DNSReverse{Timeout: 500 * time.Millisecond},
		NetBIOS:       NetBIOS{Timeout: 400 * time.Millisecond},
		Ports:         TCPProber{Timeout: 250 * time.Millisecond},
		LocalNetworks: localInterfaceNetworks,
	}
}

// Name identifies the provider.
func (l *LAN) Name() string { return "lan" }

// SetEnabled switches the provider on or off and keeps the mDNS and SSDP
// sources in step with it.
func (l *LAN) SetEnabled(enabled bool) {
	l.mu.Lock()
	l.enabled = enabled
	mdns := l.MDNS
	ssdp := l.SSDP
	l.mu.Unlock()
	if switchable, ok := mdns.(toggleable); ok {
		switchable.SetEnabled(enabled)
	}
	if switchable, ok := ssdp.(toggleable); ok {
		switchable.SetEnabled(enabled)
	}
}

// Enabled reports whether the provider may scan.
func (l *LAN) Enabled() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.enabled
}

// enrichmentCacheTTL keeps previously discovered hostnames and SSDP details
// across periodic refreshes even when a flaky device drops one packet.
const enrichmentCacheTTL = 5 * time.Minute

// enrich worker and per-probe timeouts.
const (
	enrichWorkers        = 24
	reverseLookupTimeout = 500 * time.Millisecond
	netbiosLookupTimeout = 400 * time.Millisecond
	portProbeTimeout     = 250 * time.Millisecond
	// maxNeighborCandidates bounds the neighbor candidates retained from one
	// scan before enrichment, mirroring the SSDP response cap.
	maxNeighborCandidates = 256
)

type enrichResult struct {
	reverse string
	netbios string
	ssh     bool
	adb     bool
}

type cacheEntry struct {
	reverse           string
	reverseObservedAt time.Time
	netbios           string
	netbiosObservedAt time.Time
	ssdp              *Lead
	ssdpObservedAt    time.Time
}

// enrichmentCache is a small mutex protected in-memory cache keyed by
// normalized IP address and MAC prefix. Every observation keeps the time it
// was actually observed; reading a cached value never renews its expiry.
type enrichmentCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	entries map[string]cacheEntry
	now     func() time.Time
}

func newEnrichmentCache(ttl time.Duration) *enrichmentCache {
	if ttl <= 0 {
		ttl = enrichmentCacheTTL
	}
	return &enrichmentCache{
		ttl:     ttl,
		entries: make(map[string]cacheEntry),
		now:     time.Now,
	}
}

func enrichmentCacheKey(ip, macPrefix string) string {
	return normalizeAddress(ip) + "|" + strings.ToUpper(strings.TrimSpace(macPrefix))
}

func (c *enrichmentCache) fresh(observedAt, now time.Time) bool {
	return !observedAt.IsZero() && now.Before(observedAt.Add(c.ttl))
}

// pruneEntryLocked drops every observation that is past its own lifetime and
// reports whether anything is still active. The caller holds c.mu.
func (c *enrichmentCache) pruneEntryLocked(entry cacheEntry, now time.Time) (cacheEntry, bool) {
	if !c.fresh(entry.reverseObservedAt, now) {
		entry.reverse = ""
		entry.reverseObservedAt = time.Time{}
	}
	if !c.fresh(entry.netbiosObservedAt, now) {
		entry.netbios = ""
		entry.netbiosObservedAt = time.Time{}
	}
	if !c.fresh(entry.ssdpObservedAt, now) {
		entry.ssdp = nil
		entry.ssdpObservedAt = time.Time{}
	}
	active := entry.reverse != "" || entry.netbios != "" || entry.ssdp != nil
	return entry, active
}

func (c *enrichmentCache) get(key string) (cacheEntry, bool) {
	if c == nil || key == "" {
		return cacheEntry{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	entry, ok := c.entries[key]
	if !ok {
		return cacheEntry{}, false
	}
	entry, active := c.pruneEntryLocked(entry, now)
	if !active {
		delete(c.entries, key)
		return cacheEntry{}, false
	}
	return entry, true
}

func (c *enrichmentCache) putReverse(key, reverse string) {
	if c == nil || key == "" || reverse == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	entry, active := c.pruneEntryLocked(c.entries[key], now)
	if !active {
		entry = cacheEntry{}
	}
	entry.reverse = reverse
	entry.reverseObservedAt = now
	c.entries[key] = entry
	c.pruneLocked(now)
}

func (c *enrichmentCache) putNetBIOS(key, netbios string) {
	if c == nil || key == "" || netbios == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	entry, active := c.pruneEntryLocked(c.entries[key], now)
	if !active {
		entry = cacheEntry{}
	}
	entry.netbios = netbios
	entry.netbiosObservedAt = now
	c.entries[key] = entry
	c.pruneLocked(now)
}

func (c *enrichmentCache) putNames(key, reverse, netbios string) {
	if c == nil || key == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	entry, active := c.pruneEntryLocked(c.entries[key], now)
	if !active {
		entry = cacheEntry{}
	}
	if reverse != "" {
		entry.reverse = reverse
		entry.reverseObservedAt = now
	}
	if netbios != "" {
		entry.netbios = netbios
		entry.netbiosObservedAt = now
	}
	if entry.reverse == "" && entry.netbios == "" && entry.ssdp == nil {
		return
	}
	c.entries[key] = entry
	c.pruneLocked(now)
}

func (c *enrichmentCache) putSSDP(key string, lead Lead) {
	if c == nil || key == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	entry, active := c.pruneEntryLocked(c.entries[key], now)
	if !active {
		entry = cacheEntry{}
	}
	copied := lead
	copied.Services = append([]string(nil), lead.Services...)
	copied.Sources = append([]string(nil), lead.Sources...)
	if lead.TXT != nil {
		copied.TXT = make(map[string]string, len(lead.TXT))
		for k, v := range lead.TXT {
			copied.TXT[k] = v
		}
	}
	entry.ssdp = &copied
	entry.ssdpObservedAt = now
	c.entries[key] = entry
	c.pruneLocked(now)
}

func (c *enrichmentCache) getSSDP(key string) (Lead, bool) {
	entry, ok := c.get(key)
	if !ok || entry.ssdp == nil {
		return Lead{}, false
	}
	copied := *entry.ssdp
	copied.Services = append([]string(nil), entry.ssdp.Services...)
	copied.Sources = append([]string(nil), entry.ssdp.Sources...)
	if entry.ssdp.TXT != nil {
		copied.TXT = make(map[string]string, len(entry.ssdp.TXT))
		for k, v := range entry.ssdp.TXT {
			copied.TXT[k] = v
		}
	}
	return copied, true
}

func (c *enrichmentCache) pruneLocked(now time.Time) {
	if len(c.entries) <= 512 {
		return
	}
	for key, entry := range c.entries {
		if _, active := c.pruneEntryLocked(entry, now); !active {
			delete(c.entries, key)
		}
	}
}

func (l *LAN) cacheStore() *enrichmentCache {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cache == nil {
		l.cache = newEnrichmentCache(enrichmentCacheTTL)
	}
	return l.cache
}

// Scan runs every source once, merges leads by IP address and returns them.
// It never authenticates, never sends a protocol banner and never pairs.
func (l *LAN) Scan(ctx context.Context) ([]Lead, error) {
	if !l.Enabled() {
		return nil, ErrDisabled
	}
	timeout := l.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, err := l.scoped(ctx)
	if err != nil {
		return nil, err
	}
	scanCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if l.systemScope && len(l.networks()) == 0 {
		return nil, fmt.Errorf("discovery: no eligible LAN")
	}
	var (
		mdnsLeads []Lead
		ssdpLeads []Lead
		neighbors []Neighbor
		mdnsErr   error
		ssdpErr   error
		neighErr  error
		wg        sync.WaitGroup
	)
	if l.MDNS != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			mdnsLeads, mdnsErr = l.MDNS.Scan(scanCtx)
		}()
	}
	if l.SSDP != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ssdpLeads, ssdpErr = l.SSDP.Scan(scanCtx)
		}()
	}
	// Read the OS table after multicast replies have populated it.
	if l.systemScope {
		wg.Wait()
	}
	if l.Neighbors != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			neighbors, neighErr = l.Neighbors.Neighbors(scanCtx)
		}()
	}
	wg.Wait()

	var networks []*net.IPNet
	var own []net.IP
	if l.LocalNetworks != nil {
		networks, own = l.LocalNetworks()
	}
	if selected := selectedRanges(ctx); len(selected) > 0 {
		networks = selected
	}
	if l.systemScope && len(networks) == 0 {
		return nil, fmt.Errorf("discovery: LAN disconnected")
	}
	neighbors = filterNeighbors(neighbors, networks, own)
	if len(neighbors) > maxNeighborCandidates {
		neighbors = neighbors[:maxNeighborCandidates]
	}
	cache := l.cacheStore()
	ssdpLeads = applySSDPCache(cache, ssdpLeads, neighbors)
	neighborLeads := l.enrichNeighbors(scanCtx, neighbors, cache)

	if len(mdnsLeads) == 0 && len(ssdpLeads) == 0 && len(neighborLeads) == 0 && mdnsErr != nil && neighErr != nil {
		return nil, fmt.Errorf("discovery: LAN scan failed: mdns: %v; ssdp: %v; neighbors: %v", mdnsErr, ssdpErr, neighErr)
	}
	merged := mergeLeads(mdnsLeads, ssdpLeads, neighborLeads)
	if l.systemScope || selectedNet(ctx) != nil {
		out := merged[:0]
		for _, v := range merged {
			ip := net.ParseIP(v.Address)
			if allowedSource(ctx, v.Address) && (!l.systemScope || (isAllowedNeighborIP(ip) && !isOwnIP(ip, own) && inAnyNetwork(ip, networks))) {
				out = append(out, v)
			}
		}
		return out, nil
	}
	return merged, nil
}

// applySSDPCache stores fresh SSDP details and restores cached details for
// neighbors whose SSDP response was missed in this scan.
func applySSDPCache(cache *enrichmentCache, fresh []Lead, neighbors []Neighbor) []Lead {
	if cache == nil {
		return fresh
	}
	prefixByIP := make(map[string]string, len(neighbors))
	for _, neighbor := range neighbors {
		ip := normalizeAddress(neighbor.Address)
		if ip == "" {
			continue
		}
		prefixByIP[ip] = MACPrefix(neighbor.MAC)
	}
	byIP := make(map[string]Lead, len(fresh)+len(neighbors))
	for _, lead := range fresh {
		ip := normalizeAddress(lead.Address)
		if ip == "" {
			continue
		}
		key := enrichmentCacheKey(ip, prefixByIP[ip])
		cache.putSSDP(key, lead)
		byIP[ip] = lead
	}
	for _, neighbor := range neighbors {
		ip := normalizeAddress(neighbor.Address)
		if ip == "" {
			continue
		}
		if _, ok := byIP[ip]; ok {
			continue
		}
		if cached, ok := cache.getSSDP(enrichmentCacheKey(ip, MACPrefix(neighbor.MAC))); ok {
			byIP[ip] = cached
			continue
		}
		if cached, ok := cache.getSSDP(enrichmentCacheKey(ip, "")); ok {
			byIP[ip] = cached
		}
	}
	if len(byIP) == 0 {
		return nil
	}
	out := make([]Lead, 0, len(byIP))
	for _, lead := range byIP {
		out = append(out, lead)
	}
	return out
}

func (l *LAN) enrichNeighbors(ctx context.Context, neighbors []Neighbor, cache *enrichmentCache) []Lead {
	if len(neighbors) == 0 {
		return nil
	}
	if len(neighbors) > maxNeighborCandidates {
		neighbors = neighbors[:maxNeighborCandidates]
	}
	results := make([]enrichResult, len(neighbors))
	for i, neighbor := range neighbors {
		key := enrichmentCacheKey(neighbor.Address, MACPrefix(neighbor.MAC))
		if entry, ok := cache.get(key); ok {
			results[i].reverse = entry.reverse
			results[i].netbios = entry.netbios
		}
	}

	// A fixed worker pool pulls neighbor indices from a bounded channel
	// whose capacity is the number of workers, so indices are streamed in
	// as workers become free and cancellation stops the producer promptly.
	workers := enrichWorkers
	if workers > len(neighbors) {
		workers = len(neighbors)
	}
	jobs := make(chan int, workers)
	var wg sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				neighbor := neighbors[i]
				key := enrichmentCacheKey(neighbor.Address, MACPrefix(neighbor.MAC))
				reverse := results[i].reverse
				netbios := results[i].netbios
				var ssh, adb bool
				reverseFresh, netbiosFresh := false, false

				var hostWG sync.WaitGroup
				if l.Reverse != nil && reverse == "" {
					hostWG.Add(1)
					go func() {
						defer hostWG.Done()
						lookupCtx, cancel := context.WithTimeout(ctx, reverseLookupTimeout)
						defer cancel()
						if name, err := l.Reverse.LookupAddr(lookupCtx, neighbor.Address); err == nil && name != "" {
							reverse = name
							reverseFresh = true
						}
					}()
				}
				if l.NetBIOS != nil && netbios == "" {
					hostWG.Add(1)
					go func() {
						defer hostWG.Done()
						lookupCtx, cancel := context.WithTimeout(ctx, netbiosLookupTimeout)
						defer cancel()
						if name, err := l.NetBIOS.LookupName(lookupCtx, neighbor.Address); err == nil && name != "" {
							netbios = name
							netbiosFresh = true
						}
					}()
				}
				if l.Ports != nil {
					hostWG.Add(1)
					go func() {
						defer hostWG.Done()
						probeCtx, cancel := context.WithTimeout(ctx, portProbeTimeout)
						defer cancel()
						ssh = l.Ports.Open(probeCtx, neighbor.Address, 22)
					}()
					hostWG.Add(1)
					go func() {
						defer hostWG.Done()
						probeCtx, cancel := context.WithTimeout(ctx, portProbeTimeout)
						defer cancel()
						adb = l.Ports.Open(probeCtx, neighbor.Address, 5555)
					}()
				}
				hostWG.Wait()
				results[i] = enrichResult{reverse: reverse, netbios: netbios, ssh: ssh, adb: adb}
				if cache != nil {
					// Only a freshly observed value is written, and its
					// observation time is now. A cached read never refreshes
					// the expiry of an existing observation.
					if reverseFresh && reverse != "" {
						cache.putReverse(key, reverse)
					}
					if netbiosFresh && netbios != "" {
						cache.putNetBIOS(key, netbios)
					}
				}
			}
		}()
	}
feed:
	for index := range neighbors {
		if ctx.Err() != nil {
			break
		}
		select {
		case jobs <- index:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()

	leads := make([]Lead, 0, len(neighbors))
	for i, neighbor := range neighbors {
		result := results[i]
		prefix := MACPrefix(neighbor.MAC)
		lead := Lead{
			Address:       neighbor.Address,
			Source:        SourceARP,
			Sources:       []string{SourceARP},
			Vendor:        VendorForMAC(neighbor.MAC),
			MACPrefix:     prefix,
			RandomizedMAC: IsRandomizedMAC(neighbor.MAC),
		}
		if result.netbios != "" {
			lead.Hostname = result.netbios
			lead.DeviceName = result.netbios
			lead.hostnamePriority = 3
			lead.namePriority = 3
			lead.Sources = appendUnique(lead.Sources, SourceNetBIOS)
		}
		if result.reverse != "" {
			lead.Sources = appendUnique(lead.Sources, SourceRDNS)
			if lead.Hostname == "" {
				lead.Hostname = result.reverse
				lead.hostnamePriority = 2
			}
			if lead.DeviceName == "" {
				lead.DeviceName = shortHostname(result.reverse)
				lead.namePriority = 2
			}
		}
		if result.ssh {
			lead.Services = appendUnique(lead.Services, "SSH")
			lead.ProtocolHint = domain.ProtocolSSH
			lead.Port = 22
			lead.portPriority = 2
		}
		if result.adb {
			lead.Services = appendUnique(lead.Services, "ADB TCP")
			if lead.ProtocolHint == "" {
				lead.ProtocolHint = domain.ProtocolADBTCP
				lead.Port = 5555
				lead.portPriority = 1
			}
		}
		if lead.Vendor != "" {
			lead.OSHint = osHintFromVendor(lead.Vendor)
			lead.osPriority = 1
		}
		lead.DeviceKind = deviceKindFromHints(lead.Services, lead.Vendor, lead.OSHint, nil)
		leads = append(leads, lead)
	}
	return leads
}
