// Package discovery finds hints that a device may exist on the local
// network.
//
// A lead is never trusted and never paired automatically: it is only a hint
// the operator has to confirm. Discovery is only reachable from the real
// takeover mode, and is behind a Provider interface so that tests and CI run
// against synthetic leads and never touch a real network.
package discovery

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
)

// Errors returned by this package.
var (
	// ErrDisabled means discovery was not switched on explicitly.
	ErrDisabled = errors.New("discovery: local discovery is disabled")
	// ErrNoProvider means no discovery provider was configured.
	ErrNoProvider = errors.New("discovery: no provider is configured")
)

// Lead is one hint about a device. DeviceName, Vendor, MACPrefix, DeviceKind,
// OSHint, ProtocolHint, Services and Sources are optional enrichment fields;
// a provider may fill any subset of them.
type Lead struct {
	Hostname      string
	DeviceName    string
	Address       string
	Port          int
	ServiceType   string
	Source        string
	Vendor        string
	MACPrefix     string
	DeviceKind    string
	OSHint        domain.OSFamily
	ProtocolHint  domain.DeviceProtocol
	RandomizedMAC bool
	Services      []string
	Sources       []string
	TXT           map[string]string

	// Internal ranking fields used while merging sources. They are never
	// serialized and callers outside this package never need them.
	namePriority     int
	hostnamePriority int
	portPriority     int
	osPriority       int
	fallbackName     bool
}

// Provider produces leads. Implementations must never pair, connect to or
// authenticate against a device.
type Provider interface {
	// Name identifies the provider in the console and in the audit trail.
	Name() string
	// Scan returns the leads currently visible.
	Scan(ctx context.Context) ([]Lead, error)
}

// Static is a synthetic provider for tests and for an operator supplied list.
// It never opens a socket.
type Static struct {
	mu    sync.Mutex
	leads []Lead
	err   error
}

// NewStatic returns a provider that always reports the given leads.
func NewStatic(leads ...Lead) *Static {
	return &Static{leads: append([]Lead(nil), leads...)}
}

// SetError makes the next scans fail, which is how an unreachable network is
// simulated in a test.
func (s *Static) SetError(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.err = err
}

// Name identifies the provider.
func (s *Static) Name() string { return "static" }

// Scan returns the configured leads.
func (s *Static) Scan(context.Context) ([]Lead, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	return append([]Lead(nil), s.leads...), nil
}

// toggleable is an optional provider capability: a provider that carries its
// own on/off switch. A Service switch must reach it, otherwise switching
// discovery on at the service level would leave the provider itself refusing
// to scan, and every scan would fail with ErrDisabled.
type toggleable interface {
	SetEnabled(bool)
}

// Service is the set of leads with an on/off switch. Discovery is off until
// an operator switches it on.
//
// Concurrent scans are coalesced: a caller that arrives while a scan is
// already running waits for that scan and shares its result instead of
// piling another scan on top of it.
type Service struct {
	mu       sync.Mutex
	provider Provider
	enabled  bool

	scanMu    sync.Mutex
	scanning  bool
	scanDone  chan struct{}
	scanLeads []Lead
	scanErr   error
}

// NewService wraps a provider. A nil provider leaves discovery unavailable.
//
// Discovery always starts off, so a toggleable provider is switched off here
// as well: the service switch and the provider switch must never disagree.
func NewService(provider Provider) *Service {
	if switchable, ok := provider.(toggleable); ok {
		switchable.SetEnabled(false)
	}
	return &Service{provider: provider}
}

// Enabled reports whether discovery is switched on.
func (s *Service) Enabled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enabled
}

// Activity reports provider activity without starting or joining a scan.
// The last failure is exposed only as a flag, never as a provider error.
func (s *Service) Activity() (scanning, failed bool) {
	s.scanMu.Lock()
	defer s.scanMu.Unlock()
	return s.scanning, !s.scanning && s.scanErr != nil
}

// Provider returns the wrapped provider, which may be nil.
func (s *Service) Provider() Provider {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.provider
}

// SetEnabled switches discovery on or off. Switching it on is the only way a
// scan can ever run.
//
// A toggleable provider follows the same switch, so enabling discovery here
// really enables the scan instead of failing inside the provider.
func (s *Service) SetEnabled(enabled bool) {
	s.mu.Lock()
	provider := s.provider
	s.enabled = enabled
	s.mu.Unlock()

	if switchable, ok := provider.(toggleable); ok {
		switchable.SetEnabled(enabled)
	}
}

// Scan runs the provider when discovery is enabled. A concurrent call shares
// the scan that is already in flight.
func (s *Service) Scan(ctx context.Context) ([]Lead, error) {
	s.mu.Lock()
	enabled := s.enabled
	provider := s.provider
	s.mu.Unlock()

	if !enabled {
		return nil, ErrDisabled
	}
	if provider == nil {
		return nil, ErrNoProvider
	}

	s.scanMu.Lock()
	if s.scanning {
		done := s.scanDone
		s.scanMu.Unlock()
		select {
		case <-done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		s.scanMu.Lock()
		leads := append([]Lead(nil), s.scanLeads...)
		err := s.scanErr
		s.scanMu.Unlock()
		return leads, err
	}
	s.scanning = true
	s.scanDone = make(chan struct{})
	s.scanMu.Unlock()

	leads, err := provider.Scan(ctx)

	s.scanMu.Lock()
	s.scanLeads = append([]Lead(nil), leads...)
	s.scanErr = err
	s.scanning = false
	close(s.scanDone)
	s.scanMu.Unlock()

	return leads, err
}

// DefaultTimeout bounds one scan.
const DefaultTimeout = 10 * time.Second

// DefaultLANTimeout is the default LAN provider budget. It is an alias of
// DefaultTimeout kept as a named constant for readability at call sites.
const DefaultLANTimeout = DefaultTimeout
