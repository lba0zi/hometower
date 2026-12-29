package discovery

import (
	"context"
	"errors"
	"net"
	"sort"
)

// A selection narrows the existing sources. Never accept arbitrary targets,
// and never fall back to all networks when the selected address disappears.
type Network struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}
type Scope struct {
	Last            *Summary  `json:"last,omitempty"`
	History         []string  `json:"history,omitempty"`
	IntervalSeconds int       `json:"intervalSeconds"`
	Subnet          string    `json:"subnet,omitempty"`
	Selected        string    `json:"selected"`
	Networks        []Network `json:"networks"`
}
type networkKey struct{}

func (l *LAN) networks() map[string]*net.IPNet {
	out := map[string]*net.IPNet{}
	if l.LocalNetworks == nil {
		return out
	}
	nets, _ := l.LocalNetworks()
	for _, n := range nets {
		if n != nil && n.IP.To4() != nil && n.IP.IsPrivate() {
			ones, bits := n.Mask.Size()
			if bits == 32 && ones > 0 {
				out[n.String()] = n
			}
		}
	}
	return out
}
func (l *LAN) Scope() Scope {
	l.mu.Lock()
	selected, subset := l.selected, l.subset
	l.mu.Unlock()
	s := Scope{Selected: selected, Subnet: subset, Networks: []Network{}}
	for id, n := range l.networks() {
		subnet := net.IPNet{IP: n.IP.Mask(n.Mask), Mask: n.Mask}
		s.Networks = append(s.Networks, Network{ID: id, Label: subnet.String() + " · " + n.IP.String()})
	}
	sort.Slice(s.Networks, func(i, j int) bool { return s.Networks[i].ID < s.Networks[j].ID })
	return s
}
func (l *LAN) SelectNetwork(id string) error { return l.SelectSubnet(id, "") }

// A filter may only narrow the already connected link. Never enumerate
// addresses or change the local multicast bind address to a subnet base.
func (l *LAN) SelectSubnet(id, subset string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.enabled {
		return errors.New("discovery: pause first")
	}
	link := l.networks()[id]
	if id != "" && link == nil || subset != "" && narrow(link, subset) == nil {
		return errors.New("discovery: pause first and choose a connected network")
	}
	if id != l.selected || subset != l.subset {
		l.subset = subset
		l.selected = id
		l.cache = nil
	}
	return nil
}
func (l *LAN) scoped(ctx context.Context) (context.Context, error) {
	l.mu.Lock()
	id, subset := l.selected, l.subset
	l.mu.Unlock()
	if id == "" {
		return ctx, nil
	}
	n := l.networks()[id]
	if n == nil {
		return ctx, errors.New("discovery: selected network unavailable")
	}
	if subset != "" {
		next := narrow(n, subset)
		if next == nil {
			return ctx, errors.New("discovery: invalid subnet")
		}
		ctx = context.WithValue(ctx, bindKey{}, n.IP.String())
		n = next
	}
	return context.WithValue(ctx, networkKey{}, n), nil
}

type bindKey struct{}

func narrow(link *net.IPNet, subset string) *net.IPNet {
	_, n, err := net.ParseCIDR(subset)
	if link == nil || err != nil || n.String() != subset || n.IP.To4() == nil || !n.IP.IsPrivate() || !link.Contains(n.IP) {
		return nil
	}
	old, _ := link.Mask.Size()
	size, bits := n.Mask.Size()
	if bits != 32 || size < old {
		return nil
	}
	return n
}
func selectedNet(ctx context.Context) *net.IPNet {
	n, _ := ctx.Value(networkKey{}).(*net.IPNet)
	return n
}
func localBind(ctx context.Context, fallback string) string {
	if addr, ok := ctx.Value(bindKey{}).(string); ok {
		return net.JoinHostPort(addr, "0")
	}
	if n := selectedNet(ctx); n != nil {
		return net.JoinHostPort(n.IP.String(), "0")
	}
	return fallback
}
func allowedSource(ctx context.Context, ip string) bool {
	n := selectedNet(ctx)
	return n == nil || n.Contains(net.ParseIP(ip))
}
