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
	Last     *Summary  `json:"last,omitempty"`
	History  []string  `json:"history,omitempty"`
	Selected string    `json:"selected"`
	Networks []Network `json:"networks"`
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
	selected := l.selected
	l.mu.Unlock()
	s := Scope{Selected: selected, Networks: []Network{}}
	for id, n := range l.networks() {
		subnet := net.IPNet{IP: n.IP.Mask(n.Mask), Mask: n.Mask}
		s.Networks = append(s.Networks, Network{ID: id, Label: subnet.String() + " · " + n.IP.String()})
	}
	sort.Slice(s.Networks, func(i, j int) bool { return s.Networks[i].ID < s.Networks[j].ID })
	return s
}
func (l *LAN) SelectNetwork(id string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.enabled || (id != "" && l.networks()[id] == nil) {
		return errors.New("discovery: pause first and choose a connected network")
	}
	if id != l.selected {
		l.selected = id
		l.cache = nil
	}
	return nil
}
func (l *LAN) scoped(ctx context.Context) (context.Context, error) {
	l.mu.Lock()
	id := l.selected
	l.mu.Unlock()
	if id == "" {
		return ctx, nil
	}
	n := l.networks()[id]
	if n == nil {
		return ctx, errors.New("discovery: selected network unavailable")
	}
	return context.WithValue(ctx, networkKey{}, n), nil
}
func selectedNet(ctx context.Context) *net.IPNet {
	n, _ := ctx.Value(networkKey{}).(*net.IPNet)
	return n
}
func localBind(ctx context.Context, fallback string) string {
	if n := selectedNet(ctx); n != nil {
		return net.JoinHostPort(n.IP.String(), "0")
	}
	return fallback
}
func allowedSource(ctx context.Context, ip string) bool {
	n := selectedNet(ctx)
	return n == nil || n.Contains(net.ParseIP(ip))
}
