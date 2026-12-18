package discovery

import (
	"context"
	"net"
	"strconv"
	"strings"
	"time"
)

// ReverseResolver resolves a LAN IP address to a hostname.
type ReverseResolver interface {
	LookupAddr(ctx context.Context, ip string) (string, error)
}

// ReverseFunc adapts a function to a ReverseResolver.
type ReverseFunc func(ctx context.Context, ip string) (string, error)

// LookupAddr implements ReverseResolver.
func (f ReverseFunc) LookupAddr(ctx context.Context, ip string) (string, error) {
	return f(ctx, ip)
}

// DNSReverse is the real reverse DNS resolver with a short per-IP timeout.
type DNSReverse struct {
	Timeout time.Duration
}

// LookupAddr performs one bounded reverse lookup and returns the first clean
// hostname, without the trailing root dot.
func (d DNSReverse) LookupAddr(ctx context.Context, ip string) (string, error) {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return "", nil
	}
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = 400 * time.Millisecond
	}
	lookupCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(lookupCtx, parsed.String())
	if err != nil {
		return "", err
	}
	for _, name := range names {
		trimmed := strings.TrimSuffix(strings.TrimSpace(name), ".")
		if trimmed != "" {
			return trimmed, nil
		}
	}
	return "", nil
}

// PortProber checks whether a TCP port accepts a connection.
type PortProber interface {
	Open(ctx context.Context, ip string, port int) bool
}

// PortProbeFunc adapts a function to a PortProber.
type PortProbeFunc func(ctx context.Context, ip string, port int) bool

// Open implements PortProber.
func (f PortProbeFunc) Open(ctx context.Context, ip string, port int) bool {
	return f(ctx, ip, port)
}

// TCPProber performs a bounded TCP connect and immediate close. It never
// writes a byte and never reads a banner, so it cannot be mistaken for an
// SSH or ADB authentication attempt.
type TCPProber struct {
	Timeout time.Duration
}

// Open connects and immediately closes the socket.
func (p TCPProber) Open(ctx context.Context, ip string, port int) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return false
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 250 * time.Millisecond
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(probeCtx, "tcp", net.JoinHostPort(parsed.String(), strconv.Itoa(port)))
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
