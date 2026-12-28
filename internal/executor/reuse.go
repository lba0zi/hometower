package executor

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/lba0zi/hometower/internal/domain"
	"github.com/lba0zi/hometower/internal/sshclient"
)

// InspectionPool is scoped to one device by the caller. It holds at most
// one idle, pinned transport, never a signer, password or open channel.
// A lease is exclusive: canceling a command cannot interrupt another caller.
type InspectionPool struct {
	mu     sync.Mutex
	idle   *transport
	closed bool
}

type transport struct {
	conn    *sshclient.Conn
	cfg     sshclient.Config
	profile string
	pub     []byte
	opened  time.Time
	expires time.Time
	timer   *time.Timer
}

const idleTTL = 5 * time.Second
const maxLifetime = 30 * time.Second

func (p *InspectionPool) take() *transport {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	c := p.idle
	if c != nil {
		c.timer.Stop()
		p.idle = nil
		if !time.Now().Before(c.expires) {
			_ = c.conn.Close()
			return nil
		}
	}
	return c
}

func (p *InspectionPool) put(c *transport) {
	if p == nil {
		_ = c.conn.Close()
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	ttl := min(idleTTL, time.Until(c.opened.Add(maxLifetime)))
	if p.closed || p.idle != nil || ttl <= 0 {
		_ = c.conn.Close()
		return
	}
	c.expires = time.Now().Add(ttl)
	p.idle = c
	// Compare timer identity too: a previously scheduled callback must not
	// close the same transport after a later checkout and return.
	var timer *time.Timer
	timer = time.AfterFunc(ttl, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.idle == c && c.timer == timer {
			p.idle = nil
			_ = c.conn.Close()
		}
	})
	c.timer = timer
}

func (p *InspectionPool) Close() {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	if c := p.take(); c != nil {
		_ = c.conn.Close()
	}
}

func (e *Executor) runSSH(ctx context.Context, target Target, command string, hooks Hooks) ([]byte, error) {
	if target.SSHStatus != nil {
		*target.SSHStatus = domain.ReachabilityUnknown
	}
	expected := target.Expected
	cfg := sshclient.Config{Address: target.Address, Port: target.Port, Username: target.Username, Expected: &expected, Timeout: e.timeout}
	var pub []byte
	if target.Signer != nil {
		pub = target.Signer.PublicKey().Marshal()
	}
	pool := hooks.Inspections
	c := pool.take()
	if c != nil && (c.cfg.Address != cfg.Address || c.cfg.Port != cfg.Port || c.cfg.Username != cfg.Username ||
		c.profile != target.SSHProfile || !c.conn.HostKey().Equal(expected) || len(pub) == 0 ||
		!bytes.Equal(c.pub, pub) || time.Since(c.opened) >= maxLifetime) {
		_ = c.conn.Close()
		c = nil
	}
	for {
		reused := c != nil
		if !reused {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			dialCfg := cfg
			dialCfg.Signer = target.Signer
			conn, err := e.dial(ctx, dialCfg)
			if err != nil {
				if target.SSHStatus != nil {
					*target.SSHStatus = DialStatus(err)
				}
				return nil, err
			}
			c = &transport{conn: conn, cfg: cfg, profile: target.SSHProfile, pub: pub, opened: time.Now()}
		}
		if !reused && target.SSHStatus != nil {
			*target.SSHStatus = domain.ReachabilityOnline
		}
		if hooks.OnConn != nil {
			hooks.OnConn(c.conn)
		}
		if target.SSHProfile == domain.SSHProfileOpenWrt && !c.conn.IsDropbear() {
			_ = c.conn.Close()
			return nil, sshclient.ErrNotDropbear
		}
		out, err := c.conn.RunLimited(ctx, command, nil, e.maxOutput)
		if err == nil && ctx.Err() == nil {
			if target.SSHStatus != nil {
				*target.SSHStatus = domain.ReachabilityOnline
			}
			pool.put(c)
			return out, nil
		}
		_ = c.conn.Close()
		if ctx.Err() != nil {
			if target.SSHStatus != nil {
				*target.SSHStatus = domain.ReachabilityUnknown
			}
			return nil, ErrInterrupted
		}
		// A server may close its idle transport. Retry only a failed
		// channel open on a reused connection, never an exec request.
		if !reused || !errors.Is(err, sshclient.ErrSessionOpen) {
			return nil, err
		}
		c = nil
	}
}

// DialStatus classifies transport errors. A refusal or failed authentication is not proof of
// network loss. DNS failures and local cancellations are inconclusive too.
func DialStatus(err error) domain.Reachability {
	var op *net.OpError
	var dns *net.DNSError
	if errors.As(err, &op) && op.Op == "dial" && !errors.As(err, &dns) && !errors.Is(err, context.Canceled) &&
		(op.Timeout() || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH)) {
		return domain.ReachabilityOffline
	}
	return domain.ReachabilityUnknown
}
