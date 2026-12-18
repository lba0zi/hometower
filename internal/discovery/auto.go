package discovery

import (
	"context"
	"time"
)

// AutoScanner runs an initial scan immediately when enabled and then a
// periodic scan at a gentle interval until the context is cancelled.
//
// It is deliberately tiny and injectable so the lifecycle (immediate scan,
// periodic refresh, paused state and shutdown) can be unit tested without
// touching a real network.
type AutoScanner struct {
	Interval time.Duration
	Timeout  time.Duration
	Enabled  func() bool
	Scan     func(ctx context.Context) error
}

// DefaultInterval is the periodic background refresh interval.
const DefaultInterval = 30 * time.Second

// Run blocks until ctx is done. The initial scan runs immediately in the
// calling goroutine; callers that need it in the background start Run in a
// goroutine.
func (a *AutoScanner) Run(ctx context.Context) {
	interval := a.Interval
	if interval <= 0 {
		interval = DefaultInterval
	}
	timeout := a.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	scan := func() {
		if a.Enabled != nil && !a.Enabled() {
			return
		}
		if a.Scan == nil {
			return
		}
		scanCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		_ = a.Scan(scanCtx)
	}

	scan()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			scan()
		}
	}
}
