package httpx

import (
	"context"
	"time"
)

// rateLimiter is a simple global token bucket (time-based).
// It is intentionally minimal to avoid external deps.
type rateLimiter struct {
	ch <-chan time.Time
}

func newRateLimiter(rps float64) *rateLimiter {
	if rps <= 0 {
		return nil
	}
	// Convert RPS to an interval; clamp to avoid overly tight loops.
	interval := time.Duration(float64(time.Second) / rps)
	if interval < time.Millisecond {
		interval = time.Millisecond
	}
	return &rateLimiter{ch: time.Tick(interval)}
}

func (r *rateLimiter) Wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-r.ch:
		return nil
	}
}

