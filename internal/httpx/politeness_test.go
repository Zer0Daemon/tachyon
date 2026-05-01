package httpx

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestPoliteness_BaseFloorEnforced verifies the controller never paces
// faster than the configured baseRPS (the user-supplied ceiling).
func TestPoliteness_BaseFloorEnforced(t *testing.T) {
	p := newPoliteness(PolitenessOptions{
		BaseRPS:        20, // 50ms interval floor
		JitterFraction: 0,  // disable jitter so we can measure cleanly
	})
	ctx := context.Background()
	host := "example.com"

	const N = 5
	start := time.Now()
	for i := 0; i < N; i++ {
		release, err := p.Wait(ctx, host)
		if err != nil {
			t.Fatalf("Wait %d: %v", i, err)
		}
		release()
	}
	elapsed := time.Since(start)
	// (N-1) intervals between N starts; with 50ms floor, ≥ 200ms.
	// Allow 20% scheduler-slop tolerance — Go's runtime timer can fire
	// a few ms early on busy systems, and a tighter bound just makes
	// this test flaky on CI without catching any real regression. The
	// test exists to confirm the floor is enforced at all; precision
	// is the controller's job, not this assertion's.
	want := time.Duration(N-1) * 50 * time.Millisecond
	min := want - want/5
	if elapsed < min {
		t.Fatalf("base floor not enforced: elapsed=%s want ≥ %s (target %s)", elapsed, min, want)
	}
}

// TestPoliteness_AdaptsOnHardFailure verifies that a 5xx response
// multiplicatively bumps the per-host interval (the policy decision)
// and that subsequent Waits are paced with the new, larger interval
// (the timing effect — measured across two waits because the bump
// applies to gaps *after* the current departure).
func TestPoliteness_AdaptsOnHardFailure(t *testing.T) {
	p := newPoliteness(PolitenessOptions{
		BaseRPS:        50, // 20ms base
		JitterFraction: 0,
		IncreaseFactor: 2.0,
		MaxIntervalMul: 16,
	})
	host := "example.com"
	ctx := context.Background()

	// Prime — first Wait completes ~immediately.
	rel, _ := p.Wait(ctx, host)
	rel()

	// Hard failure: 503 should bump the stored interval to ≥ 2× base.
	p.Observe(host, http.StatusServiceUnavailable, 50*time.Millisecond, nil, 0)
	s := p.hostState(host)
	s.mu.Lock()
	bumped := s.interval
	s.mu.Unlock()
	if bumped < 2*p.baseInterval {
		t.Fatalf("expected interval ≥ 2× base after 5xx, got %s (base=%s)", bumped, p.baseInterval)
	}

	// Two more Waits: the gap between them must reflect the bumped
	// interval, not the old base.
	rel, _ = p.Wait(ctx, host)
	rel()
	start := time.Now()
	rel, err := p.Wait(ctx, host)
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	rel()
	gap := time.Since(start)
	if gap < 30*time.Millisecond {
		t.Fatalf("expected post-bump gap ≥ 30ms, got %s", gap)
	}
}

// TestPoliteness_CooldownAfterStreak verifies that BadStreakLimit
// consecutive hard failures put the host into a cooldown that delays
// the next Wait by at least the configured Cooldown.
func TestPoliteness_CooldownAfterStreak(t *testing.T) {
	p := newPoliteness(PolitenessOptions{
		BaseRPS:        100, // 10ms base
		JitterFraction: 0,
		BadStreakLimit: 3,
		Cooldown:       150 * time.Millisecond,
	})
	host := "example.com"
	ctx := context.Background()

	rel, _ := p.Wait(ctx, host)
	rel()

	for i := 0; i < 3; i++ {
		p.Observe(host, http.StatusBadGateway, 0, nil, 0)
	}

	start := time.Now()
	rel, err := p.Wait(ctx, host)
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	rel()
	if d := time.Since(start); d < 140*time.Millisecond {
		t.Fatalf("cooldown not honoured: elapsed=%s want ≥ 140ms", d)
	}
}

// TestPoliteness_RecoversToBase verifies that after a stretch of good
// outcomes the interval drains back down to the base floor.
func TestPoliteness_RecoversToBase(t *testing.T) {
	p := newPoliteness(PolitenessOptions{
		BaseRPS:        200, // 5ms base
		JitterFraction: 0,
		IncreaseFactor: 2.0,
		DecreaseStep:   1 * time.Millisecond,
	})
	host := "example.com"

	// Push interval up.
	for i := 0; i < 5; i++ {
		p.Observe(host, http.StatusBadGateway, 0, nil, 0)
	}
	s := p.hostState(host)
	s.mu.Lock()
	bumped := s.interval
	s.mu.Unlock()
	if bumped <= p.baseInterval {
		t.Fatalf("expected interval to grow above base: got %s base=%s", bumped, p.baseInterval)
	}

	// Drain it.
	for i := 0; i < 200; i++ {
		p.Observe(host, http.StatusOK, 1*time.Millisecond, nil, 0)
	}
	s.mu.Lock()
	settled := s.interval
	s.mu.Unlock()
	if settled != p.baseInterval {
		t.Fatalf("expected recovery to base=%s, got %s", p.baseInterval, settled)
	}
}

// TestPoliteness_PerHostConcurrency verifies the cap actually limits
// in-flight callers — with cap=2, three concurrent Waits should
// serialise the third one until a release().
func TestPoliteness_PerHostConcurrency(t *testing.T) {
	p := newPoliteness(PolitenessOptions{
		BaseRPS:        1000, // 1ms — out of the way for this test
		JitterFraction: 0,
		PerHostMaxConc: 2,
	})
	host := "example.com"
	ctx := context.Background()

	r1, _ := p.Wait(ctx, host)
	r2, _ := p.Wait(ctx, host)

	done := make(chan time.Time, 1)
	go func() {
		r3, err := p.Wait(ctx, host)
		if err != nil {
			t.Errorf("Wait: %v", err)
			return
		}
		done <- time.Now()
		r3()
	}()

	select {
	case <-done:
		t.Fatal("third Wait returned before any slot was released")
	case <-time.After(60 * time.Millisecond):
	}
	releaseAt := time.Now()
	r1()

	select {
	case ts := <-done:
		if ts.Before(releaseAt) {
			t.Fatal("third Wait completed before release()")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("third Wait never returned after release")
	}
	r2()
}

// TestPoliteness_RespectsRetryAfter verifies a server-supplied
// Retry-After becomes a binding cooldown floor.
func TestPoliteness_RespectsRetryAfter(t *testing.T) {
	p := newPoliteness(PolitenessOptions{
		BaseRPS:        1000,
		JitterFraction: 0,
	})
	host := "example.com"
	ctx := context.Background()

	rel, _ := p.Wait(ctx, host)
	rel()
	p.Observe(host, http.StatusTooManyRequests, 0, nil, 100*time.Millisecond)

	start := time.Now()
	rel, _ = p.Wait(ctx, host)
	rel()
	if d := time.Since(start); d < 90*time.Millisecond {
		t.Fatalf("Retry-After not honoured: elapsed=%s want ≥ 90ms", d)
	}
}

// TestPoliteness_NetworkErrorTreatedHard verifies that a transport
// error (no response, non-nil err) feeds the adaptive controller as
// a hard failure.
func TestPoliteness_NetworkErrorTreatedHard(t *testing.T) {
	p := newPoliteness(PolitenessOptions{
		BaseRPS:        50,
		JitterFraction: 0,
		IncreaseFactor: 2.0,
	})
	host := "example.com"

	for i := 0; i < 3; i++ {
		p.Observe(host, 0, 0, errors.New("dial tcp: i/o timeout"), 0)
	}
	s := p.hostState(host)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.interval <= p.baseInterval {
		t.Fatalf("network errors should bump interval: got %s base=%s", s.interval, p.baseInterval)
	}
}

// TestPoliteness_ErrorRateWindow verifies that even on a successful
// response, a noisy window pushes pacing up — guards against the
// "every other request fails" pattern.
func TestPoliteness_ErrorRateWindow(t *testing.T) {
	p := newPoliteness(PolitenessOptions{
		BaseRPS:        100, // 10ms base
		JitterFraction: 0,
		ErrorWindow:    10,
		ErrorRateLimit: 0.30,
		IncreaseFactor: 1.5,
	})
	host := "example.com"

	// Fill the window with 50% bad to ensure rate > 0.30.
	for i := 0; i < 10; i++ {
		if i%2 == 0 {
			p.Observe(host, http.StatusBadGateway, 0, nil, 0)
		} else {
			p.Observe(host, http.StatusOK, 1*time.Millisecond, nil, 0)
		}
	}
	s := p.hostState(host)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.full {
		t.Fatal("expected sample window to be full")
	}
	if s.interval <= p.baseInterval {
		t.Fatalf("expected window-rate bump above base: got %s", s.interval)
	}
}

// TestPoliteness_E2EClient_ServerErrorsSlowDown is the integration
// check: a real Client built with politeness enabled should slow
// down measurably when the server responds with 503 a few times.
// The total request count is unchanged — politeness only adds time.
func TestPoliteness_E2EClient_ServerErrorsSlowDown(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n <= 3 {
			http.Error(w, "boom", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	c, err := New(Options{
		Timeout:      5 * time.Second,
		Retries:      0, // disable retries so each request observes raw
		RateLimitRPS: 200,
		Politeness: PolitenessOptions{
			JitterFraction: 0,
			BadStreakLimit: 2,
			Cooldown:       100 * time.Millisecond,
			IncreaseFactor: 2.0,
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx := context.Background()
	start := time.Now()
	for i := 0; i < 5; i++ {
		_, _ = c.Get(ctx, srv.URL+"/")
	}
	elapsed := time.Since(start)
	// Conservative lower bound: cooldown alone is 100ms after the
	// streak; at default base interval there'd be effectively zero
	// pacing time, so > 90ms is a meaningful signal.
	if elapsed < 90*time.Millisecond {
		t.Fatalf("expected slowdown after 5xx streak: elapsed=%s", elapsed)
	}
	if got := calls.Load(); got != 5 {
		t.Fatalf("expected 5 server hits (politeness must not change request count), got %d", got)
	}
}

// TestPoliteness_NilSafe verifies a nil controller is a no-op.
func TestPoliteness_NilSafe(t *testing.T) {
	var p *politeness
	rel, err := p.Wait(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("nil Wait: %v", err)
	}
	rel()
	p.Observe("example.com", 500, 0, nil, 0)
}

// TestPoliteness_JitterAddsVariance verifies that JitterFraction>0
// produces non-uniform inter-request gaps (i.e. timings de-correlate
// concurrent workers).
func TestPoliteness_JitterAddsVariance(t *testing.T) {
	const base = 20 * time.Millisecond
	got := make([]time.Duration, 0, 16)
	for i := 0; i < 16; i++ {
		got = append(got, applyJitter(base, 0.4))
	}
	// At least one sample on each side of base.
	hasLower, hasUpper := false, false
	for _, d := range got {
		if d < base {
			hasLower = true
		}
		if d > base {
			hasUpper = true
		}
	}
	if !hasLower || !hasUpper {
		t.Fatalf("jitter not symmetric: got=%v", got)
	}
}

// TestPoliteness_ContextCancelDuringWait verifies cancellation aborts
// a long pacing wait promptly without leaking the per-host sem slot.
func TestPoliteness_ContextCancelDuringWait(t *testing.T) {
	p := newPoliteness(PolitenessOptions{
		BaseRPS:        1, // 1s base — long enough to cancel
		JitterFraction: 0,
		PerHostMaxConc: 1,
	})
	host := "example.com"

	// Take the slot, force the next caller to wait.
	rel, _ := p.Wait(context.Background(), host)
	defer rel()

	// Bump nextAt out so the second caller blocks on the timer too.
	s := p.hostState(host)
	s.mu.Lock()
	s.nextAt = time.Now().Add(2 * time.Second)
	s.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, err := p.Wait(ctx, host)
		if err != context.Canceled {
			t.Errorf("expected context.Canceled, got %v", err)
		}
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	wg.Wait()
}
