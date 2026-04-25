package httpx

// politeness.go
//
// Adaptive politeness controller. Sits in front of every outbound
// request and decides three things:
//
//   1. WHEN the request may depart (per-host pacing with jitter).
//   2. HOW MANY requests to that host may be in flight at once
//      (per-host concurrency cap).
//   3. WHETHER the host is currently in a cooldown window after
//      repeated 429/5xx, in which case the request waits longer.
//
// It is strictly a *throttle* — never a multiplier. The user-supplied
// RateLimitRPS sets the floor on inter-request interval (the FASTEST
// pacing the scanner is allowed to use); this controller can only
// stretch that interval, never shrink below it. As a result, enabling
// adaptive politeness can only *reduce* the request rate observed by
// the target, never increase total request volume.
//
// Adjustment policy (AIMD):
//   - On 429 / 5xx / network error: multiplicative slowdown
//     (interval *= IncreaseFactor, capped at base*MaxIntervalMul).
//   - On streak of N consecutive hard failures: enter cooldown.
//   - On high latency (above LatencySlowMs): treat as soft slowdown.
//   - On stable success: additive recovery (interval -= DecreaseStep)
//     until the floor is reached.
//   - On Retry-After: cooldown until at least that point.
//
// Error-rate awareness: a small sliding window of recent outcomes per
// host. If the failure ratio in the window exceeds ErrorRateLimit, an
// extra multiplicative bump is applied even if the most-recent request
// looked fine — this catches "every other request fails" patterns
// where consecutive-streak tracking alone wouldn't react.

import (
	"context"
	"math/rand"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// PolitenessOptions controls adaptive pacing. Zero values fall back
// to defaults; see defaultPolitenessOptions.
type PolitenessOptions struct {
	// BaseRPS is the user-configured ceiling rate (1/baseInterval).
	// 0 disables pacing entirely (no minimum interval); the controller
	// then only adds delays when the target misbehaves.
	BaseRPS float64

	// JitterFraction in [0, 0.5]; 0.25 means ±25% jitter on every wait.
	JitterFraction float64

	// PerHostMaxConc caps simultaneous in-flight requests to a single
	// host. 0 disables the cap.
	PerHostMaxConc int

	// ErrorWindow is the size of the per-host outcome ring buffer used
	// to compute error-rate awareness. 0 → 20.
	ErrorWindow int

	// ErrorRateLimit ([0, 1]) is the failure ratio at which the
	// controller bumps the interval even on a successful request.
	ErrorRateLimit float64

	// BadStreakLimit is the count of consecutive hard failures (429,
	// 5xx, network errors) that triggers a cooldown.
	BadStreakLimit int

	// Cooldown is the dwell time entered after BadStreakLimit hard
	// failures land in a row.
	Cooldown time.Duration

	// LatencySlow is the round-trip threshold above which a response
	// is treated as a soft slowdown signal.
	LatencySlow time.Duration

	// MaxIntervalMul caps how far the adaptive interval may grow
	// relative to the base interval. 16 → up to 16× slower.
	MaxIntervalMul float64

	// IncreaseFactor multiplies the current interval on each bad
	// signal (>=1.0). 1.5 means each bad signal makes pacing 50% slower.
	IncreaseFactor float64

	// DecreaseStep is subtracted from the current interval on each
	// good signal until the base interval is reached.
	DecreaseStep time.Duration
}

func defaultPolitenessOptions() PolitenessOptions {
	return PolitenessOptions{
		JitterFraction: 0.25,
		ErrorWindow:    20,
		ErrorRateLimit: 0.30,
		BadStreakLimit: 3,
		Cooldown:       5 * time.Second,
		LatencySlow:    3 * time.Second,
		MaxIntervalMul: 16,
		IncreaseFactor: 1.5,
		DecreaseStep:   25 * time.Millisecond,
		PerHostMaxConc: 0,
	}
}

// politeness is the controller. Instances are safe for concurrent use
// across all goroutines that share an httpx.Client.
type politeness struct {
	opts         PolitenessOptions
	baseInterval time.Duration // floor; current interval never drops below this
	maxInterval  time.Duration // ceiling; current interval never grows above this

	mu    sync.Mutex
	hosts map[string]*hostPace
}

// hostPace carries adaptive state for a single target host.
type hostPace struct {
	mu sync.Mutex

	// interval is the current per-request pacing (>= baseInterval).
	interval time.Duration

	// nextAt is the earliest wall-clock time at which the next request
	// may depart. The bucket advances by `interval` on each Wait().
	nextAt time.Time

	// cooldownUntil is the soonest time a request may go after the
	// host triggered a cooldown. Honoured by Wait().
	cooldownUntil time.Time

	// consecutive hard failures since the last good outcome.
	consecutive int

	// Outcome ring buffer (true=good, false=bad). idx is the next
	// write position; full=true once we've wrapped at least once.
	samples []bool
	idx     int
	full    bool

	// sem is a buffered channel acting as a per-host semaphore.
	// nil when PerHostMaxConc == 0.
	sem chan struct{}
}

func newPoliteness(opts PolitenessOptions) *politeness {
	merged := mergePolitenessDefaults(opts)
	p := &politeness{
		opts:  merged,
		hosts: make(map[string]*hostPace),
	}
	if merged.BaseRPS > 0 {
		iv := time.Duration(float64(time.Second) / merged.BaseRPS)
		if iv < time.Millisecond {
			iv = time.Millisecond
		}
		p.baseInterval = iv
	}
	if p.baseInterval > 0 && merged.MaxIntervalMul > 1 {
		p.maxInterval = time.Duration(float64(p.baseInterval) * merged.MaxIntervalMul)
	} else if p.baseInterval > 0 {
		p.maxInterval = p.baseInterval
	} else {
		// No base — let adaptive bumps still grow up to 5s as a sane ceiling.
		p.maxInterval = 5 * time.Second
	}
	return p
}

// mergePolitenessDefaults fills zero-valued fields with defaults so
// callers can specify only what they care to override.
func mergePolitenessDefaults(in PolitenessOptions) PolitenessOptions {
	d := defaultPolitenessOptions()
	out := in
	if out.JitterFraction <= 0 {
		out.JitterFraction = d.JitterFraction
	}
	if out.JitterFraction > 0.5 {
		out.JitterFraction = 0.5
	}
	if out.ErrorWindow <= 0 {
		out.ErrorWindow = d.ErrorWindow
	}
	if out.ErrorRateLimit <= 0 {
		out.ErrorRateLimit = d.ErrorRateLimit
	}
	if out.BadStreakLimit <= 0 {
		out.BadStreakLimit = d.BadStreakLimit
	}
	if out.Cooldown <= 0 {
		out.Cooldown = d.Cooldown
	}
	if out.LatencySlow <= 0 {
		out.LatencySlow = d.LatencySlow
	}
	if out.MaxIntervalMul <= 1 {
		out.MaxIntervalMul = d.MaxIntervalMul
	}
	if out.IncreaseFactor < 1 {
		out.IncreaseFactor = d.IncreaseFactor
	}
	if out.DecreaseStep <= 0 {
		out.DecreaseStep = d.DecreaseStep
	}
	return out
}

// Wait blocks until the controller permits the next request to `host`
// to depart. The returned release() must be called after the request
// completes (success or failure) to free the per-host concurrency
// slot. release() is always non-nil even on error so deferred calls
// are unconditionally safe.
func (p *politeness) Wait(ctx context.Context, host string) (release func(), err error) {
	noop := func() {}
	if p == nil {
		return noop, nil
	}
	host = canonicalHost(host)
	s := p.hostState(host)

	// Acquire concurrency slot first so sleeping callers don't
	// stack up unbounded if the cap is set.
	if s.sem != nil {
		select {
		case s.sem <- struct{}{}:
		case <-ctx.Done():
			return noop, ctx.Err()
		}
	}
	releaseSem := func() {
		if s.sem != nil {
			<-s.sem
		}
	}

	// Compute departure time + advance the bucket.
	s.mu.Lock()
	now := time.Now()
	fireAt := s.nextAt
	if fireAt.Before(now) {
		fireAt = now
	}
	if cd := s.cooldownUntil; cd.After(fireAt) {
		fireAt = cd
	}
	iv := s.interval
	if iv < p.baseInterval {
		iv = p.baseInterval
	}
	jittered := applyJitter(iv, p.opts.JitterFraction)
	if jittered <= 0 {
		// Still apply a small jitter even when there's no base interval,
		// so workers don't fire in lockstep.
		jittered = applyJitter(2*time.Millisecond, p.opts.JitterFraction)
	}
	s.nextAt = fireAt.Add(jittered)
	s.mu.Unlock()

	wait := time.Until(fireAt)
	if wait > 0 {
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			releaseSem()
			return noop, ctx.Err()
		case <-timer.C:
		}
	}
	return releaseSem, nil
}

// Observe records the outcome of a request that just returned (or
// failed in transit) and adjusts pacing accordingly.
//
//   - networkErr != nil OR status in {429, 5xx} → hard failure
//   - latency > LatencySlow                     → soft failure
//   - retryAfter > 0                            → minimum cooldown
func (p *politeness) Observe(host string, status int, latency time.Duration, networkErr error, retryAfter time.Duration) {
	if p == nil {
		return
	}
	host = canonicalHost(host)
	s := p.hostState(host)

	hard := false
	soft := false
	switch {
	case networkErr != nil:
		hard = true
	case status == http.StatusTooManyRequests:
		hard = true
	case status >= 500 && status <= 599:
		hard = true
	case latency > 0 && latency > p.opts.LatencySlow:
		soft = true
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	good := !hard && !soft
	p.recordSample(s, good)

	switch {
	case hard:
		s.consecutive++
		s.interval = p.bumpInterval(s.interval)
		if s.consecutive >= p.opts.BadStreakLimit {
			s.cooldownUntil = time.Now().Add(p.opts.Cooldown)
			// Push next departure past cooldown so the very next caller
			// observes it without racing on cooldownUntil.
			if s.cooldownUntil.After(s.nextAt) {
				s.nextAt = s.cooldownUntil
			}
			s.consecutive = 0
		}
	case soft:
		// Soft signal: no streak bookkeeping, but stretch the pace
		// so we stop pushing the target as hard.
		s.interval = p.bumpInterval(s.interval)
	default:
		s.consecutive = 0
		if s.interval > p.baseInterval {
			s.interval -= p.opts.DecreaseStep
			if s.interval < p.baseInterval {
				s.interval = p.baseInterval
			}
		}
	}

	// Window-based correction: even when the latest call was fine, a
	// noisy window means the target is unhappy on average. Bump once
	// more so we don't oscillate between green and red.
	if rate, full := errorRate(s); full && rate > p.opts.ErrorRateLimit {
		s.interval = p.bumpInterval(s.interval)
	}

	// Server-supplied Retry-After is authoritative — never undercut it.
	if retryAfter > 0 {
		until := time.Now().Add(retryAfter)
		if until.After(s.cooldownUntil) {
			s.cooldownUntil = until
		}
		if until.After(s.nextAt) {
			s.nextAt = until
		}
	}
}

func (p *politeness) bumpInterval(cur time.Duration) time.Duration {
	if cur < p.baseInterval {
		cur = p.baseInterval
	}
	if cur <= 0 {
		// No floor configured — start the adaptive interval from a
		// modest 50ms so multiplicative growth has something to act on.
		cur = 50 * time.Millisecond
	}
	next := time.Duration(float64(cur) * p.opts.IncreaseFactor)
	if p.maxInterval > 0 && next > p.maxInterval {
		next = p.maxInterval
	}
	return next
}

func (p *politeness) hostState(host string) *hostPace {
	p.mu.Lock()
	defer p.mu.Unlock()
	if s, ok := p.hosts[host]; ok {
		return s
	}
	s := &hostPace{
		interval: p.baseInterval,
	}
	if p.opts.PerHostMaxConc > 0 {
		s.sem = make(chan struct{}, p.opts.PerHostMaxConc)
	}
	if p.opts.ErrorWindow > 0 {
		s.samples = make([]bool, p.opts.ErrorWindow)
	}
	p.hosts[host] = s
	return s
}

// recordSample stores `good` in the host's ring buffer. Caller must
// hold s.mu.
func (p *politeness) recordSample(s *hostPace, good bool) {
	if len(s.samples) == 0 {
		return
	}
	s.samples[s.idx] = good
	s.idx++
	if s.idx >= len(s.samples) {
		s.idx = 0
		s.full = true
	}
}

// errorRate returns the bad/total ratio of the host's outcome window.
// `full` is true once the window has wrapped at least once — until
// then the rate is considered statistically too thin to act on, and
// callers should treat it as "no signal".
func errorRate(s *hostPace) (rate float64, full bool) {
	n := len(s.samples)
	if n == 0 {
		return 0, false
	}
	limit := n
	if !s.full {
		limit = s.idx
	}
	if limit < n {
		// Partial window — caller treats as not-yet-actionable.
		full = false
	} else {
		full = true
	}
	if limit == 0 {
		return 0, false
	}
	bad := 0
	for i := 0; i < limit; i++ {
		if !s.samples[i] {
			bad++
		}
	}
	return float64(bad) / float64(limit), full
}

// applyJitter returns d ± frac*d, never negative.
func applyJitter(d time.Duration, frac float64) time.Duration {
	if d <= 0 || frac <= 0 {
		return d
	}
	delta := time.Duration(float64(d) * frac)
	if delta <= 0 {
		return d
	}
	// random in [-delta, +delta]
	r := time.Duration(rand.Int63n(int64(2*delta)+1)) - delta
	out := d + r
	if out < 0 {
		out = 0
	}
	return out
}

// canonicalHost normalises a URL or "host:port" string into a stable
// per-host key. Empty/garbage input maps to "" (a valid global bucket).
func canonicalHost(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			return strings.ToLower(u.Host)
		}
	}
	return strings.ToLower(s)
}
