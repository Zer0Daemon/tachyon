package httpx

// retry.go
//
// Transient-error retry policy for the HTTP client.
//
// Retries happen INSIDE Client.Do, so every check in the scanner
// automatically benefits without changing its own code path. The
// caller sees exactly one response per logical request, which also
// prevents retry-induced duplicate findings — an anomaly has to
// survive the retry loop before it ever reaches check code.
//
// Policy:
//   - retry count and base delay configurable via Options
//   - exponential backoff with ±25% jitter: base * 2^attempt ± jitter
//   - retry triggers: network error (dial/reset/timeout) + 5xx + 429
//   - do NOT retry on any other 4xx
//   - only safe methods are retried by default (GET / HEAD / OPTIONS),
//     and only when the request body is replayable (GetBody != nil
//     or body is nil/NoBody) — protects POSTs with side effects from
//     being silently re-sent.
//   - rate limiter and request budget are re-consumed per attempt:
//     retries count as real requests against the operator's limits.
//   - context cancellation wins over any backoff; if the caller's
//     context dies, we surface the error immediately.

import (
	"context"
	"errors"
	"io"
	"log"
	"math/rand"
	"net"
	"net/http"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// retryAfterCeiling caps how long we'll honour a server-supplied
// Retry-After value. A rogue or misconfigured server could otherwise
// ask the scanner to sleep for hours; this keeps the worst case
// bounded while still respecting reasonable cooldown signals.
const retryAfterCeiling = 60 * time.Second

// sendWithRetry loops sendOnce with exponential + jittered backoff
// until either (a) a non-retryable outcome is returned, (b) retries
// are exhausted, or (c) context is cancelled.
//
// On retry it reads-and-closes the previous response body so the
// underlying connection returns to the pool; without that the
// transport leaks sockets under transient 5xx storms.
func (c *Client) sendWithRetry(ctx context.Context, req *http.Request) (*rawResp, error) {
	if c.retries <= 0 {
		return c.sendOnce(ctx, req)
	}
	if !isIdempotentMethod(req.Method) || !isReplayable(req) {
		// Unsafe to replay — side-effects may have already landed on
		// the server. Fall back to a single shot.
		return c.sendOnce(ctx, req)
	}

	var (
		rsp     *rawResp
		lastErr error
	)

	maxAttempts := c.retries + 1
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		if attempt > 0 {
			// Rebuild the request body from GetBody so the transport
			// reads a fresh stream on this attempt.
			replay, cloneErr := cloneForReplay(req, ctx)
			if cloneErr != nil {
				return rsp, cloneErr
			}
			req = replay
		}

		rsp, lastErr = c.sendOnce(ctx, req)

		if lastErr != nil {
			reason, retry := classifyError(lastErr)
			if !retry || attempt == maxAttempts-1 {
				return nil, lastErr
			}
			c.debugf("retry: attempt=%d/%d reason=%s err=%v url=%s",
				attempt+1, maxAttempts-1, reason, lastErr, req.URL.String())
			if waitErr := sleepWithJitter(ctx, c.retryDelay, attempt); waitErr != nil {
				return nil, waitErr
			}
			continue
		}

		if !shouldRetryStatus(rsp.raw.StatusCode) {
			return rsp, nil
		}
		if attempt == maxAttempts-1 {
			// Out of retries — hand back the last response as-is so
			// the caller can still inspect it.
			return rsp, nil
		}

		// Honour Retry-After if the server provided one. This takes
		// precedence over exponential backoff — servers that know
		// their own cooldown window communicate it through this
		// header (e.g. Cloudflare/ngx rate-limit responses, 503s
		// during planned maintenance, API quota windows).
		retryAfter, hasRetryAfter := parseRetryAfter(rsp.raw.Header.Get("Retry-After"))
		statusCode := rsp.raw.StatusCode
		reqURL := req.URL.String()

		// Drain and close so the connection can be reused.
		_, _ = io.Copy(io.Discard, rsp.raw.Body)
		rsp.raw.Body.Close()

		if hasRetryAfter {
			c.debugf("retry: attempt=%d/%d reason=status-%d source=retry-after wait=%s url=%s",
				attempt+1, maxAttempts-1, statusCode, retryAfter, reqURL)
			if waitErr := sleepFor(ctx, retryAfter); waitErr != nil {
				return nil, waitErr
			}
			continue
		}
		c.debugf("retry: attempt=%d/%d reason=status-%d source=backoff url=%s",
			attempt+1, maxAttempts-1, statusCode, reqURL)
		if waitErr := sleepWithJitter(ctx, c.retryDelay, attempt); waitErr != nil {
			return nil, waitErr
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return rsp, nil
}

// shouldRetryStatus returns true for HTTP statuses that represent
// transient server-side problems: 5xx and 429 Too Many Requests.
// Other 4xx codes reflect a client-side issue and are surfaced to
// the caller without retry.
func shouldRetryStatus(code int) bool {
	if code == http.StatusTooManyRequests {
		return true
	}
	return code >= 500 && code <= 599
}

// classifyError inspects a transport error and decides whether it
// warrants a retry. Returns a short reason label for debug logging
// alongside the boolean decision.
func classifyError(err error) (reason string, retry bool) {
	if err == nil {
		return "", false
	}
	// Respect explicit cancellation — never retry past the caller's
	// deadline or a user-initiated cancel.
	if errors.Is(err, context.Canceled) {
		return "context-canceled", false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		// Per-attempt deadline exceeded (httpClient.Timeout). Retrying
		// gives the target another shot; if the outer ctx is dead,
		// the loop will see that on the next iteration and bail.
		return "timeout", true
	}
	// net.Error covers dial failures, read/write timeouts, etc.
	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return "timeout", true
		}
	}
	if errors.Is(err, syscall.ECONNRESET) {
		return "conn-reset", true
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "conn-refused", true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "eof", true
	}
	// String-based fallbacks for errors the stdlib doesn't wrap with
	// a typed sentinel (e.g. "http: server closed idle connection").
	msg := err.Error()
	switch {
	case strings.Contains(msg, "connection reset"):
		return "conn-reset", true
	case strings.Contains(msg, "broken pipe"):
		return "broken-pipe", true
	case strings.Contains(msg, "no such host"):
		return "dns", true
	case strings.Contains(msg, "i/o timeout"):
		return "timeout", true
	case strings.Contains(msg, "EOF"):
		return "eof", true
	}
	return "non-retryable", false
}

// isIdempotentMethod returns true for HTTP methods that are safe to
// re-send. The scanner uses POST extensively for injection probes
// that DO have side effects (e.g. a SQLi payload that, if evaluated,
// may mutate state), so we restrict default retries to methods that
// are defined as idempotent by RFC 7231 §4.2.2.
func isIdempotentMethod(method string) bool {
	switch strings.ToUpper(method) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return false
}

// sleepWithJitter waits for `base * 2^attempt ± 25%` before the next
// attempt, or returns the ctx error if cancellation fires first.
// A tiny random offset de-correlates concurrent workers so retries
// don't stampede the target in lockstep.
func sleepWithJitter(ctx context.Context, base time.Duration, attempt int) error {
	if base <= 0 {
		base = 500 * time.Millisecond
	}
	backoff := base << attempt
	// Cap growth to avoid minute-long waits on attempt=6+. The typical
	// retry budget is 2-3 so this rarely fires.
	if backoff > 30*time.Second {
		backoff = 30 * time.Second
	}
	// ±25% jitter.
	jitter := time.Duration(rand.Int63n(int64(backoff/2)+1)) - backoff/4
	wait := backoff + jitter
	if wait < 0 {
		wait = 0
	}
	return sleepFor(ctx, wait)
}

// sleepFor waits for exactly `d`, or returns ctx.Err() if the context
// is cancelled first. Non-positive durations return immediately.
func sleepFor(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// parseRetryAfter parses an RFC 7231 §7.1.3 Retry-After header.
// Two forms are accepted:
//
//   - delta-seconds: a non-negative integer (e.g. "120")
//   - HTTP-date:     an RFC 1123 / 850 / ANSI-C date (http.ParseTime)
//
// Returns (duration, true) on success. Values are capped at
// retryAfterCeiling so a rogue server can't stall the scanner for
// hours. Parse failures, negatives, and past dates return
// (0, false) — caller falls back to exponential backoff.
func parseRetryAfter(raw string) (time.Duration, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false
	}

	if n, err := strconv.Atoi(raw); err == nil {
		if n < 0 {
			return 0, false
		}
		d := time.Duration(n) * time.Second
		if d > retryAfterCeiling {
			d = retryAfterCeiling
		}
		return d, true
	}

	if t, err := http.ParseTime(raw); err == nil {
		d := time.Until(t)
		if d < 0 {
			// Date already in the past — server effectively says "retry
			// now". Use a zero-length wait; caller still respects ctx.
			return 0, true
		}
		if d > retryAfterCeiling {
			d = retryAfterCeiling
		}
		return d, true
	}
	return 0, false
}

// debugf writes a retry-log line when Options.Debug was enabled. The
// scanner wires this to --verbose so retry activity is silent during
// normal scans and visible when the operator asks for it.
func (c *Client) debugf(format string, args ...any) {
	if !c.debug {
		return
	}
	log.Printf("httpx: "+format, args...)
}
