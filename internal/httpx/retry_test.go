package httpx

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestRetry_5xxEventuallySucceeds verifies the client retries on 5xx
// and returns the first successful response without the caller seeing
// the intermediate failures.
func TestRetry_5xxEventuallySucceeds(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n < 3 {
			http.Error(w, "boom", http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	c, err := New(Options{
		Timeout:    2 * time.Second,
		Retries:    3,
		RetryDelay: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	rsp, err := c.Get(context.Background(), srv.URL+"/")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("want 200 after retry, got %d", rsp.StatusCode)
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("expected 3 attempts (2 retries), got %d", got)
	}
	if string(rsp.Body) != "ok" {
		t.Fatalf("unexpected body: %q", rsp.Body)
	}
}

// TestRetry_429Retried confirms 429 Too Many Requests triggers retry.
func TestRetry_429Retried(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			http.Error(w, "slow down", http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	c, _ := New(Options{Timeout: time.Second, Retries: 1, RetryDelay: 5 * time.Millisecond})
	rsp, err := c.Get(context.Background(), srv.URL+"/")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after 429 retry, got %d", rsp.StatusCode)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 attempts, got %d", calls.Load())
	}
}

// TestRetry_4xxNotRetried verifies that non-429 4xx surfaces straight
// through without burning retry attempts.
func TestRetry_4xxNotRetried(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer srv.Close()

	c, _ := New(Options{Timeout: time.Second, Retries: 3, RetryDelay: 5 * time.Millisecond})
	rsp, err := c.Get(context.Background(), srv.URL+"/")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if rsp.StatusCode != http.StatusNotFound {
		t.Fatalf("want 404 passed through, got %d", rsp.StatusCode)
	}
	if calls.Load() != 1 {
		t.Fatalf("4xx should not retry — got %d attempts", calls.Load())
	}
}

// TestRetry_POSTNotRetried confirms the client refuses to retry
// non-idempotent methods even on retryable status codes.
func TestRetry_POSTNotRetried(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "boom", http.StatusBadGateway)
	}))
	defer srv.Close()

	c, _ := New(Options{Timeout: time.Second, Retries: 3, RetryDelay: 5 * time.Millisecond})
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/", strings.NewReader("x=1"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rsp, err := c.Do(context.Background(), req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if rsp.StatusCode != http.StatusBadGateway {
		t.Fatalf("want 502 passed through on POST, got %d", rsp.StatusCode)
	}
	if calls.Load() != 1 {
		t.Fatalf("POST must not be retried — got %d attempts", calls.Load())
	}
}

// TestRetry_ExhaustedReturnsLastResponse: when the server never recovers,
// the client should return the last response after using every retry,
// not an error.
func TestRetry_ExhaustedReturnsLastResponse(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	c, _ := New(Options{Timeout: time.Second, Retries: 2, RetryDelay: 5 * time.Millisecond})
	rsp, err := c.Get(context.Background(), srv.URL+"/")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if rsp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("want last 500 after exhaustion, got %d", rsp.StatusCode)
	}
	if calls.Load() != 3 {
		t.Fatalf("expected 3 attempts (2 retries), got %d", calls.Load())
	}
}

// TestRetry_ContextCancelStops ensures a cancelled context short-
// circuits the backoff sleep.
func TestRetry_ContextCancelStops(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusBadGateway)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()

	c, _ := New(Options{Timeout: time.Second, Retries: 10, RetryDelay: 500 * time.Millisecond})
	start := time.Now()
	_, err := c.Get(ctx, srv.URL+"/")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected context error, got nil")
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("context cancellation should cut backoff short — took %v", elapsed)
	}
}

// TestRetry_RetryAfterSecondsHonoured verifies the client prefers the
// server's Retry-After delta-seconds over the exponential backoff.
func TestRetry_RetryAfterSecondsHonoured(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "slow down", http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	c, _ := New(Options{
		Timeout:    2 * time.Second,
		Retries:    1,
		// Deliberately tiny backoff so any honouring of Retry-After
		// is observable as a clear gap.
		RetryDelay: 10 * time.Millisecond,
	})

	start := time.Now()
	rsp, err := c.Get(context.Background(), srv.URL+"/")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("want 200, got %d", rsp.StatusCode)
	}
	if elapsed < 900*time.Millisecond {
		t.Fatalf("expected ~1s Retry-After honoured, slept only %v", elapsed)
	}
}

// TestRetry_RetryAfterHTTPDateHonoured confirms HTTP-date form parsing.
func TestRetry_RetryAfterHTTPDateHonoured(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			// Add 3s because http.TimeFormat only has second precision —
			// "now + 1s" truncates and can land as little as a few hundred
			// ms in the future. Padding keeps the timing check robust.
			future := time.Now().Add(3 * time.Second).UTC().Format(http.TimeFormat)
			w.Header().Set("Retry-After", future)
			http.Error(w, "slow down", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	c, _ := New(Options{Timeout: 5 * time.Second, Retries: 1, RetryDelay: 10 * time.Millisecond})

	start := time.Now()
	rsp, err := c.Get(context.Background(), srv.URL+"/")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("want 200, got %d", rsp.StatusCode)
	}
	if elapsed < 1500*time.Millisecond {
		t.Fatalf("expected HTTP-date honoured (>=1.5s), slept only %v", elapsed)
	}
}

// TestRetry_InvalidRetryAfterFallsBack: garbage Retry-After values
// should not derail the client — it falls back to exponential backoff.
func TestRetry_InvalidRetryAfterFallsBack(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "not-a-real-value")
			http.Error(w, "boom", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	c, _ := New(Options{Timeout: time.Second, Retries: 1, RetryDelay: 5 * time.Millisecond})
	rsp, err := c.Get(context.Background(), srv.URL+"/")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("want 200 after fallback, got %d", rsp.StatusCode)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 attempts after fallback, got %d", calls.Load())
	}
}

// TestRetry_RetryAfterCapped protects against rogue servers by capping
// the honoured Retry-After at retryAfterCeiling (60s). We verify via
// the parser directly so the test stays fast.
func TestParseRetryAfter_Capped(t *testing.T) {
	got, ok := parseRetryAfter("36000")
	if !ok {
		t.Fatal("expected parse to succeed")
	}
	if got != retryAfterCeiling {
		t.Fatalf("expected cap at %v, got %v", retryAfterCeiling, got)
	}
}

// TestParseRetryAfter_PastDate returns a zero duration (retry now).
func TestParseRetryAfter_PastDate(t *testing.T) {
	past := time.Now().Add(-1 * time.Hour).UTC().Format(http.TimeFormat)
	d, ok := parseRetryAfter(past)
	if !ok {
		t.Fatal("expected past date to parse as valid")
	}
	if d != 0 {
		t.Fatalf("past date should yield 0, got %v", d)
	}
}

// TestRetry_DisabledByZero keeps backwards compatibility for callers
// that explicitly disable retry.
func TestRetry_DisabledByZero(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "boom", http.StatusBadGateway)
	}))
	defer srv.Close()

	c, _ := New(Options{Timeout: time.Second, Retries: 0})
	_, err := c.Get(context.Background(), srv.URL+"/")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("Retries=0 should mean single shot — got %d attempts", calls.Load())
	}
}
