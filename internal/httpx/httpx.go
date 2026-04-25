package httpx

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Zer0Daemon/tachyon/internal/oob"
)

type Options struct {
	Timeout         time.Duration
	FollowRedirects bool
	InsecureTLS     bool
	Proxy           string

	UserAgent string
	Headers   map[string]string

	// MaxBodyBytes bounds memory usage for evidence capture.
	MaxBodyBytes int64

	// RateLimitRPS: global token bucket rate (0 disables). Sets the
	// FASTEST pacing the adaptive politeness controller is allowed
	// to use; the controller can only stretch this interval, never
	// shrink it. So RateLimitRPS continues to bound peak request rate
	// while adaptive logic adds slowdowns on top.
	RateLimitRPS float64

	// MaxRequests: total request budget for this client (0 disables).
	MaxRequests int64

	// Politeness lets the caller tune adaptive pacing (jitter, per-host
	// concurrency cap, AIMD recovery, error-rate window, cooldown).
	// A zero value falls back to defaults — see defaultPolitenessOptions.
	Politeness PolitenessOptions

	ForceIPv4      bool
	ForceIPv6      bool
	DisableCookies bool

	// BaseURL is the origin the cookie jar is seeded against. When the
	// caller supplies a "Cookie" entry in Headers, each cookie is parsed
	// and stored in the jar for this origin; the raw header is then
	// dropped so the jar (and any Set-Cookie rotations from the server)
	// becomes the single source of truth for subsequent requests.
	BaseURL string

	// Login, when non-nil, enables form-based re-auth. The scanner must
	// call Client.Login once before running checks; thereafter the
	// client detects expired sessions (401, or 3xx redirecting to the
	// login URL) and transparently re-authenticates.
	Login *LoginConfig

	// ReloginEvery forces a proactive re-auth every N requests. 0
	// disables proactive re-auth; reactive detection still runs.
	ReloginEvery int64

	// OOB is an optional Out-of-Band interaction provider. Checks
	// read it via Client.OOB() and mint callback payloads through
	// oob.MintFor(). A nil value (or the noop provider) disables
	// OOB injection — checks then run without callbacks, which is
	// the default.
	OOB oob.Provider

	// Retries is the number of additional attempts made for a failed
	// idempotent request (GET/HEAD/OPTIONS). 0 disables retry; the
	// scanner default is 2.
	Retries int

	// RetryDelay is the base delay for exponential backoff between
	// retries. Actual wait is `base * 2^attempt` with ±25% jitter.
	// Defaults to 500ms when zero.
	RetryDelay time.Duration

	// Debug toggles retry-log output via the standard `log` package.
	// When false, retries are silent.
	Debug bool
}

type Client struct {
	httpClient   *http.Client
	maxBody      int64
	pol          *politeness
	budget       *requestBudget
	userAgent    string
	headers      map[string]string
	reauth       *reauthenticator
	reloginEvery int64
	reqCounter   atomic.Uint64
	// reqTotal tracks every successful HTTP round-trip the client
	// initiates, independent of reauth cadence or budget. Used for
	// end-of-scan reporting. Retries count (the operator cares about
	// total network volume). Failed dials aren't counted because
	// sendOnce returns before incrementing on error.
	reqTotal    atomic.Uint64
	oobProvider oob.Provider

	// dynHeaders carries auth-related default headers that can mutate
	// mid-scan (bearer-token rotation, fresh JWT after re-login).
	// Read under RLock, written under Lock. Deliberately separate from
	// `headers` (which is immutable after construction) so the hot
	// read path in Do() doesn't fight writers for the main header map.
	dynMu      sync.RWMutex
	dynHeaders map[string]string
	jwtToken   string
	jwtExp     int64

	retries    int
	retryDelay time.Duration
	debug      bool
}

// OOB returns the configured Out-of-Band provider, or nil if none
// was supplied. Checks should guard with oob.MintFor() to stay
// nil-safe without a per-call branch.
func (c *Client) OOB() oob.Provider { return c.oobProvider }

func New(opts Options) (*Client, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = 1 << 20 // 1 MiB
	}

	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          200,
		MaxIdleConnsPerHost:   50,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: opts.InsecureTLS}, // intentional option
	}

	if opts.Proxy != "" {
		pu, err := url.Parse(opts.Proxy)
		if err != nil {
			return nil, err
		}
		transport.Proxy = http.ProxyURL(pu)
	}

	client := &http.Client{
		Timeout:   opts.Timeout,
		Transport: transport,
	}
	if !opts.DisableCookies {
		jar, err := cookiejar.New(nil)
		if err != nil {
			return nil, err
		}
		client.Jar = jar
		if raw := strings.TrimSpace(opts.Headers["Cookie"]); raw != "" && strings.TrimSpace(opts.BaseURL) != "" {
			u, err := url.Parse(opts.BaseURL)
			if err != nil {
				return nil, err
			}
			cookies := parseCookieHeader(raw)
			if len(cookies) > 0 {
				jar.SetCookies(u, cookies)
			}
			// Drop the raw header so the jar owns cookies from here on;
			// otherwise a static Cookie header would mask Set-Cookie
			// rotations the server sends on subsequent responses.
			delete(opts.Headers, "Cookie")
		}
	}
	if !opts.FollowRedirects {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}

	// Network family preference
	if opts.ForceIPv4 || opts.ForceIPv6 {
		network := "tcp"
		if opts.ForceIPv4 {
			network = "tcp4"
		} else if opts.ForceIPv6 {
			network = "tcp6"
		}
		transport.DialContext = (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext
		baseDial := transport.DialContext
		transport.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
			return baseDial(ctx, network, addr)
		}
	}

	retryDelay := opts.RetryDelay
	if retryDelay <= 0 {
		retryDelay = 500 * time.Millisecond
	}
	retries := opts.Retries
	if retries < 0 {
		retries = 0
	}

	c := &Client{
		httpClient:  client,
		maxBody:     opts.MaxBodyBytes,
		userAgent:   opts.UserAgent,
		headers:     opts.Headers,
		oobProvider: opts.OOB,
		retries:     retries,
		retryDelay:  retryDelay,
		debug:       opts.Debug,
	}
	if c.userAgent == "" {
		c.userAgent = "TachyonScanner/1.0"
	}
	if c.headers == nil {
		c.headers = map[string]string{}
	}
	polOpts := opts.Politeness
	polOpts.BaseRPS = opts.RateLimitRPS
	c.pol = newPoliteness(polOpts)
	if opts.MaxRequests > 0 {
		c.budget = newRequestBudget(opts.MaxRequests)
	}
	if opts.Login != nil {
		ra, err := newReauthenticator(opts.BaseURL, *opts.Login, client)
		if err != nil {
			return nil, err
		}
		ra.afterLogin = c.absorbAuthResponse
		c.reauth = ra
		if opts.ReloginEvery > 0 {
			c.reloginEvery = opts.ReloginEvery
		}
	}
	return c, nil
}

// absorbAuthResponse is invoked by the reauthenticator after every
// successful login. Looks for a JWT in the body + headers and, if
// found, installs it as the default Authorization header so
// subsequent requests carry the fresh token.
func (c *Client) absorbAuthResponse(body []byte, header http.Header) {
	tok := extractJWT(header, body)
	if tok == "" {
		return
	}
	c.installJWT(tok, "login response")
}

// observeResponseAuth scans an arbitrary response for a rotated JWT.
// Mid-scan rotation is common for short-lived tokens; picking up the
// new one keeps the session alive without forcing a re-login. Cheap
// fast-path: if neither the body nor the headers contain the literal
// "eyJ" or a Bearer prefix, we bail before touching the regex.
func (c *Client) observeResponseAuth(header http.Header, body []byte) {
	if header == nil {
		return
	}
	hasHeaderHint := strings.HasPrefix(header.Get("Authorization"), "Bearer ")
	hasCookieHint := false
	for _, sc := range header.Values("Set-Cookie") {
		if strings.Contains(sc, "eyJ") {
			hasCookieHint = true
			break
		}
	}
	hasBodyHint := len(body) > 0 && strings.Contains(string(body[:min64(len(body), 4<<10)]), "eyJ")
	if !hasHeaderHint && !hasCookieHint && !hasBodyHint {
		return
	}
	tok := extractJWT(header, body)
	if tok == "" {
		return
	}
	if tok == c.currentJWT() {
		return
	}
	c.installJWT(tok, "response rotation")
}

func (c *Client) currentJWT() string {
	c.dynMu.RLock()
	defer c.dynMu.RUnlock()
	return c.jwtToken
}

func (c *Client) installJWT(tok, source string) {
	c.dynMu.Lock()
	if c.dynHeaders == nil {
		c.dynHeaders = map[string]string{}
	}
	c.jwtToken = tok
	c.jwtExp = jwtExp(tok)
	c.dynHeaders["Authorization"] = "Bearer " + tok
	exp := c.jwtExp
	c.dynMu.Unlock()
	if c.debug {
		if exp > 0 {
			log.Printf("auth: adopted JWT from %s (exp=%d)", source, exp)
		} else {
			log.Printf("auth: adopted JWT from %s (no exp claim)", source)
		}
	}
}

// copyDynamicHeaders returns a snapshot of the dynamic-headers map
// so the caller can apply them to an outgoing request without
// holding the mutex across I/O.
func (c *Client) copyDynamicHeaders() map[string]string {
	c.dynMu.RLock()
	defer c.dynMu.RUnlock()
	if len(c.dynHeaders) == 0 {
		return nil
	}
	out := make(map[string]string, len(c.dynHeaders))
	for k, v := range c.dynHeaders {
		out[k] = v
	}
	return out
}

// jwtNeedsRefresh reports whether the stored JWT is within the
// refresh window of its expiry. 30 seconds of buffer avoids a race
// where we send a request with a token that expires between
// serialisation and server-side validation.
func (c *Client) jwtNeedsRefresh() bool {
	c.dynMu.RLock()
	exp := c.jwtExp
	c.dynMu.RUnlock()
	if exp <= 0 {
		return false
	}
	return time.Now().Unix()+30 >= exp
}

func min64(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Login performs the initial credential POST and seeds the cookie jar
// with the resulting session cookies. Must be called before Do when
// Options.Login was supplied; subsequent re-auths happen automatically.
func (c *Client) Login(ctx context.Context) error {
	if c.reauth == nil {
		return errors.New("httpx: Login called but no LoginConfig was configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return c.reauth.ensureFresh(ctx, c.reauth.gen.Load())
}

type Response struct {
	StatusCode int
	Header     http.Header
	Body       []byte
}

func (c *Client) Do(ctx context.Context, req *http.Request) (*Response, error) {
	if req == nil {
		return nil, errors.New("nil request")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	req = req.WithContext(ctx)

	// Apply default headers.
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", c.userAgent)
	}
	for k, v := range c.headers {
		if req.Header.Get(k) == "" {
			req.Header.Set(k, v)
		}
	}
	// Dynamic auth headers (bearer token from login or observed
	// rotation) unconditionally overwrite — a freshly minted token
	// must replace any stale Authorization the caller set.
	for k, v := range c.copyDynamicHeaders() {
		req.Header.Set(k, v)
	}
	if host := req.Header.Get("Host"); host != "" {
		req.Host = host
	}

	// Proactive JWT refresh: if the stored bearer token is within
	// its refresh window, re-login ahead of the next request so the
	// server never sees an expired token. Still bounded to one
	// login by ensureFresh.
	if c.reauth != nil && c.jwtNeedsRefresh() {
		if err := c.reauth.ensureFresh(ctx, c.reauth.gen.Load()); err != nil {
			return nil, err
		}
		// Re-apply dynamic headers after refresh so this very
		// request carries the new token.
		for k, v := range c.copyDynamicHeaders() {
			req.Header.Set(k, v)
		}
	}

	// Proactive re-auth on the configured cadence. Runs before we
	// consume any rate-limit or budget quota for this request so a
	// re-login doesn't steal the request's own slot.
	if c.reauth != nil && c.reloginEvery > 0 {
		n := c.reqCounter.Add(1)
		if n%uint64(c.reloginEvery) == 0 {
			if err := c.reauth.ensureFresh(ctx, c.reauth.gen.Load()); err != nil {
				return nil, err
			}
		}
	}

	// Snapshot the re-auth generation BEFORE sending. If another
	// goroutine re-auths while our request is in flight, our
	// eventual "logged-out" observation is stale — ensureFresh will
	// see gen > observedGen and skip, exactly what we want.
	var observedGen uint64
	if c.reauth != nil {
		observedGen = c.reauth.gen.Load()
	}

	rsp, err := c.sendWithRetry(ctx, req)
	if err != nil {
		return nil, err
	}

	// Reactive re-auth: if the server signalled the session is dead
	// and the request is safely replayable, refresh cookies and try
	// once more. Non-replayable POSTs fall through with the original
	// response — the caller (check) sees the 302/401/403 itself.
	// Single retry only: if the second attempt also comes back as
	// "logged out" we return it as-is rather than looping.
	if c.reauth != nil && c.reauth.isLoggedOut(rsp.raw) && isReplayable(req) {
		_, _ = io.Copy(io.Discard, rsp.raw.Body)
		rsp.raw.Body.Close()

		if err := c.reauth.ensureFresh(ctx, observedGen); err != nil {
			if c.debug {
				log.Printf("auth: re-auth after session expiry failed: %v", err)
			}
			return nil, fmt.Errorf("session expired and re-auth failed: %w", err)
		}
		if c.debug {
			log.Printf("auth: session expired (%d) — re-authed and retrying %s", rsp.raw.StatusCode, req.URL.String())
		}
		retry, err := cloneForReplay(req, ctx)
		if err != nil {
			return nil, err
		}
		// The retry must carry the post-login dynamic headers;
		// cloneForReplay strips the stale Cookie header, but the
		// Authorization header we set from the original request
		// is now out of date.
		for k, v := range c.copyDynamicHeaders() {
			retry.Header.Set(k, v)
		}
		rsp, err = c.sendWithRetry(ctx, retry)
		if err != nil {
			return nil, err
		}
	}

	defer rsp.raw.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(rsp.raw.Body, c.maxBody))
	// Scan the final response for a rotated bearer token so
	// subsequent requests pick up the new value automatically.
	if c.reauth != nil {
		c.observeResponseAuth(rsp.raw.Header, body)
	}
	return &Response{
		StatusCode: rsp.raw.StatusCode,
		Header:     cloneHeader(rsp.raw.Header),
		Body:       body,
	}, nil
}

// rawResp wraps *http.Response so Do can pass it through sendOnce
// without losing access to Body for the optional retry path.
type rawResp struct {
	raw *http.Response
}

func (c *Client) sendOnce(ctx context.Context, req *http.Request) (*rawResp, error) {
	host := requestHost(req)
	release, err := c.pol.Wait(ctx, host)
	if err != nil {
		return nil, err
	}
	defer release()
	if c.budget != nil {
		if err := c.budget.Take(ctx); err != nil {
			return nil, err
		}
	}
	start := time.Now()
	rsp, err := c.httpClient.Do(req)
	latency := time.Since(start)

	// Observe regardless of success — network errors and transient
	// failures both feed the adaptive controller.
	status := 0
	var retryAfter time.Duration
	if rsp != nil {
		status = rsp.StatusCode
		if rsp.Header != nil {
			if d, ok := parseRetryAfter(rsp.Header.Get("Retry-After")); ok {
				retryAfter = d
			}
		}
	}
	c.pol.Observe(host, status, latency, err, retryAfter)

	if err != nil {
		return nil, err
	}
	c.reqTotal.Add(1)
	return &rawResp{raw: rsp}, nil
}

// requestHost returns the host (host:port) of the request URL, lowercased.
// Falls back to the Host header / req.Host when URL.Host is empty.
func requestHost(req *http.Request) string {
	if req == nil {
		return ""
	}
	if req.URL != nil && req.URL.Host != "" {
		return canonicalHost(req.URL.Host)
	}
	return canonicalHost(req.Host)
}

// Requests returns the total number of successful HTTP round-trips
// the client has made since construction. Consumed by the scanner's
// end-of-run summary; safe to call from any goroutine.
func (c *Client) Requests() uint64 { return c.reqTotal.Load() }

func isReplayable(req *http.Request) bool {
	if req.Body == nil || req.Body == http.NoBody {
		return true
	}
	return req.GetBody != nil
}

func cloneForReplay(req *http.Request, ctx context.Context) (*http.Request, error) {
	nr := req.Clone(ctx)
	// Strip any Cookie header the stdlib may have stamped on the
	// original request — otherwise the cloned request carries the
	// stale value and the jar's fresh cookie gets appended (the
	// server reads the first match and we loop forever).
	nr.Header.Del("Cookie")
	if req.GetBody != nil {
		body, err := req.GetBody()
		if err != nil {
			return nil, err
		}
		nr.Body = body
	}
	return nr, nil
}

func (c *Client) Get(ctx context.Context, rawURL string) (*Response, error) {
	if strings.TrimSpace(rawURL) == "" {
		return nil, errors.New("empty url")
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	return c.Do(ctx, req)
}

// parseCookieHeader splits a raw "name=value; name2=value2" Cookie header
// into []*http.Cookie via http.Request.Cookies(), the same parser the
// stdlib uses on the server side. Path is forced to "/" so the seeded
// cookies apply to every request path against the jar's origin.
func parseCookieHeader(raw string) []*http.Cookie {
	req := &http.Request{Header: http.Header{"Cookie": []string{raw}}}
	cookies := req.Cookies()
	for _, c := range cookies {
		c.Path = "/"
	}
	return cookies
}

func cloneHeader(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for k, vv := range h {
		cp := make([]string, len(vv))
		copy(cp, vv)
		out[k] = cp
	}
	return out
}

