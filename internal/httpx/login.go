package httpx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
)

// LoginConfig drives the form-based re-auth flow. When supplied to
// httpx.Options, the client will POST these credentials to URL on
// initial login and whenever a response signals an expired session.
//
// URL may be absolute or relative to BaseURL. UserField/PassField
// default to "username"/"password" when empty. Extra is merged into
// the POST body verbatim — useful for static CSRF tokens or app
// required fields.
type LoginConfig struct {
	URL       string
	Username  string
	Password  string
	UserField string
	PassField string
	Extra     map[string]string
}

// reauthenticator owns re-login state for a single httpx.Client.
//
// Thundering-herd control: callers snapshot gen before making the
// request that might fail on an expired session. When logout is
// detected, they call ensureFresh(observedGen). ensureFresh takes
// mu; if the current gen has advanced past observedGen, another
// goroutine already re-authed and we return immediately. Otherwise
// we perform the login, bump gen, and release. This guarantees a
// single in-flight login no matter how many threads detect the
// expiry at once.
type reauthenticator struct {
	cfg      LoginConfig
	loginURL *url.URL
	client   *http.Client

	mu  sync.Mutex
	gen atomic.Uint64
}

func newReauthenticator(baseURL string, cfg LoginConfig, scanClient *http.Client) (*reauthenticator, error) {
	if strings.TrimSpace(cfg.URL) == "" {
		return nil, errors.New("login: URL is required")
	}
	if strings.TrimSpace(cfg.Username) == "" || strings.TrimSpace(cfg.Password) == "" {
		return nil, errors.New("login: username and password are required")
	}
	if cfg.UserField == "" {
		cfg.UserField = "username"
	}
	if cfg.PassField == "" {
		cfg.PassField = "password"
	}

	lu, err := url.Parse(strings.TrimSpace(cfg.URL))
	if err != nil {
		return nil, fmt.Errorf("login: invalid URL %q: %w", cfg.URL, err)
	}
	if !lu.IsAbs() {
		if strings.TrimSpace(baseURL) == "" {
			return nil, errors.New("login: URL is relative but BaseURL is empty")
		}
		bu, err := url.Parse(baseURL)
		if err != nil {
			return nil, fmt.Errorf("login: invalid BaseURL %q: %w", baseURL, err)
		}
		lu = bu.ResolveReference(lu)
	}

	// Sibling client: shares jar and transport with the scan client,
	// but follows redirects so login flows that 302 after success
	// deliver every Set-Cookie hop into the jar.
	loginClient := &http.Client{
		Transport: scanClient.Transport,
		Jar:       scanClient.Jar,
		Timeout:   scanClient.Timeout,
	}

	return &reauthenticator{
		cfg:      cfg,
		loginURL: lu,
		client:   loginClient,
	}, nil
}

// ensureFresh performs a login if no other goroutine has already
// done so since observedGen was snapshotted. Safe for concurrent
// callers.
func (r *reauthenticator) ensureFresh(ctx context.Context, observedGen uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.gen.Load() > observedGen {
		return nil
	}
	if err := r.performLogin(ctx); err != nil {
		return err
	}
	r.gen.Add(1)
	return nil
}

func (r *reauthenticator) performLogin(ctx context.Context) error {
	form := url.Values{}
	form.Set(r.cfg.UserField, r.cfg.Username)
	form.Set(r.cfg.PassField, r.cfg.Password)
	for k, v := range r.cfg.Extra {
		form.Set(k, v)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.loginURL.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "*/*")

	rsp, err := r.client.Do(req)
	if err != nil {
		return fmt.Errorf("login: request failed: %w", err)
	}
	defer rsp.Body.Close()
	_, _ = io.Copy(io.Discard, rsp.Body)

	if rsp.StatusCode >= 400 {
		return fmt.Errorf("login: HTTP %d from %s", rsp.StatusCode, r.loginURL)
	}
	return nil
}

// isLoggedOut returns true when rsp suggests the current session is
// dead: an explicit 401, or any 3xx whose Location resolves to a
// path containing the login URL's path. Heuristic but cheap.
func (r *reauthenticator) isLoggedOut(rsp *http.Response) bool {
	if rsp == nil {
		return false
	}
	if rsp.StatusCode == http.StatusUnauthorized {
		return true
	}
	if rsp.StatusCode < 300 || rsp.StatusCode >= 400 {
		return false
	}
	loc := rsp.Header.Get("Location")
	if loc == "" {
		return false
	}
	lu, err := url.Parse(loc)
	if err != nil {
		return false
	}
	loginPath := strings.ToLower(strings.TrimSpace(r.loginURL.Path))
	locPath := strings.ToLower(strings.TrimSpace(lu.Path))
	if loginPath == "" || locPath == "" {
		return false
	}
	return strings.Contains(locPath, loginPath)
}
