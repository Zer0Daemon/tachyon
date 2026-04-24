package httpx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
)

// LoginConfig drives the login / re-auth flow. When supplied to
// httpx.Options, the client will POST these credentials to URL on
// initial login and whenever a response signals an expired session.
//
// URL may be absolute or relative to BaseURL. UserField/PassField
// default to "username"/"password" when empty. Extra is merged into
// the POST body verbatim — useful for static CSRF tokens or app
// required fields.
//
// BodyType selects the Content-Type the login payload is sent with:
//
//	""     / "form"  application/x-www-form-urlencoded (default)
//	"json"           application/json
//
// BodyTemplate, when non-empty, overrides the auto-built body. It is
// interpolated with {{user}} / {{pass}} before sending — the
// substitution is context-aware (form URL-encoded for BodyType="form",
// JSON-escaped for BodyType="json"), so callers can drop raw creds
// into the template string safely.
type LoginConfig struct {
	URL          string
	Username     string
	Password     string
	UserField    string
	PassField    string
	Extra        map[string]string
	BodyType     string
	BodyTemplate string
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

	// afterLogin is invoked with the login response body and headers
	// after every successful performLogin call. Used by the Client to
	// extract bearer tokens / JWT rotations and update the request
	// default headers. nil is fine.
	afterLogin func(body []byte, header http.Header)

	mu  sync.Mutex
	gen atomic.Uint64
}

func newReauthenticator(baseURL string, cfg LoginConfig, scanClient *http.Client) (*reauthenticator, error) {
	if strings.TrimSpace(cfg.URL) == "" {
		return nil, errors.New("login: URL is required")
	}
	// A raw body template may embed the credentials directly, in which
	// case Username/Password are optional. The classic form/json path
	// still needs them — enforce that only when no template is set.
	if strings.TrimSpace(cfg.BodyTemplate) == "" {
		if strings.TrimSpace(cfg.Username) == "" || strings.TrimSpace(cfg.Password) == "" {
			return nil, errors.New("login: username and password are required")
		}
	}
	if cfg.UserField == "" {
		cfg.UserField = "username"
	}
	if cfg.PassField == "" {
		cfg.PassField = "password"
	}
	if cfg.BodyType == "" {
		cfg.BodyType = "form"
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
	body, hdr, err := r.performLogin(ctx)
	if err != nil {
		return err
	}
	r.gen.Add(1)
	if r.afterLogin != nil {
		r.afterLogin(body, hdr)
	}
	return nil
}

// performLogin builds the login request based on BodyType/BodyTemplate,
// dispatches it, and returns the response body + headers so the caller
// can scrape JWTs / bearer tokens out of them. The body is bounded
// (64 KiB) — plenty for a login handler, small enough that a
// pathological 1 GB HTML response doesn't pin memory on every re-auth.
func (r *reauthenticator) performLogin(ctx context.Context) ([]byte, http.Header, error) {
	body, contentType := r.buildLoginBody()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.loginURL.String(), strings.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "*/*")

	rsp, err := r.client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("login: request failed: %w", err)
	}
	defer rsp.Body.Close()
	rbody, _ := io.ReadAll(io.LimitReader(rsp.Body, 64<<10))

	if rsp.StatusCode >= 400 {
		return rbody, rsp.Header, fmt.Errorf("login: HTTP %d from %s", rsp.StatusCode, r.loginURL)
	}
	return rbody, rsp.Header, nil
}

// buildLoginBody returns the serialised request body and the
// corresponding Content-Type header value based on the configured
// BodyType + BodyTemplate. The caller must pass the result as-is to
// the HTTP request.
func (r *reauthenticator) buildLoginBody() (string, string) {
	user := r.cfg.Username
	pass := r.cfg.Password

	bodyType := strings.ToLower(strings.TrimSpace(r.cfg.BodyType))
	template := r.cfg.BodyTemplate
	hasTemplate := strings.TrimSpace(template) != ""

	switch bodyType {
	case "json":
		if hasTemplate {
			return interpolateJSONTemplate(template, user, pass), "application/json"
		}
		payload := map[string]string{
			r.cfg.UserField: user,
			r.cfg.PassField: pass,
		}
		for k, v := range r.cfg.Extra {
			payload[k] = v
		}
		buf, _ := json.Marshal(payload)
		return string(buf), "application/json"
	default:
		// Form-encoded (default).
		if hasTemplate {
			return interpolateFormTemplate(template, user, pass), "application/x-www-form-urlencoded"
		}
		form := url.Values{}
		form.Set(r.cfg.UserField, user)
		form.Set(r.cfg.PassField, pass)
		for k, v := range r.cfg.Extra {
			form.Set(k, v)
		}
		return form.Encode(), "application/x-www-form-urlencoded"
	}
}

// interpolateFormTemplate substitutes {{user}}/{{pass}} in a raw form
// body with URL-encoded credentials, so `--login-data 'email={{user}}'`
// works correctly for addresses containing `@` or `+`.
func interpolateFormTemplate(tmpl, user, pass string) string {
	out := strings.ReplaceAll(tmpl, "{{user}}", url.QueryEscape(user))
	out = strings.ReplaceAll(out, "{{pass}}", url.QueryEscape(pass))
	return out
}

// interpolateJSONTemplate substitutes {{user}}/{{pass}} in a raw JSON
// body with JSON-escaped credentials, so e.g. a password containing a
// quote character doesn't break the enclosing object.
func interpolateJSONTemplate(tmpl, user, pass string) string {
	escape := func(s string) string {
		b, _ := json.Marshal(s)
		// json.Marshal wraps in quotes — strip so the template
		// author controls quoting.
		if len(b) >= 2 && b[0] == '"' && b[len(b)-1] == '"' {
			return string(b[1 : len(b)-1])
		}
		return string(b)
	}
	out := strings.ReplaceAll(tmpl, "{{user}}", escape(user))
	out = strings.ReplaceAll(out, "{{pass}}", escape(pass))
	return out
}

// isLoggedOut returns true when rsp suggests the current session is
// dead: 401 / 403, or any 3xx whose Location resolves to a path
// containing the login URL's path. 403 is included because
// token-based APIs (Bearer-header auth) most often return it for
// expired / invalid tokens, not 401. The single-retry invariant in
// Client.Do bounds the blast radius if a given 403 is a true "you're
// forbidden from this resource" rather than session expiry — we
// re-auth once, see the same 403 again, and hand it back.
func (r *reauthenticator) isLoggedOut(rsp *http.Response) bool {
	if rsp == nil {
		return false
	}
	if rsp.StatusCode == http.StatusUnauthorized || rsp.StatusCode == http.StatusForbidden {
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
