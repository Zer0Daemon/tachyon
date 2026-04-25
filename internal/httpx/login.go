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

	"golang.org/x/net/html"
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
//
// CSRF, when true, instructs the reauthenticator to perform a single
// GET against URL before each login POST and harvest <input type=hidden>
// fields from the returned HTML. The harvested fields are merged into
// the login body (all of them, in form mode; only those matching keys
// already present, in JSON mode). Cookies set during the GET are
// preserved via the shared jar. CSRFField, if non-empty, narrows the
// harvest to a single named field — useful when the form contains many
// hidden inputs and only one is the actual CSRF token. If the GET fails
// or yields no hidden inputs, the login proceeds without a token
// (fallback). The pre-login fetch happens at most once per login call —
// no retry loop on failure.
type LoginConfig struct {
	URL          string
	Username     string
	Password     string
	UserField    string
	PassField    string
	Extra        map[string]string
	BodyType     string
	BodyTemplate string
	CSRF         bool
	CSRFField    string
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
//
// When CSRF is enabled, a single GET against loginURL precedes the POST.
// Hidden inputs harvested from the HTML response are merged into the
// body. Failure of the GET (or absence of hidden inputs) is non-fatal —
// the login proceeds with the unaugmented body so misconfiguration
// can't deadlock auth.
func (r *reauthenticator) performLogin(ctx context.Context) ([]byte, http.Header, error) {
	var csrfTokens map[string]string
	if r.cfg.CSRF {
		csrfTokens = r.fetchCSRFTokens(ctx)
	}
	body, contentType := r.buildLoginBody(csrfTokens)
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
//
// csrfTokens, when non-nil, holds hidden form inputs harvested from a
// pre-login GET. They are merged into the body per BodyType:
//
//   - form mode: every hidden input is added (forms often want all of
//     them echoed back, not just the CSRF token itself).
//   - json mode: only inputs whose name matches an existing key in the
//     JSON body are injected; other hidden inputs are ignored because
//     the API likely doesn't expect them.
//
// When CSRFField is set, only the input with that exact name is used.
// Manually-supplied Extra / BodyTemplate values take precedence — a
// caller pinning a specific value wins over what the page rendered.
func (r *reauthenticator) buildLoginBody(csrfTokens map[string]string) (string, string) {
	user := r.cfg.Username
	pass := r.cfg.Password

	bodyType := strings.ToLower(strings.TrimSpace(r.cfg.BodyType))
	template := r.cfg.BodyTemplate
	hasTemplate := strings.TrimSpace(template) != ""

	switch bodyType {
	case "json":
		if hasTemplate {
			out := interpolateJSONTemplate(template, user, pass)
			return injectCSRFIntoJSON(out, csrfTokens), "application/json"
		}
		payload := map[string]string{
			r.cfg.UserField: user,
			r.cfg.PassField: pass,
		}
		for k, v := range r.cfg.Extra {
			payload[k] = v
		}
		// JSON mode: only inject hidden fields that match a key the
		// API already expected. Surplus DOM-only fields would just
		// confuse a typed handler.
		for k, v := range csrfTokens {
			if _, ok := payload[k]; ok {
				if _, fixed := r.cfg.Extra[k]; fixed {
					continue
				}
				payload[k] = v
			}
		}
		buf, _ := json.Marshal(payload)
		return string(buf), "application/json"
	default:
		// Form-encoded (default).
		if hasTemplate {
			out := interpolateFormTemplate(template, user, pass)
			return appendCSRFToForm(out, csrfTokens, r.cfg.Extra), "application/x-www-form-urlencoded"
		}
		form := url.Values{}
		form.Set(r.cfg.UserField, user)
		form.Set(r.cfg.PassField, pass)
		// Hidden inputs first so explicit Extra still wins.
		for k, v := range csrfTokens {
			if k == r.cfg.UserField || k == r.cfg.PassField {
				continue
			}
			form.Set(k, v)
		}
		for k, v := range r.cfg.Extra {
			form.Set(k, v)
		}
		return form.Encode(), "application/x-www-form-urlencoded"
	}
}

// appendCSRFToForm splices CSRF/hidden inputs into a raw form-encoded
// body. Keys already present in the template (or pinned via Extra) are
// left alone — the user's explicit value wins over what the page
// rendered.
func appendCSRFToForm(body string, csrfTokens map[string]string, extra map[string]string) string {
	if len(csrfTokens) == 0 {
		return body
	}
	existing, _ := url.ParseQuery(body)
	parts := body
	for k, v := range csrfTokens {
		if _, ok := existing[k]; ok {
			continue
		}
		if _, ok := extra[k]; ok {
			continue
		}
		if parts != "" {
			parts += "&"
		}
		parts += url.QueryEscape(k) + "=" + url.QueryEscape(v)
	}
	return parts
}

// injectCSRFIntoJSON walks the keys present in a JSON body string and
// replaces any whose name matches a CSRF/hidden field. Keys absent
// from the body are skipped — see the JSON-mode rule in buildLoginBody.
func injectCSRFIntoJSON(body string, csrfTokens map[string]string) string {
	if len(csrfTokens) == 0 {
		return body
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(body), &obj); err != nil {
		// Template wasn't a flat JSON object — return it untouched
		// rather than guess at the schema.
		return body
	}
	mutated := false
	for k, v := range csrfTokens {
		if _, ok := obj[k]; !ok {
			continue
		}
		obj[k] = v
		mutated = true
	}
	if !mutated {
		return body
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return body
	}
	return string(out)
}

// fetchCSRFTokens issues a single GET to the login URL and harvests
// every <input type="hidden"> name/value pair from the returned HTML.
// If CSRFField is set, only the input with that name is returned.
//
// Failures (network error, non-2xx status, parse error, no hidden
// fields) all degrade to "no tokens": performLogin will then send the
// login body unaugmented. This is deliberate — a broken pre-fetch must
// not block credential POST.
//
// The response body is bounded to 256 KiB so a hostile / oversized
// login page can't pin memory on every re-auth.
func (r *reauthenticator) fetchCSRFTokens(ctx context.Context) map[string]string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.loginURL.String(), nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	rsp, err := r.client.Do(req)
	if err != nil {
		return nil
	}
	defer rsp.Body.Close()
	if rsp.StatusCode >= 400 {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(rsp.Body, 256<<10))
	if err != nil {
		return nil
	}
	hidden := parseHiddenInputs(body)
	if len(hidden) == 0 {
		return nil
	}
	if name := strings.TrimSpace(r.cfg.CSRFField); name != "" {
		v, ok := hidden[name]
		if !ok {
			return nil
		}
		return map[string]string{name: v}
	}
	return hidden
}

// parseHiddenInputs walks an HTML byte buffer with the streaming
// tokenizer and extracts every <input type="hidden"> name/value pair.
// Last-write wins on duplicate names — matches what the browser would
// submit, since the last name=X in document order is the one in the
// form data.
func parseHiddenInputs(body []byte) map[string]string {
	if len(body) == 0 {
		return nil
	}
	out := map[string]string{}
	z := html.NewTokenizer(strings.NewReader(string(body)))
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		name, hasAttr := z.TagName()
		if !hasAttr || string(name) != "input" {
			continue
		}
		var (
			isHidden bool
			fieldKey string
			fieldVal string
		)
		for {
			k, v, more := z.TagAttr()
			switch strings.ToLower(string(k)) {
			case "type":
				if strings.EqualFold(string(v), "hidden") {
					isHidden = true
				}
			case "name":
				fieldKey = string(v)
			case "value":
				fieldVal = string(v)
			}
			if !more {
				break
			}
		}
		if isHidden && fieldKey != "" {
			out[fieldKey] = fieldVal
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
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
