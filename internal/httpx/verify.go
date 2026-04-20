package httpx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// AuthStatus is the outcome of a single authenticated probe against a
// protected URL. OK=true means the server accepted the cookies/tokens
// the client was configured with; Reason is a one-line summary safe
// to hand to log.Printf.
type AuthStatus struct {
	OK     bool
	URL    string
	Status int
	Reason string
}

// VerifyAuth issues one GET against targetURL using the client's cookie
// jar and default headers, then classifies the response. The probe
// intentionally does not follow redirects — a scan configured with
// FollowRedirects=true would otherwise see the 200 OK of the login
// page itself instead of the preceding 302, producing a false
// positive. Redirects discovered by the probe are inspected via the
// Location header against the known login URL (or a generic hint list
// when only cookie/bearer auth is configured).
//
// VerifyAuth does not trigger the client's reactive re-auth path: the
// point is to observe the server's real reply to the current session,
// not to paper over a bad one with a silent re-login.
func (c *Client) VerifyAuth(ctx context.Context, targetURL string) (AuthStatus, error) {
	if strings.TrimSpace(targetURL) == "" {
		return AuthStatus{}, errors.New("httpx: empty target URL")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	probe := &http.Client{
		Transport: c.httpClient.Transport,
		Jar:       c.httpClient.Jar,
		Timeout:   c.httpClient.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return AuthStatus{URL: targetURL}, err
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", c.userAgent)
	}
	for k, v := range c.headers {
		if req.Header.Get(k) == "" {
			req.Header.Set(k, v)
		}
	}
	if host := req.Header.Get("Host"); host != "" {
		req.Host = host
	}

	rsp, err := probe.Do(req)
	if err != nil {
		return AuthStatus{URL: targetURL, Reason: err.Error()}, err
	}
	defer rsp.Body.Close()
	_, _ = io.Copy(io.Discard, rsp.Body)

	return c.classifyAuth(targetURL, rsp.StatusCode, rsp.Header), nil
}

func (c *Client) classifyAuth(target string, status int, h http.Header) AuthStatus {
	out := AuthStatus{URL: target, Status: status}
	switch {
	case status >= 200 && status < 300:
		out.OK = true
		out.Reason = fmt.Sprintf("HTTP %d", status)
	case status == http.StatusUnauthorized:
		out.Reason = "HTTP 401 Unauthorized"
	case status == http.StatusForbidden:
		out.Reason = "HTTP 403 Forbidden"
	case status >= 300 && status < 400:
		loc := h.Get("Location")
		if c.isLoginLocation(loc) {
			out.Reason = fmt.Sprintf("HTTP %d -> %s (login page)", status, loc)
		} else {
			// Non-login 3xx (e.g. / -> /dashboard) is fine: the session
			// was accepted, the server just wants us elsewhere.
			out.OK = true
			if loc != "" {
				out.Reason = fmt.Sprintf("HTTP %d -> %s", status, loc)
			} else {
				out.Reason = fmt.Sprintf("HTTP %d", status)
			}
		}
	default:
		out.Reason = fmt.Sprintf("HTTP %d", status)
	}
	return out
}

// isLoginLocation reports whether loc points at what looks like a
// login/sign-in page. When the client has a configured LoginConfig we
// use its exact path (the strongest signal). Otherwise we fall back
// to a conservative hint list so cookie- and bearer-only callers still
// get a useful verdict.
func (c *Client) isLoginLocation(loc string) bool {
	loc = strings.TrimSpace(loc)
	if loc == "" {
		return false
	}
	u, err := url.Parse(loc)
	if err != nil {
		return false
	}
	path := strings.ToLower(strings.TrimSpace(u.Path))
	if path == "" {
		return false
	}
	if c.reauth != nil && c.reauth.loginURL != nil {
		if want := strings.ToLower(strings.TrimSpace(c.reauth.loginURL.Path)); want != "" {
			return strings.Contains(path, want)
		}
	}
	for _, hint := range []string{"/login", "/signin", "/sign-in", "/logon", "/auth", "/sso", "/session"} {
		if strings.Contains(path, hint) {
			return true
		}
	}
	return false
}
