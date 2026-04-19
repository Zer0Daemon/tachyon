// tachyon/internal/checks/cookieflags.go
//
// K-001 — Cookie Security Flags.
//
// Parses every Set-Cookie header on the base response and flags:
//
//   - Missing Secure   (only on HTTPS targets; meaningless on plain HTTP)
//   - Missing HttpOnly (JavaScript can read the cookie)
//   - Missing or weak SameSite (None without Secure, or unset on modern
//     browsers defaults to Lax but older ones to None — still a signal)
//
// Severity scales with the cookie's name. Session-bearing names
// (session, sessid, jsessionid, auth, token, sid, phpsessid) rate
// HIGH for HttpOnly misses. Everything else is MEDIUM/LOW.

package checks

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/Zer0Daemon/tachyon/internal/engine"
	"github.com/Zer0Daemon/tachyon/internal/httpx"
	"github.com/Zer0Daemon/tachyon/types"
)

type CookieFlags struct{}

func NewCookieFlags() *CookieFlags { return &CookieFlags{} }

func (c *CookieFlags) ID() string          { return "K-001" }
func (c *CookieFlags) Name() string        { return "Cookie Security Flags" }
func (c *CookieFlags) Description() string { return "Audits Set-Cookie for Secure, HttpOnly, SameSite" }

var sessionCookieHints = []string{
	"session", "sessid", "sess_id", "jsessionid", "phpsessid",
	"asp.net_sessionid", "auth", "token", "jwt", "sid", "csrf",
}

func isSessionCookie(name string) bool {
	lower := strings.ToLower(name)
	for _, h := range sessionCookieHints {
		if strings.Contains(lower, h) {
			return true
		}
	}
	return false
}

func (c *CookieFlags) Run(ctx context.Context, client *httpx.Client, ep engine.Endpoint) ([]types.Finding, []engine.Endpoint, error) {
	u, err := url.Parse(ep.URL)
	if err != nil {
		return nil, nil, nil
	}
	rsp, err := client.Get(ctx, ep.URL)
	if err != nil || rsp == nil {
		return nil, nil, nil
	}

	// net/http parses Set-Cookie into *http.Response but we only have
	// the header map. Re-parse via a synthetic response.
	synth := &http.Response{Header: rsp.Header}
	cookies := synth.Cookies()
	if len(cookies) == 0 {
		return nil, nil, nil
	}

	isHTTPS := strings.EqualFold(u.Scheme, "https")

	var findings []types.Finding
	for _, ck := range cookies {
		var issues []string
		session := isSessionCookie(ck.Name)

		if isHTTPS && !ck.Secure {
			issues = append(issues, "missing Secure (transmitted over plain HTTP if available)")
		}
		if !ck.HttpOnly {
			issues = append(issues, "missing HttpOnly (readable by JavaScript)")
		}
		switch ck.SameSite {
		case http.SameSiteNoneMode:
			if !ck.Secure {
				issues = append(issues, "SameSite=None without Secure (browsers reject)")
			}
		case 0:
			// Not set at all. Modern browsers default to Lax, older ones
			// to None. Still worth surfacing for session-bearing cookies.
			if session {
				issues = append(issues, "SameSite not set (older clients treat as None)")
			}
		}
		if len(issues) == 0 {
			continue
		}

		sev := "LOW"
		if session {
			sev = "MEDIUM"
			for _, iss := range issues {
				if strings.Contains(iss, "HttpOnly") {
					sev = "HIGH"
					break
				}
			}
		}

		findings = append(findings, types.Finding{
			VulnerabilityID: "K-001",
			Severity:        sev,
			Description:     fmt.Sprintf("Cookie %q at %s: %s", ck.Name, ep.URL, strings.Join(issues, "; ")),
			Remediation:     "Set Secure (HTTPS-only), HttpOnly (no JS access), and SameSite=Lax or Strict on session-bearing cookies. Use SameSite=None only in combination with Secure, and only for cross-site contexts that actually need it.",
			Request:         types.ScanRequest{URL: ep.URL, Method: http.MethodGet},
			Verification: types.Verification{
				Status:     "verified",
				Confidence: 1.0,
				Method:     "set-cookie-parse",
			},
			Evidence: []types.Evidence{{
				Step:       "trigger",
				Title:      "Set-Cookie audit",
				URL:        ep.URL,
				StatusCode: rsp.StatusCode,
				Snippet:    ck.Raw,
				Notes:      fmt.Sprintf("cookie=%s session=%t issues=%s", ck.Name, session, strings.Join(issues, " | ")),
			}},
		})
	}
	return findings, nil, nil
}
