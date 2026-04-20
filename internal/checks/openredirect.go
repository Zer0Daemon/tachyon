// tachyon/internal/checks/openredirect.go
//
// R-001 — Open Redirect.
//
// Approach: for each attack parameter that smells redirect-ish
// (url, next, return, redirect, dest, goto, ...), set it to a
// controlled external host and watch for Location headers or meta
// refreshes pointing at that host.
//
// We run detection with `FollowRedirects` off in the httpx client,
// so the server's 3xx Location header is directly visible. For apps
// that redirect via HTML (<meta http-equiv=refresh> or JS
// window.location), we fall back to body inspection.
//
// The canary host is `tachyon-oob.invalid` — a deliberately non-
// resolving TLD under RFC 6761, so the payload cannot be exfiltrated
// even if an operator does a test against a live target. Detection
// is purely passive: we confirm the target WOULD have redirected by
// looking at the Location header or body reference, we never fetch
// the canary URL.

package checks

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/Zer0Daemon/tachyon/internal/engine"
	"github.com/Zer0Daemon/tachyon/internal/httpx"
	"github.com/Zer0Daemon/tachyon/types"
)

type OpenRedirect struct{}

func NewOpenRedirect() *OpenRedirect { return &OpenRedirect{} }

func (o *OpenRedirect) ID() string   { return "R-001" }
func (o *OpenRedirect) Name() string { return "Open Redirect" }
func (o *OpenRedirect) Description() string {
	return "Detects parameter-controlled redirects to external hosts"
}

// The canary must be in a TLD that RFC 6761 reserves for non-resolution.
// `.invalid` is perfect — it will never resolve publicly, so even if
// Tachyon is misconfigured to follow redirects or a target auto-fetches
// the value, no request leaves the test environment.
const redirectCanary = "tachyon-oob.invalid"

// buildRedirectPayloads returns payload strings that represent the
// canary in the many forms servers accept as "URL" input. Coverage
// of common open-redirect bypass patterns:
//   - absolute URL (plain)
//   - scheme-relative (//host/…)
//   - whitespace/control-char prefix bypasses
//   - backslash-confusion (\\host)
//   - @-authority confusion (http://trusted@host/)
//   - trailing-dot FQDN (host./)
func buildRedirectPayloads() []string {
	host := redirectCanary
	return []string{
		"https://" + host + "/",
		"http://" + host + "/",
		"//" + host + "/",
		"///" + host + "/",
		"////" + host + "/",
		"/\\" + host + "/",
		"\\\\" + host + "/",
		"https:\\\\" + host + "/",
		// Whitespace-prefix bypass: some parsers strip leading WS,
		// then treat the result as absolute.
		" https://" + host + "/",
		"\t//" + host + "/",
		// @-authority: many trust "starts with trusted origin" and miss this.
		"https://trusted.example.com@" + host + "/",
		// Path-like canary, for allow-listed-path + unvalidated-host bugs
		"/redirect?url=https://" + host + "/",
	}
}

var redirectPayloads = buildRedirectPayloads()

// redirectParamHints: parameter names commonly used for post-auth or
// post-action redirects. We still try every attack param, but these
// go first to shorten time-to-detect.
func paramSuggestsRedirect(name string) bool {
	lower := strings.ToLower(name)
	for _, hint := range []string{
		"redirect", "redir", "url", "next", "return", "returnto",
		"return_to", "returnurl", "goto", "dest", "destination",
		"rurl", "target", "link", "location", "continue", "callback",
		"back", "backurl", "forward", "to",
	} {
		if lower == hint || strings.Contains(lower, hint) {
			return true
		}
	}
	return false
}

// metaRefreshRE matches a <meta http-equiv="refresh" ... url=…>.
// We don't care about the delay; just the url portion.
var metaRefreshRE = regexp.MustCompile(`(?i)<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]+url\s*=\s*["']?([^"'\s>]+)`)

// jsLocationRE matches window.location = "..." / location.href = "..."
// Conservative on purpose — false positives are worse than false negatives
// in a bug class that's already easy to spot.
var jsLocationRE = regexp.MustCompile(`(?i)(?:window\s*\.\s*)?location(?:\s*\.\s*(?:href|replace\s*\())?\s*=?\s*["']([^"']+)["']`)

func (o *OpenRedirect) Run(ctx context.Context, client *httpx.Client, ep engine.Endpoint) ([]types.Finding, []engine.Endpoint, error) {
	base, err := url.Parse(ep.URL)
	if err != nil {
		return nil, nil, nil
	}

	all := ExtractParams(base)
	params := make([]Param, 0, len(all))
	var trailing []Param
	for _, p := range all {
		if paramSuggestsRedirect(p.Name) {
			params = append(params, p)
		} else {
			trailing = append(trailing, p)
		}
	}
	params = append(params, trailing...)

	for _, p := range params {
		for _, payload := range redirectPayloads {
			if ctx.Err() != nil {
				return nil, nil, nil
			}

			u := *base
			q := u.Query()
			q.Set(p.Name, payload)
			q.Set("_tachyon", randomHex(6))
			u.RawQuery = q.Encode()

			rsp, err := client.Get(ctx, u.String())
			if err != nil || rsp == nil {
				continue
			}

			if where, how := detectRedirectToCanary(rsp); where != "" {
				return []types.Finding{o.buildFinding(ep.URL, u.String(), p.Name, payload, where, how, rsp)}, nil, nil
			}
		}
	}
	return nil, nil, nil
}

// detectRedirectToCanary returns the observed target string and the
// detection method ("location", "meta", "js") if the response points
// to the canary host. Returns ("", "") if no redirect to canary was
// observed.
func detectRedirectToCanary(rsp *httpx.Response) (string, string) {
	if rsp == nil {
		return "", ""
	}

	// 1. Location header on 3xx (or any status — some apps set Location
	//    on 200, which is still exploitable if any upstream honours it).
	if loc := rsp.Header.Get("Location"); loc != "" {
		if strings.Contains(strings.ToLower(loc), redirectCanary) {
			return loc, "location"
		}
	}
	// 2. Refresh header (RFC 7231 non-standard but widely honoured).
	if ref := rsp.Header.Get("Refresh"); ref != "" {
		if strings.Contains(strings.ToLower(ref), redirectCanary) {
			return ref, "refresh-header"
		}
	}

	body := string(rsp.Body)

	// 3. <meta http-equiv="refresh" ...>
	if m := metaRefreshRE.FindStringSubmatch(body); len(m) > 1 {
		if strings.Contains(strings.ToLower(m[1]), redirectCanary) {
			return m[1], "meta-refresh"
		}
	}

	// 4. JS location assignment. Matches multiple occurrences — any hit wins.
	for _, m := range jsLocationRE.FindAllStringSubmatch(body, -1) {
		if len(m) > 1 && strings.Contains(strings.ToLower(m[1]), redirectCanary) {
			return m[1], "js-location"
		}
	}
	return "", ""
}

func (o *OpenRedirect) buildFinding(
	epURL, injURL, param, payload, observed, how string,
	rsp *httpx.Response,
) types.Finding {
	conf := 0.95
	sev := "MEDIUM"
	// Header-driven redirects are worth a higher severity than DOM-only
	// ones — they execute before any browser-side defence can intervene.
	if how == "location" || how == "refresh-header" {
		sev = "HIGH"
		conf = 0.97
	}
	return types.Finding{
		VulnerabilityID: "R-001",
		Severity:        sev,
		Description:     fmt.Sprintf("Open redirect at %s (param=%s, via=%s)", epURL, param, how),
		Remediation:     "Validate redirect targets against an allow-list of paths or hosts; reject absolute URLs and scheme-relative URLs.",
		Request:         types.ScanRequest{URL: injURL, Method: "GET"},
		Verification: types.Verification{
			Status:     "verified",
			Confidence: conf,
			Method:     "canary-" + how,
		},
		Evidence: []types.Evidence{{
			Step:       "trigger",
			Title:      "Redirect to canary",
			URL:        injURL,
			StatusCode: rsp.StatusCode,
			Snippet:    observed,
			Notes:      fmt.Sprintf("param=%s payload=%q method=%s", param, payload, how),
		}},
	}
}
