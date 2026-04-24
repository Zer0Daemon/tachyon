// H-001 — Security header analysis.
//
// Passive misconfiguration check: inspects response headers already
// fetched for the base URL and emits one finding per missing or
// weak header. No extra requests; no payload injection. Runs once
// per host because it is registered alongside the other host-level
// checks in Phase 1B (see scanner.go: hostChecks).
//
// Severity mapping follows the OWASP baseline:
//
//   HIGH   Missing Content-Security-Policy
//          Missing Strict-Transport-Security (only on HTTPS targets)
//   MEDIUM Missing X-Frame-Options
//          Missing X-Content-Type-Options
//          Missing Referrer-Policy
//   LOW    Server header present (version disclosure)
//          X-Powered-By header present (framework disclosure)
//
// Replaces the previous HeaderFingerprint (H-000) check, which only
// emitted the two LOW disclosures. IDs shift from H-001/H-002 to a
// single H-001 stream; per-finding severity distinguishes HIGH / MEDIUM
// / LOW so the report groups them cleanly.

package checks

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/Zer0Daemon/tachyon/internal/engine"
	"github.com/Zer0Daemon/tachyon/internal/httpx"
	"github.com/Zer0Daemon/tachyon/types"
)

type SecurityHeaders struct{}

func NewSecurityHeaders() *SecurityHeaders { return &SecurityHeaders{} }

func (s *SecurityHeaders) ID() string          { return "H-001" }
func (s *SecurityHeaders) Name() string        { return "Security Headers" }
func (s *SecurityHeaders) Description() string { return "Passive check for missing or weak HTTP security headers" }

// headerCheck describes one header-level rule. Kept as data so the
// rule set can be extended without touching the Run loop.
type headerCheck struct {
	name        string
	severity    string
	mode        headerMode
	description string
	remediation string
	httpsOnly   bool
}

type headerMode int

const (
	// modeMissing — finding fires when the header is ABSENT.
	modeMissing headerMode = iota
	// modePresent — finding fires when the header is PRESENT
	// (disclosure cases like Server / X-Powered-By).
	modePresent
)

var headerRules = []headerCheck{
	{
		name:        "Content-Security-Policy",
		severity:    "HIGH",
		mode:        modeMissing,
		description: "Missing Content-Security-Policy header. CSP is the primary layered defence against reflected and stored XSS.",
		remediation: "Set Content-Security-Policy on all HTML responses. Start with default-src 'self' and relax per-directive as needed.",
	},
	{
		name:        "Strict-Transport-Security",
		severity:    "HIGH",
		mode:        modeMissing,
		httpsOnly:   true,
		description: "Missing Strict-Transport-Security header on an HTTPS endpoint. HSTS prevents SSL-stripping and cookie-theft downgrades.",
		remediation: "Set Strict-Transport-Security: max-age=31536000; includeSubDomains on HTTPS responses.",
	},
	{
		name:        "X-Frame-Options",
		severity:    "MEDIUM",
		mode:        modeMissing,
		description: "Missing X-Frame-Options header. Clickjacking mitigation not enforced (legacy browsers, email clients).",
		remediation: "Set X-Frame-Options: DENY or SAMEORIGIN, or use the CSP frame-ancestors directive.",
	},
	{
		name:        "X-Content-Type-Options",
		severity:    "MEDIUM",
		mode:        modeMissing,
		description: "Missing X-Content-Type-Options header. MIME sniffing can upgrade text/plain responses into executable content.",
		remediation: "Set X-Content-Type-Options: nosniff on all responses.",
	},
	{
		name:        "Referrer-Policy",
		severity:    "MEDIUM",
		mode:        modeMissing,
		description: "Missing Referrer-Policy header. Cross-origin requests may leak full URL (and thus tokens/IDs) via the Referer header.",
		remediation: "Set Referrer-Policy: no-referrer-when-downgrade or strict-origin-when-cross-origin.",
	},
	{
		name:        "Server",
		severity:    "LOW",
		mode:        modePresent,
		description: "Server header present — discloses web server software and version to unauthenticated clients.",
		remediation: "Remove or obscure the Server header (e.g. nginx server_tokens off; Apache ServerTokens Prod).",
	},
	{
		name:        "X-Powered-By",
		severity:    "LOW",
		mode:        modePresent,
		description: "X-Powered-By header present — discloses application framework and version to unauthenticated clients.",
		remediation: "Remove or suppress X-Powered-By at the application server or reverse proxy layer.",
	},
}

func (s *SecurityHeaders) Run(ctx context.Context, client *httpx.Client, ep engine.Endpoint) ([]types.Finding, []engine.Endpoint, error) {
	rsp, err := client.Get(ctx, ep.URL)
	if err != nil || rsp == nil {
		return nil, nil, nil
	}
	isHTTPS := false
	if u, err := url.Parse(ep.URL); err == nil && u != nil {
		isHTTPS = strings.EqualFold(u.Scheme, "https")
	}

	var findings []types.Finding
	for _, r := range headerRules {
		if r.httpsOnly && !isHTTPS {
			continue
		}
		val := strings.TrimSpace(rsp.Header.Get(r.name))
		switch r.mode {
		case modeMissing:
			if val != "" {
				continue
			}
			findings = append(findings, buildHeaderFinding(ep.URL, rsp.StatusCode, r, ""))
		case modePresent:
			if val == "" {
				continue
			}
			findings = append(findings, buildHeaderFinding(ep.URL, rsp.StatusCode, r, val))
		}
	}
	return findings, nil, nil
}

func buildHeaderFinding(epURL string, status int, r headerCheck, observed string) types.Finding {
	notes := "header=" + r.name + " severity=" + r.severity
	if r.mode == modePresent {
		notes += " observed=" + observed
	} else {
		notes += " observed=(absent)"
	}
	snippet := ""
	if r.mode == modePresent {
		snippet = r.name + ": " + observed
	}
	label := "Security Header Missing"
	if r.mode == modePresent {
		label = "Information Disclosure"
	}
	return types.Finding{
		VulnerabilityID: "H-001",
		Severity:        r.severity,
		Description:     r.description,
		Remediation:     r.remediation,
		Request:         types.ScanRequest{URL: epURL, Method: http.MethodGet},
		Verification:    types.Verification{Status: "verified", Confidence: 1.0, Method: "header-inspection"},
		Evidence: []types.Evidence{{
			Step:       "headers",
			Title:      label,
			URL:        epURL,
			StatusCode: status,
			Notes:      notes,
			Snippet:    snippet,
		}},
	}
}
