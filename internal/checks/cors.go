// tachyon/internal/checks/cors.go
//
// CR-001 — CORS Misconfiguration.
//
// Detects permissive CORS that lets attacker-controlled origins read
// authenticated responses. Tests, in order:
//
//   1. Reflected arbitrary origin + credentials
//   2. null origin allowed + credentials
//   3. Wildcard ACAO: * + credentials (spec-violating; browsers reject
//      but some gateways emit it and non-browser clients may honour it)
//   4. Suffix-match bypass: https://target.com.tachyon-oob.invalid
//      reflected — endsWith() check without dot boundary
//
// We only flag when ACAC: true or wildcard-with-credentials — a
// reflected origin without credentials has no authenticated data to
// leak.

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

type CORSCheck struct{}

func NewCORSCheck() *CORSCheck { return &CORSCheck{} }

func (c *CORSCheck) ID() string          { return "CR-001" }
func (c *CORSCheck) Name() string        { return "CORS Misconfiguration" }
func (c *CORSCheck) Description() string { return "Detects overly permissive CORS policies" }

const corsCanary = "tachyon-oob.invalid"

type corsProbe struct {
	label  string
	origin string
}

func (c *CORSCheck) Run(ctx context.Context, client *httpx.Client, ep engine.Endpoint) ([]types.Finding, []engine.Endpoint, error) {
	base, err := url.Parse(ep.URL)
	if err != nil {
		return nil, nil, nil
	}

	// Preflight-lite: send GET with forged Origin headers. No real
	// OPTIONS preflight needed — ACAO/ACAC are set on the actual
	// response for simple CORS requests, which is precisely what a
	// browser reads before releasing the response body to JS.
	probes := []corsProbe{
		{"arbitrary-origin", "https://" + corsCanary},
		{"null-origin", "null"},
		{"suffix-bypass", "https://" + strings.TrimPrefix(base.Host, "www.") + "." + corsCanary},
	}

	var findings []types.Finding
	for _, p := range probes {
		if ctx.Err() != nil {
			return findings, nil, nil
		}
		req, err := http.NewRequest(http.MethodGet, ep.URL, nil)
		if err != nil {
			continue
		}
		req.Header.Set("Origin", p.origin)
		rsp, err := client.Do(ctx, req)
		if err != nil || rsp == nil {
			continue
		}

		acao := strings.TrimSpace(rsp.Header.Get("Access-Control-Allow-Origin"))
		acac := strings.EqualFold(strings.TrimSpace(rsp.Header.Get("Access-Control-Allow-Credentials")), "true")
		if acao == "" {
			continue
		}

		// Wildcard with credentials — even if the spec says browsers
		// reject it, this is clear misconfiguration and non-browser
		// clients may honour it.
		if acao == "*" && acac {
			findings = append(findings, c.buildFinding(ep.URL, "wildcard-with-credentials", p.origin, acao, rsp.StatusCode,
				"Access-Control-Allow-Origin: * with credentials — browsers reject but non-browser clients may not"))
			continue
		}

		// Reflected origin + credentials = authenticated data readable
		// by attacker-controlled pages.
		if strings.EqualFold(acao, p.origin) && acac {
			sev := "HIGH"
			label := p.label
			if p.label == "null-origin" {
				// null-origin is weaponisable via sandboxed iframe or
				// data: URI — rates HIGH.
				sev = "HIGH"
			}
			findings = append(findings, c.buildFindingSev(ep.URL, label, p.origin, acao, rsp.StatusCode,
				fmt.Sprintf("Origin reflected with credentials: ACAO=%q ACAC=true", acao), sev))
			continue
		}

		// Reflected without credentials — note as informational only
		// if it's a weird non-origin string echo (some CDNs do this on
		// error paths, it's a signal but not exploitable alone).
		if strings.EqualFold(acao, p.origin) && !acac {
			findings = append(findings, c.buildFindingSev(ep.URL, p.label+"-no-creds", p.origin, acao, rsp.StatusCode,
				"Origin reflected without credentials — no auth data leaks, but indicates weak policy", "LOW"))
		}
	}

	return findings, nil, nil
}

func (c *CORSCheck) buildFinding(url, via, origin, acao string, status int, note string) types.Finding {
	return c.buildFindingSev(url, via, origin, acao, status, note, "HIGH")
}

func (c *CORSCheck) buildFindingSev(url, via, origin, acao string, status int, note, sev string) types.Finding {
	return types.Finding{
		VulnerabilityID: "CR-001",
		Severity:        sev,
		Description:     fmt.Sprintf("CORS misconfiguration at %s (via=%s)", url, via),
		Remediation:     "Validate Origin against an explicit allow-list. Never reflect an arbitrary Origin with Access-Control-Allow-Credentials: true. Never combine ACAO: * with credentials. For endpoints that legitimately serve multiple origins, reflect only after a strict match (with dot-boundary on subdomains to prevent suffix bypass).",
		Request:         types.ScanRequest{URL: url, Method: http.MethodGet, Headers: map[string]string{"Origin": origin}},
		Verification: types.Verification{
			Status:     "verified",
			Confidence: 0.95,
			Method:     "origin-reflection",
		},
		Evidence: []types.Evidence{{
			Step:       "trigger",
			Title:      "Origin reflection probe",
			URL:        url,
			StatusCode: status,
			Snippet:    fmt.Sprintf("sent Origin=%q got ACAO=%q", origin, acao),
			Notes:      note,
		}},
	}
}
