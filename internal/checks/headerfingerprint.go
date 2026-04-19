package checks

import (
	"context"
	"net/http"

	"github.com/Zer0Daemon/tachyon/internal/engine"
	"github.com/Zer0Daemon/tachyon/internal/httpx"
	"github.com/Zer0Daemon/tachyon/types"
)

type HeaderFingerprint struct{}

func NewHeaderFingerprint() *HeaderFingerprint { return &HeaderFingerprint{} }

func (h *HeaderFingerprint) ID() string          { return "H-000" }
func (h *HeaderFingerprint) Name() string        { return "Header Fingerprint" }
func (h *HeaderFingerprint) Description() string { return "Checks for exposed server/application headers" }

func (h *HeaderFingerprint) Run(ctx context.Context, client *httpx.Client, ep engine.Endpoint) ([]types.Finding, []engine.Endpoint, error) {
	rsp, err := client.Get(ctx, ep.URL)
	if err != nil {
		return nil, nil, nil
	}

	var findings []types.Finding

	if serverHeader := rsp.Header.Get("Server"); serverHeader != "" {
		findings = append(findings, types.Finding{
			VulnerabilityID: "H-001",
			Severity:        "LOW",
			Description:     "Exposed Server header with version information",
			Remediation:     "Remove or obfuscate Server header in web server configuration",
			Request:         types.ScanRequest{URL: ep.URL, Method: http.MethodGet},
			Evidence: []types.Evidence{{
				Step:       "base",
				Title:      "Server fingerprint",
				URL:        ep.URL,
				StatusCode: rsp.StatusCode,
				Notes:      "server_header=" + serverHeader,
				Snippet:    serverHeader,
			}},
		})
	}
	if xPoweredBy := rsp.Header.Get("X-Powered-By"); xPoweredBy != "" {
		findings = append(findings, types.Finding{
			VulnerabilityID: "H-002",
			Severity:        "LOW",
			Description:     "Exposed X-Powered-By header revealing CMS or framework version",
			Remediation:     "Remove or customize X-Powered-By header in web server configuration",
			Request:         types.ScanRequest{URL: ep.URL, Method: http.MethodGet},
			Evidence: []types.Evidence{{
				Step:       "base",
				Title:      "Framework fingerprint",
				URL:        ep.URL,
				StatusCode: rsp.StatusCode,
				Notes:      "x_powered_by=" + xPoweredBy,
				Snippet:    xPoweredBy,
			}},
		})
	}

	return findings, nil, nil
}

