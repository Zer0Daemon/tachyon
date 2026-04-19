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

type Discovery struct {
	paths []string
}

func NewDiscovery(paths []string) *Discovery {
	merged := make([]string, 0, len(types.GlobalPaths)+len(paths))
	seen := map[string]struct{}{}
	add := func(p string) {
		p = strings.TrimSpace(strings.TrimPrefix(p, "/"))
		if p == "" {
			return
		}
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		merged = append(merged, p)
	}
	for _, p := range types.GlobalPaths {
		add(p)
	}
	for _, p := range paths {
		add(p)
	}
	return &Discovery{paths: merged}
}

func (d *Discovery) ID() string          { return "D-001" }
func (d *Discovery) Name() string        { return "Discovery" }
func (d *Discovery) Description() string { return "Fuzzes for common hidden paths" }

func (d *Discovery) Run(ctx context.Context, client *httpx.Client, ep engine.Endpoint) ([]types.Finding, []engine.Endpoint, error) {
	base, err := url.Parse(ep.URL)
	if err != nil {
		return nil, nil, nil
	}

	var findings []types.Finding
	var discovered []engine.Endpoint

	paths := d.paths
	if len(paths) == 0 {
		paths = types.GlobalPaths
	}
	for _, p := range paths {
		full := base.ResolveReference(&url.URL{Path: "/" + p}).String()
		rsp, err := client.Get(ctx, full)
		if err != nil {
			continue
		}

		if rsp.StatusCode == http.StatusOK ||
			rsp.StatusCode == http.StatusForbidden ||
			rsp.StatusCode == http.StatusUnauthorized ||
			rsp.StatusCode == http.StatusMovedPermanently ||
			rsp.StatusCode == http.StatusFound ||
			rsp.StatusCode == http.StatusTemporaryRedirect ||
			rsp.StatusCode == http.StatusPermanentRedirect {
			findings = append(findings, types.Finding{
				VulnerabilityID: "D-001",
				Severity:        "INFO",
				Description:     fmt.Sprintf("Discovered endpoint: %s (Status: %d)", full, rsp.StatusCode),
				Request:         types.ScanRequest{URL: full, Method: http.MethodGet},
				Verification:    types.Verification{Status: "verified", Confidence: 1.0, Method: "http-status"},
				Evidence: []types.Evidence{{
					URL:        full,
					StatusCode: rsp.StatusCode,
					Notes:      "discovery",
				}},
			})
			discovered = append(discovered, engine.Endpoint{URL: full})
		}
	}

	return findings, discovered, nil
}

