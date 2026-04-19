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

type GitExposure struct{}

func NewGitExposure() *GitExposure { return &GitExposure{} }

func (g *GitExposure) ID() string          { return "G-001" }
func (g *GitExposure) Name() string        { return "Git Exposure Check" }
func (g *GitExposure) Description() string { return "Checks for exposed .git artifacts" }

func (g *GitExposure) Run(ctx context.Context, client *httpx.Client, ep engine.Endpoint) ([]types.Finding, []engine.Endpoint, error) {
	base, err := url.Parse(ep.URL)
	if err != nil {
		return nil, nil, nil
	}

	// Pro-grade verification:
	// 1) require /.git/HEAD reachable
	// 2) require canonical git ref prefix ("ref: refs/")
	// If not matched, we discard to avoid noisy false positives.
	headURL := base.ResolveReference(&url.URL{Path: "/.git/HEAD"}).String()
	rsp, err := client.Get(ctx, headURL)
	if err != nil || rsp.StatusCode != http.StatusOK || len(rsp.Body) == 0 {
		return nil, nil, nil
	}

	headBody := string(rsp.Body)
	if !strings.Contains(headBody, "ref: refs/") {
		return nil, nil, nil
	}

	return []types.Finding{{
		VulnerabilityID: "G-001",
		Severity:        "HIGH",
		Description:     "Verified exposed .git repository metadata at " + headURL,
		Remediation:     "Block access to /.git and ensure repository metadata is never web-accessible.",
		HTTPResponse:    rsp.Body,
		Request:         types.ScanRequest{URL: headURL, Method: http.MethodGet},
		Verification:    types.Verification{Status: "verified", Confidence: 0.98, Method: "git-head-ref-check"},
		Evidence: []types.Evidence{{
			Step:       "aha",
			Title:      "Verified git ref in /.git/HEAD",
			URL:        headURL,
			StatusCode: rsp.StatusCode,
			Snippet:    snippetPrefix(headBody, 120),
			Notes:      "matched ref: refs/",
		}},
	}}, nil, nil
}

func snippetPrefix(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	return s[:max]
}

