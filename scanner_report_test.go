package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/Zer0Daemon/tachyon/types"
)

// makeFinding is a tiny helper that keeps the report-level tests
// readable. Severity defaults to HIGH; an empty VulnID yields
// "X-001" so the findings show up in the actionable section.
func makeFinding(id, sev, url string) types.Finding {
	if id == "" {
		id = "X-001"
	}
	if sev == "" {
		sev = "HIGH"
	}
	return types.Finding{
		VulnerabilityID: id,
		Severity:        sev,
		Description:     id + " at " + url,
		Request:         types.ScanRequest{URL: url, Method: "GET"},
		Verification: types.Verification{
			Status:     "verified",
			Confidence: 0.9,
			Method:     "unit-test",
		},
	}
}

func TestTextReport_GroupsFindingsBySeverity(t *testing.T) {
	results := types.Results{
		ScanTarget: "http://example.com",
		RunDate:    "Mon, 01 Jan 2026 12:00:00 UTC",
		Findings: []types.Finding{
			makeFinding("S-001", "CRITICAL", "http://example.com/login"),
			makeFinding("R-001", "MEDIUM", "http://example.com/r"),
			makeFinding("X-001", "HIGH", "http://example.com/a"),
			makeFinding("I-001", "LOW", "http://example.com/i"),
		},
	}
	var buf bytes.Buffer
	printTextReport(&buf, results)
	out := buf.String()

	idxCritical := strings.Index(out, "CRITICAL")
	idxHigh := strings.Index(out, "HIGH")
	idxMedium := strings.Index(out, "MEDIUM")
	idxLow := strings.Index(out, "LOW")
	if idxCritical < 0 || idxHigh < 0 || idxMedium < 0 || idxLow < 0 {
		t.Fatalf("severity headings missing: critical=%d high=%d medium=%d low=%d", idxCritical, idxHigh, idxMedium, idxLow)
	}
	// Only require the order where both headings exist — the
	// FINDINGS SUMMARY line appears before the per-severity
	// section, so we compare offsets inside the FINDINGS block.
	findingsStart := strings.Index(out, "\n  FINDINGS\n")
	if findingsStart < 0 {
		findingsStart = strings.Index(out, "FINDINGS\n")
	}
	if findingsStart < 0 {
		t.Fatalf("FINDINGS section not found in:\n%s", out)
	}
	section := out[findingsStart:]
	cIdx := strings.Index(section, "CRITICAL")
	hIdx := strings.Index(section, "HIGH")
	mIdx := strings.Index(section, "MEDIUM")
	lIdx := strings.Index(section, "LOW")
	if !(cIdx < hIdx && hIdx < mIdx && mIdx < lIdx) {
		t.Fatalf("severity order wrong: C=%d H=%d M=%d L=%d", cIdx, hIdx, mIdx, lIdx)
	}
}

func TestTextReport_CollapsesDuplicateVulnsAsInstances(t *testing.T) {
	// Three S-001 findings with different URLs must render as ONE
	// group with an "3 instances" badge, not three separate blocks.
	results := types.Results{
		ScanTarget: "http://example.com",
		Findings: []types.Finding{
			makeFinding("S-001", "HIGH", "http://example.com/a"),
			makeFinding("S-001", "HIGH", "http://example.com/b"),
			makeFinding("S-001", "HIGH", "http://example.com/c"),
		},
	}
	var buf bytes.Buffer
	printTextReport(&buf, results)
	out := buf.String()

	if strings.Count(out, "S-001") < 1 {
		t.Fatalf("S-001 not rendered: %s", out)
	}
	if !strings.Contains(out, "3 instances") {
		t.Fatalf("expected '3 instances' badge, got:\n%s", out)
	}
}

func TestTextReport_ScanSummarySection(t *testing.T) {
	results := types.Results{
		ScanTarget: "http://example.com",
		Stats: &types.ScanStats{
			Profile:         "aggressive",
			Duration:        2*time.Minute + 15*time.Second,
			Requests:        1523,
			EndpointsPhase1: 42,
			EndpointsPhase2: 30,
			ChainTargets:    7,
			ChainMaxDepth:   2,
			Features:        []string{"chain", "headless"},
			AuthLabel:       "login+bearer",
		},
	}
	var buf bytes.Buffer
	printTextReport(&buf, results)
	out := buf.String()

	if !strings.Contains(out, "SCAN SUMMARY") {
		t.Fatalf("SCAN SUMMARY heading missing:\n%s", out)
	}
	for _, want := range []string{"aggressive", "2m 15s", "1523", "42 discovered", "30 scanned", "+7 target", "depth 2", "chain · headless", "login+bearer"} {
		if !strings.Contains(out, want) {
			t.Fatalf("SCAN SUMMARY missing %q:\n%s", want, out)
		}
	}
}

func TestTextReport_ChainOriginBadge(t *testing.T) {
	f := makeFinding("X-001", "HIGH", "http://example.com/target")
	f.ChainOrigin = &types.ChainOrigin{
		Source:    "ssrf-chain",
		ParentID:  "S-003",
		ParentURL: "http://example.com/parent",
		Depth:     1,
	}
	results := types.Results{
		ScanTarget: "http://example.com",
		Findings:   []types.Finding{f},
	}
	var buf bytes.Buffer
	printTextReport(&buf, results)
	out := buf.String()

	for _, want := range []string{"source=ssrf-chain", "depth=1", "parent=S-003"} {
		if !strings.Contains(out, want) {
			t.Fatalf("chain origin missing %q:\n%s", want, out)
		}
	}
}

func TestGroupTopSeverity_PicksHighest(t *testing.T) {
	items := []types.Finding{
		{Severity: "LOW"},
		{Severity: "HIGH"},
		{Severity: "MEDIUM"},
	}
	if got := groupTopSeverity(items); got != "HIGH" {
		t.Fatalf("expected HIGH, got %q", got)
	}
}

func TestFormatScanDuration(t *testing.T) {
	cases := []struct {
		in   time.Duration
		want string
	}{
		{500 * time.Millisecond, "<1s"},
		{7 * time.Second, "7s"},
		{90 * time.Second, "1m 30s"},
		{2*time.Hour + 5*time.Minute, "2h 5m"},
	}
	for _, c := range cases {
		if got := formatScanDuration(c.in); got != c.want {
			t.Fatalf("formatScanDuration(%s) = %q, want %q", c.in, got, c.want)
		}
	}
}
