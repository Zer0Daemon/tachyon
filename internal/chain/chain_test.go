package chain

import (
	"strings"
	"testing"

	"github.com/Zer0Daemon/tachyon/types"
)

func ssrfFindingWithURLs(urls ...string) types.Finding {
	return types.Finding{
		VulnerabilityID: "S-003",
		Severity:        "HIGH",
		Request:         types.ScanRequest{URL: "http://target.example.com/fetch?u=x"},
		Evidence: []types.Evidence{{
			Step:    "trigger",
			Snippet: "backend returned: " + strings.Join(urls, " | "),
		}},
	}
}

func TestEngine_IngestEnqueuesAllowedURLs(t *testing.T) {
	e := New(Options{
		ScopeAllowed: func(string) bool { return true },
	})
	added := e.Ingest(ssrfFindingWithURLs("http://internal.example.com/admin"), 0)
	if added != 1 {
		t.Fatalf("expected 1 enqueue, got %d", added)
	}
	got := e.Drain(0)
	if len(got) != 1 {
		t.Fatalf("drain: got %d targets", len(got))
	}
	if got[0].Origin.Source != "ssrf-chain" {
		t.Fatalf("origin.Source = %q", got[0].Origin.Source)
	}
	if got[0].Origin.ParentID != "S-003" {
		t.Fatalf("origin.ParentID = %q", got[0].Origin.ParentID)
	}
	if got[0].Origin.Depth != 1 {
		t.Fatalf("origin.Depth = %d, want 1", got[0].Origin.Depth)
	}
}

func TestEngine_ScopeFilterDropsOutOfScope(t *testing.T) {
	e := New(Options{
		ScopeAllowed: func(u string) bool { return strings.Contains(u, "example.com") },
	})
	added := e.Ingest(ssrfFindingWithURLs(
		"http://internal.example.com/admin",
		"http://attacker.evil/payload",
	), 0)
	if added != 1 {
		t.Fatalf("scope filter should have dropped attacker.evil; added=%d", added)
	}
	got := e.Drain(0)
	if len(got) != 1 || !strings.Contains(got[0].URL, "example.com") {
		t.Fatalf("unexpected drain: %+v", got)
	}
}

func TestEngine_DedupesAcrossIngestions(t *testing.T) {
	e := New(Options{ScopeAllowed: func(string) bool { return true }})
	_ = e.Ingest(ssrfFindingWithURLs("http://one.example.com/a"), 0)
	// Second finding repeats the same URL — shouldn't enqueue again.
	f := ssrfFindingWithURLs("http://one.example.com/a")
	f.Request.URL = "http://target.example.com/fetch?u=y" // different fingerprint
	added := e.Ingest(f, 0)
	if added != 0 {
		t.Fatalf("expected dedup to drop repeat target, added=%d", added)
	}
}

func TestEngine_DepthCapStopsIngest(t *testing.T) {
	e := New(Options{
		MaxDepth:     2,
		ScopeAllowed: func(string) bool { return true },
	})
	// depth == MaxDepth → no-op.
	n := e.Ingest(ssrfFindingWithURLs("http://x.example.com/"), 2)
	if n != 0 {
		t.Fatalf("expected depth-cap to reject ingest, got %d", n)
	}
	// depth < MaxDepth → accepted.
	n = e.Ingest(ssrfFindingWithURLs("http://x.example.com/"), 1)
	if n != 1 {
		t.Fatalf("expected depth<MaxDepth to accept ingest, got %d", n)
	}
}

func TestEngine_BudgetCapsDrain(t *testing.T) {
	e := New(Options{
		Budget:       2,
		ScopeAllowed: func(string) bool { return true },
	})
	_ = e.Ingest(ssrfFindingWithURLs(
		"http://a.example.com/", "http://b.example.com/", "http://c.example.com/", "http://d.example.com/",
	), 0)
	got := e.Drain(0)
	if len(got) != 2 {
		t.Fatalf("Drain should respect budget=2, got %d", len(got))
	}
	if more := e.Drain(0); len(more) != 0 {
		t.Fatalf("second Drain should return 0 (budget exhausted), got %d", len(more))
	}
}

func TestEngine_IgnoresUnknownFindingFamilies(t *testing.T) {
	e := New(Options{ScopeAllowed: func(string) bool { return true }})
	// SQL-injection finding contains URLs but isn't a chain source.
	n := e.Ingest(types.Finding{
		VulnerabilityID: "S-001",
		Request:         types.ScanRequest{URL: "http://target/a"},
		Evidence:        []types.Evidence{{Snippet: "http://internal.example.com/other"}},
	}, 0)
	if n != 0 {
		t.Fatalf("SQLi should not be a chain source, got %d", n)
	}
}

func TestExtractSSRFTargets_DropsProbeHosts(t *testing.T) {
	f := types.Finding{
		VulnerabilityID: "S-003",
		Request:         types.ScanRequest{URL: "http://target/fetch"},
		Evidence: []types.Evidence{{
			Snippet: "tried http://127.0.0.1/ and http://169.254.169.254/ and http://internal/",
		}},
	}
	_, got := extractTargets(f)
	for _, u := range got {
		if strings.Contains(u, "127.0.0.1") || strings.Contains(u, "169.254.169.254") {
			t.Fatalf("probe host should be filtered out, got %q", u)
		}
	}
	foundInternal := false
	for _, u := range got {
		if strings.Contains(u, "internal") {
			foundInternal = true
		}
	}
	if !foundInternal {
		t.Fatalf("expected internal URL to pass, got %v", got)
	}
}

func TestExtractRedirectTargets_ExcludesRequestURL(t *testing.T) {
	f := types.Finding{
		VulnerabilityID: "R-001",
		Request:         types.ScanRequest{URL: "http://target/redirect?to=x"},
		Evidence: []types.Evidence{{
			Snippet: "Location: http://target/other/page",
		}},
	}
	source, got := extractTargets(f)
	if source != "redirect-chain" {
		t.Fatalf("source = %q", source)
	}
	for _, u := range got {
		if u == f.Request.URL {
			t.Fatalf("extract should skip the request URL itself: %v", got)
		}
	}
	if len(got) != 1 || !strings.Contains(got[0], "/other/page") {
		t.Fatalf("unexpected targets: %v", got)
	}
}

func TestExtractTraversalTargets_PullsURLsFromDisclosure(t *testing.T) {
	f := types.Finding{
		VulnerabilityID: "T-001",
		Request:         types.ScanRequest{URL: "http://target/f?name=../../etc/app.conf"},
		HTTPResponse: []byte(`
database_url = http://db.internal.example.com:5432/app
callback_url = https://hook.internal.example.com/webhook
`),
	}
	source, got := extractTargets(f)
	if source != "traversal-chain" {
		t.Fatalf("source = %q", source)
	}
	if len(got) < 2 {
		t.Fatalf("expected at least 2 URLs, got %v", got)
	}
}

func TestNormalizeURL_RejectsNonHTTP(t *testing.T) {
	cases := []string{
		"javascript:alert(1)",
		"file:///etc/passwd",
		"ftp://example.com/",
		"mailto:root@example.com",
		"",
		"not-a-url",
	}
	for _, c := range cases {
		if got := normalizeURL(c); got != "" {
			t.Fatalf("normalizeURL(%q) should reject, got %q", c, got)
		}
	}
}

func TestTagFinding_IsIdempotent(t *testing.T) {
	f := types.Finding{}
	origin1 := types.ChainOrigin{Source: "ssrf-chain", Depth: 1}
	origin2 := types.ChainOrigin{Source: "redirect-chain", Depth: 2}
	TagFinding(&f, origin1)
	TagFinding(&f, origin2) // should not clobber
	if f.ChainOrigin == nil || f.ChainOrigin.Source != "ssrf-chain" {
		t.Fatalf("TagFinding should preserve the first attribution, got %+v", f.ChainOrigin)
	}
}

func TestFindURLsInText_StripsTrailingPunctuation(t *testing.T) {
	text := "see http://example.com/api, then http://other.example.com/docs."
	got := findURLsInText(text)
	for _, u := range got {
		if strings.HasSuffix(u, ".") || strings.HasSuffix(u, ",") {
			t.Fatalf("trailing punctuation not stripped: %q", u)
		}
	}
}
