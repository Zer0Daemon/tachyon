package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Zer0Daemon/tachyon/internal/checks"
	"github.com/Zer0Daemon/tachyon/internal/config"
	"github.com/Zer0Daemon/tachyon/internal/engine"
	"github.com/Zer0Daemon/tachyon/internal/httpx"
	"github.com/Zer0Daemon/tachyon/internal/mutate"
	"github.com/Zer0Daemon/tachyon/types"
)

// TestCollectMutationForms_OnlyPOST verifies the scanner-side helper
// drops GET forms (which are URL-shaped already) and de-duplicates on
// (action, sorted-fields) so two pages with the same login form
// produce one mutate.Form entry.
func TestCollectMutationForms_OnlyPOST(t *testing.T) {
	c := &checks.CrawlSeeds{
		MinedForms: []checks.ExtractedForm{
			{Action: "http://t.test/login", Method: "post", Fields: []string{"u", "p"}},
			{Action: "http://t.test/login", Method: "POST", Fields: []string{"p", "u"}}, // dup shape
			{Action: "http://t.test/search", Method: "get", Fields: []string{"q"}},      // GET → drop
			{Action: "http://t.test/contact", Method: "post", Fields: []string{}},       // empty → drop
		},
	}
	got := collectMutationForms(c, nil)
	if len(got) != 1 {
		t.Fatalf("expected 1 form (POST login, deduped), got %d: %+v", len(got), got)
	}
	if got[0].Action != "http://t.test/login" || got[0].Method != "POST" {
		t.Fatalf("unexpected form: %+v", got[0])
	}
}

func TestCollectMutationForms_ScopeFilter(t *testing.T) {
	c := &checks.CrawlSeeds{
		MinedForms: []checks.ExtractedForm{
			{Action: "http://blocked.test/x", Method: "post", Fields: []string{"q"}},
			{Action: "http://allowed.test/y", Method: "post", Fields: []string{"q"}},
		},
	}
	got := collectMutationForms(c, func(u string) bool {
		return !strings.Contains(u, "blocked.test")
	})
	if len(got) != 1 || !strings.Contains(got[0].Action, "allowed.test") {
		t.Fatalf("scope filter failed: %+v", got)
	}
}

func TestCollectMutationJSONBodies_Dedup(t *testing.T) {
	c := &checks.CrawlSeeds{
		MinedJSONBodies: []checks.ExtractedJSONBody{
			{URL: "http://t.test/api/user", Keys: []string{"id", "role"}},
			{URL: "http://t.test/api/user", Keys: []string{"role", "id"}}, // same shape
			{URL: "http://t.test/api/item", Keys: []string{"name"}},
			{URL: "http://t.test/api/empty", Keys: nil}, // drop
		},
	}
	got := collectMutationJSONBodies(c, nil)
	if len(got) != 2 {
		t.Fatalf("expected 2 JSON bodies after dedup, got %d: %+v", len(got), got)
	}
}

// TestCrawler_PublishesPOSTForm: end-to-end through the crawler. A
// page with a POST form lands in CrawlSeeds.MinedForms with the
// resolved absolute action URL.
func TestCrawler_PublishesPOSTForm(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>
		<form action="/login" method="POST">
			<input name="username">
			<input name="password" type="password">
			<button>go</button>
		</form>
		</body></html>`))
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("login"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := checks.NewCrawlSeeds()
	client, err := httpx.New(httpx.Options{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	if _, _, err := c.RunSeeds(context.Background(), client, []engine.Endpoint{{URL: srv.URL}}); err != nil {
		t.Fatalf("RunSeeds: %v", err)
	}
	if len(c.MinedForms) == 0 {
		t.Fatal("expected MinedForms populated, got none")
	}
	var found *checks.ExtractedForm
	for i, f := range c.MinedForms {
		if strings.EqualFold(f.Method, "post") && strings.HasSuffix(f.Action, "/login") {
			found = &c.MinedForms[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("no POST /login form in MinedForms: %+v", c.MinedForms)
	}
	if !containsAll(found.Fields, []string{"username", "password"}) {
		t.Fatalf("expected username+password fields, got %v", found.Fields)
	}
	// Through the scanner-side collector: surfaces as one mutate.Form.
	forms := collectMutationForms(c, nil)
	if len(forms) == 0 {
		t.Fatal("collectMutationForms returned nothing despite mined data")
	}
}

// TestCrawler_PublishesJSONBody: JS mining picks up a fetch POST with
// object literal keys, surfaces them as MinedJSONBodies.
func TestCrawler_PublishesJSONBody(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><script src="/app.js"></script></body></html>`))
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		// axios.post → reAxiosVerb captures POST + URL; URL query
		// keys become MinedEndpoint.Params, which the crawler
		// surfaces as JSONBodies for the scanner.
		_, _ = w.Write([]byte(`axios.post("/api/user?id=1&role=admin", {});`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := checks.NewCrawlSeeds()
	c.JSMining = true
	client, err := httpx.New(httpx.Options{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	if _, _, err := c.RunSeeds(context.Background(), client, []engine.Endpoint{{URL: srv.URL}}); err != nil {
		t.Fatalf("RunSeeds: %v", err)
	}
	if len(c.MinedJSONBodies) == 0 {
		t.Fatalf("expected MinedJSONBodies populated; got mined params=%v urls=%v", c.MinedParams, c.MinedURLs)
	}
	var found *checks.ExtractedJSONBody
	for i, b := range c.MinedJSONBodies {
		if strings.HasSuffix(b.URL, "/api/user") {
			found = &c.MinedJSONBodies[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("no /api/user in MinedJSONBodies: %+v", c.MinedJSONBodies)
	}
}

// TestMutationTagging_POSTAndJSON: synthetic findings on POST/JSON
// mutation URLs receive the precise source tag.
func TestMutationTagging_POSTAndJSON(t *testing.T) {
	postURL := "http://t.test/login#__POST__?password=pass&username=admin"
	jsonURL := "http://t.test/api/user#__JSON__?id=1&role=admin"
	urlURL := "http://t.test/p?id=0"

	findings := []types.Finding{
		{Request: types.ScanRequest{URL: postURL}, Verification: types.Verification{Method: ""}},
		{Request: types.ScanRequest{URL: jsonURL}, Verification: types.Verification{Method: ""}},
		{Request: types.ScanRequest{URL: urlURL}, Verification: types.Verification{Method: ""}},
	}

	tagSourceFindings(findings, map[string]struct{}{urlURL: {}}, "source=mutation")
	tagSourceFindings(findings, map[string]struct{}{postURL: {}}, "source=mutation:post")
	tagSourceFindings(findings, map[string]struct{}{jsonURL: {}}, "source=mutation:json")

	if !strings.Contains(findings[0].Verification.Method, "source=mutation:post") {
		t.Errorf("POST finding not tagged: %q", findings[0].Verification.Method)
	}
	if !strings.Contains(findings[1].Verification.Method, "source=mutation:json") {
		t.Errorf("JSON finding not tagged: %q", findings[1].Verification.Method)
	}
	if !strings.Contains(findings[2].Verification.Method, "source=mutation") ||
		strings.Contains(findings[2].Verification.Method, ":post") ||
		strings.Contains(findings[2].Verification.Method, ":json") {
		t.Errorf("URL mutation got wrong tag: %q", findings[2].Verification.Method)
	}
}

// TestScanner_MutationE2E_FormAndJSON: full scanner run against a
// target with a POST form and a JS POST. Verifies it completes
// without error and findings are deduplicated (no URL appears in two
// distinct findings with identical verification context).
func TestScanner_MutationE2E_FormAndJSON(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>
		<form action="/login" method="POST">
			<input name="username">
			<input name="password">
		</form>
		<script src="/app.js"></script>
		</body></html>`))
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`fetch("/api/user", {method:"POST",body:JSON.stringify({id:1,role:"admin"})});`))
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("login"))
	})
	mux.HandleFunc("/api/user", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	tmp := t.TempDir()
	out := filepath.Join(tmp, "report.json")
	cfg := config.RuntimeConfig{
		Target:      srv.URL,
		Threads:     6,
		Timeout:     8 * time.Second,
		Output:      "json",
		OutputPath:  out,
		MaxRequests: 1500,
		Profile:     "polite",
		Mutate:      "normal",
		MutateLevel: "normal",
		JSMining:    true,
	}
	if err := RunScannerWithConfig(context.Background(), cfg); err != nil {
		t.Fatalf("RunScannerWithConfig: %v", err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	var results types.Results
	if err := json.Unmarshal(raw, &results); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	// Dedup invariant: the same (URL, vulnID) should not appear twice.
	seen := map[string]int{}
	for _, f := range results.Findings {
		key := strings.ToUpper(strings.TrimSpace(f.VulnerabilityID)) + "|" + f.Request.URL
		seen[key]++
	}
	for k, n := range seen {
		if n > 1 {
			t.Errorf("duplicate finding for %q ×%d", k, n)
		}
	}
}

// TestMutate_BodyMutationsThroughOptions verifies the call site
// glue: hand-built CrawlSeeds → collectors → mutate.Options →
// MutateEndpoints emits POST and JSON synthetic URLs. This catches
// regressions where the scanner-side collector silently drops data.
func TestMutate_BodyMutationsThroughOptions(t *testing.T) {
	mutate.ResetBodyMetadata()
	c := &checks.CrawlSeeds{
		MinedForms: []checks.ExtractedForm{
			{Action: "http://t.test/login", Method: "post", Fields: []string{"username", "password"}},
		},
		MinedJSONBodies: []checks.ExtractedJSONBody{
			{URL: "http://t.test/api/user", Keys: []string{"id", "role"}},
		},
	}
	mopts := mutate.Options{
		Level:      mutate.LevelNormal,
		Forms:      collectMutationForms(c, nil),
		JSONBodies: collectMutationJSONBodies(c, nil),
	}
	_, mutated := mutate.MutateEndpoints(nil, mopts)

	gotPOST, gotJSON := false, false
	for u := range mutated {
		if strings.Contains(u, "#__POST__") {
			gotPOST = true
		}
		if strings.Contains(u, "#__JSON__") {
			gotJSON = true
		}
	}
	if !gotPOST {
		t.Error("expected at least one POST synthetic mutation")
	}
	if !gotJSON {
		t.Error("expected at least one JSON synthetic mutation")
	}
}

func containsAll(haystack, needles []string) bool {
	idx := map[string]bool{}
	for _, h := range haystack {
		idx[h] = true
	}
	for _, n := range needles {
		if !idx[n] {
			return false
		}
	}
	return true
}
