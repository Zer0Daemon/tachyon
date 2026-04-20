package checks

// round2_checks_test.go
//
// Integration-style tests for the round-2 checks. Each test spins up
// an httptest.Server that simulates a specific vulnerability pattern
// and verifies the corresponding check produces a finding.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Zer0Daemon/tachyon/internal/engine"
	"github.com/Zer0Daemon/tachyon/internal/httpx"
)

// newTestClient builds an httpx.Client with short timeouts — fine for
// unit tests hitting localhost.
func newTestClient(t *testing.T) *httpx.Client {
	t.Helper()
	c, err := httpx.New(httpx.Options{
		Timeout:         8 * time.Second,
		FollowRedirects: false,
		MaxBodyBytes:    1 << 18,
	})
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	return c
}

// ---------------------------------------------------------------------------
// Traversal (T-001)
// ---------------------------------------------------------------------------

func TestTraversal_DetectsPasswdRead(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		file := r.URL.Query().Get("file")
		if strings.Contains(file, "etc/passwd") {
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
			return
		}
		fmt.Fprint(w, "<html>welcome</html>")
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	client := newTestClient(t)
	check := NewTraversal()
	findings, _, _ := check.Run(ctx, client, engine.Endpoint{URL: srv.URL + "/view?file=index"})
	if len(findings) == 0 {
		t.Fatal("expected a T-001 finding, got none")
	}
	if findings[0].VulnerabilityID != "T-001" {
		t.Errorf("expected T-001, got %s", findings[0].VulnerabilityID)
	}
}

// ---------------------------------------------------------------------------
// OpenRedirect (R-001)
// ---------------------------------------------------------------------------

func TestOpenRedirect_DetectsLocationCanary(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("next")
		if target != "" {
			w.Header().Set("Location", target)
			w.WriteHeader(http.StatusFound)
			return
		}
		fmt.Fprint(w, "home")
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client := newTestClient(t)
	check := NewOpenRedirect()
	findings, _, _ := check.Run(ctx, client, engine.Endpoint{URL: srv.URL + "/login?next=home"})
	if len(findings) == 0 {
		t.Fatal("expected R-001 finding, got none")
	}
	if findings[0].VulnerabilityID != "R-001" {
		t.Errorf("expected R-001, got %s", findings[0].VulnerabilityID)
	}
}

// ---------------------------------------------------------------------------
// SSTI (I-001)
// ---------------------------------------------------------------------------

func TestSSTI_DetectsArithmeticEvaluation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		// Fake Jinja-ish evaluation of {{7*7}} etc.
		rendered := fakeTemplateEngine(name)
		fmt.Fprintf(w, "<html><body>hello %s</body></html>", rendered)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client := newTestClient(t)
	check := NewSSTI()
	findings, _, _ := check.Run(ctx, client, engine.Endpoint{URL: srv.URL + "/?name=bob"})
	if len(findings) == 0 {
		t.Fatal("expected I-001 finding, got none")
	}
	if findings[0].VulnerabilityID != "I-001" {
		t.Errorf("expected I-001, got %s", findings[0].VulnerabilityID)
	}
}

// fakeTemplateEngine rudimentarily simulates a server-side template
// engine by actually evaluating arithmetic in known delimiters. The
// real I-001 detector uses per-request randomized factors, so a static
// lookup table won't fire it — we have to evaluate whatever arithmetic
// the probe sends.
//
// Patterns handled:
//   - {{N*M}}      (Jinja2/Twig/Handlebars + " N*M " spaced variant)
//   - ${N*M}       (FreeMarker/Mako/JSP-EL)
//   - <%= N*M %>   (ERB)
func fakeTemplateEngine(input string) string {
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}`),
		regexp.MustCompile(`\$\{\s*(\d+)\s*\*\s*(\d+)\s*\}`),
		regexp.MustCompile(`<%=\s*(\d+)\s*\*\s*(\d+)\s*%>`),
	}
	out := input
	for _, re := range patterns {
		out = re.ReplaceAllStringFunc(out, func(match string) string {
			m := re.FindStringSubmatch(match)
			a, _ := strconv.Atoi(m[1])
			b, _ := strconv.Atoi(m[2])
			return strconv.Itoa(a * b)
		})
	}
	return out
}

// ---------------------------------------------------------------------------
// BlindSQLi (S-002)
// ---------------------------------------------------------------------------

func TestBlindSQLi_DetectsSleepPayload(t *testing.T) {
	// Server that sleeps when it sees a SLEEP(n) payload in `id`.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if strings.Contains(strings.ToUpper(id), "SLEEP(") {
			// Very short sleep so tests don't take forever.
			time.Sleep(2100 * time.Millisecond)
		}
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	client := newTestClient(t)
	// 2-second sleep keeps the test fast. Threshold becomes
	// baseline + 2s - 1.5s tolerance = baseline + 500ms.
	check := &BlindSQLi{SleepSeconds: 2}
	findings, _, _ := check.Run(ctx, client, engine.Endpoint{URL: srv.URL + "/search?id=1"})
	if len(findings) == 0 {
		t.Fatal("expected S-002 finding, got none")
	}
	if findings[0].VulnerabilityID != "S-002" {
		t.Errorf("expected S-002, got %s", findings[0].VulnerabilityID)
	}
}

// ---------------------------------------------------------------------------
// CmdInjection (C-002)
// ---------------------------------------------------------------------------

func TestCmdInjection_DetectsShellSleep(t *testing.T) {
	// Server that sleeps when it sees a sleep N command fragment in `ip`.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("ip")
		if strings.Contains(v, "sleep ") {
			time.Sleep(3100 * time.Millisecond)
		}
		fmt.Fprint(w, "done")
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	client := newTestClient(t)
	check := &CmdInjection{SleepSeconds: 3, Trials: 2}
	findings, _, _ := check.Run(ctx, client, engine.Endpoint{URL: srv.URL + "/ping?ip=1.2.3.4"})
	if len(findings) == 0 {
		t.Fatal("expected C-002 finding, got none")
	}
	if findings[0].VulnerabilityID != "C-002" {
		t.Errorf("expected C-002, got %s", findings[0].VulnerabilityID)
	}
}

// ---------------------------------------------------------------------------
// Nuclei compat — DSL evaluator smoke tests
// ---------------------------------------------------------------------------

func TestDSL_BasicComparisons(t *testing.T) {
	rsp := &httpx.Response{
		StatusCode: 200,
		Body:       []byte("the quick brown fox jumps over the lazy dog, roots:x:0:0 admin"),
	}
	cases := []struct {
		expr string
		want bool
	}{
		{`status_code == 200`, true},
		{`status_code != 200`, false},
		{`status_code >= 200 && status_code < 300`, true},
		{`len(body) > 10`, true},
		{`len(body) < 5`, false},
		{`contains(body, "roots:x:0:0")`, true},
		{`contains(body, "nope")`, false},
		{`contains(lower(body), "admin")`, true},
		{`startswith(body, "the quick")`, true},
		{`endswith(body, "admin")`, true},
		{`regex("fox|cat", body)`, true},
		{`regex("(?i)ADMIN", body)`, true},
		{`status_code == 200 && contains(body, "fox")`, true},
		{`status_code == 404 || contains(body, "fox")`, true},
	}
	for _, tc := range cases {
		t.Run(tc.expr, func(t *testing.T) {
			got := evalDSL([]string{tc.expr}, "or", rsp)
			if got != tc.want {
				t.Errorf("evalDSL(%q) = %v, want %v", tc.expr, got, tc.want)
			}
		})
	}
}

func TestDSL_UnknownEvaluatesFalse(t *testing.T) {
	// Unsupported tokens should fail closed.
	rsp := &httpx.Response{StatusCode: 200, Body: []byte("hello")}
	if evalDSL([]string{`interactsh_protocol == "dns"`}, "or", rsp) {
		t.Error("expected unsupported DSL to evaluate false")
	}
}

// ---------------------------------------------------------------------------
// Binary matcher smoke test
// ---------------------------------------------------------------------------

func TestBinaryMatcher_FindsPNGHeader(t *testing.T) {
	// 89 50 4E 47 0D 0A 1A 0A = PNG file signature
	pngHeader := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00}
	rsp := &httpx.Response{StatusCode: 200, Body: pngHeader}
	if !evalBinaryMatcher([]string{"89504E470D0A1A0A"}, "or", "body", rsp) {
		t.Error("expected binary matcher to find PNG header")
	}
	if evalBinaryMatcher([]string{"DEADBEEF"}, "or", "body", rsp) {
		t.Error("unexpected match for DEADBEEF")
	}
}

// ---------------------------------------------------------------------------
// Sanity checks — every new check has the right metadata
// ---------------------------------------------------------------------------

func TestCheckIDs(t *testing.T) {
	checks := []engine.Check{
		NewBlindSQLi(),
		NewTraversal(),
		NewOpenRedirect(),
		NewSSTI(),
		NewCmdInjection(),
	}
	want := []string{"S-002", "T-001", "R-001", "I-001", "C-002"}
	for i, c := range checks {
		if c.ID() != want[i] {
			t.Errorf("check %d: ID=%s, want %s", i, c.ID(), want[i])
		}
		if c.Name() == "" || c.Description() == "" {
			t.Errorf("check %s: missing Name or Description", c.ID())
		}
	}
}

// Ensure we don't accidentally link against url.Parse in ways the
// other tests cover — this is here so an unused-import removal
// doesn't break compilation on edits.
var _ = url.Parse
