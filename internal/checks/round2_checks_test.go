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
	// Server that parses SLEEP(N) / PG_SLEEP(N) and sleeps for N seconds.
	// Crucially, N=0 (the production code's control probe) is a no-op,
	// so the control check passes and a finding can be emitted on the
	// first matching payload — without this, every payload's control
	// would also trigger a sleep and the whole loop would time out.
	sleepRE := regexp.MustCompile(`SLEEP\((\d+)\)`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.ToUpper(r.URL.Query().Get("id"))
		if m := sleepRE.FindStringSubmatch(id); m != nil {
			if n, _ := strconv.Atoi(m[1]); n > 0 {
				time.Sleep(time.Duration(n)*time.Second + 100*time.Millisecond)
			}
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
	// Server that parses `sleep N` and sleeps for N seconds. N=0 is a
	// no-op so the production check's zero-sleep control passes.
	shSleepRE := regexp.MustCompile(`sleep\s+(\d+)`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("ip")
		if m := shSleepRE.FindStringSubmatch(v); m != nil {
			if n, _ := strconv.Atoi(m[1]); n > 0 {
				time.Sleep(time.Duration(n)*time.Second + 100*time.Millisecond)
			}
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
// Template matcher smoke tests
// ---------------------------------------------------------------------------

func TestTemplateMatcher_WordAndRegex(t *testing.T) {
	rsp := &httpx.Response{
		StatusCode: 200,
		Body:       []byte("the quick brown fox jumps over the lazy dog"),
	}

	wordM, err := compileMatcher(TemplateMatcher{Type: "word", Part: "body", Words: []string{"fox"}})
	if err != nil {
		t.Fatalf("compile word: %v", err)
	}
	if !evalMatcher(wordM, rsp) {
		t.Error("word matcher should hit 'fox'")
	}

	regexM, err := compileMatcher(TemplateMatcher{Type: "regex", Part: "body", Regex: []string{"qu.ck"}})
	if err != nil {
		t.Fatalf("compile regex: %v", err)
	}
	if !evalMatcher(regexM, rsp) {
		t.Error("regex matcher should hit 'quick'")
	}

	statusM, err := compileMatcher(TemplateMatcher{Type: "status", Status: []int{200, 301}})
	if err != nil {
		t.Fatalf("compile status: %v", err)
	}
	if !evalMatcher(statusM, rsp) {
		t.Error("status matcher should hit 200")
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
