package checks

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Zer0Daemon/tachyon/internal/engine"
	"github.com/Zer0Daemon/tachyon/internal/httpx"
)

func TestParseHTMLLinks_Form(t *testing.T) {
	body := `<html><body>
	<form action="/search" method="GET">
	  <input name="q">
	  <input name="page">
	  <textarea name="note"></textarea>
	</form></body></html>`
	_, forms := parseHTMLLinks(body)
	if len(forms) != 1 {
		t.Fatalf("got %d forms, want 1: %#v", len(forms), forms)
	}
	f := forms[0]
	if f.action != "/search" {
		t.Errorf("action = %q, want /search", f.action)
	}
	if f.method != "get" {
		t.Errorf("method = %q, want get", f.method)
	}
	set := map[string]bool{}
	for _, n := range f.inputs {
		set[n] = true
	}
	for _, want := range []string{"q", "page", "note"} {
		if !set[want] {
			t.Fatalf("missing %q in %#v", want, f.inputs)
		}
	}
}

// TestParseHTMLLinks_EntityAndUnquoted pins the two correctness bugs
// the regex-based extractor had: it left HTML entities encoded in URL
// values (&amp; stayed literal) and it required quoted attributes
// (valid HTML5 short syntax was missed).
func TestParseHTMLLinks_EntityAndUnquoted(t *testing.T) {
	body := `<html><body>
	<a href="/q?a=1&amp;b=2">encoded</a>
	<a href=/plain>unquoted</a>
	<a href='/single'>single</a>
	</body></html>`
	links, _ := parseHTMLLinks(body)
	var got []string
	for _, l := range links {
		if l.kind == "href" {
			got = append(got, l.raw)
		}
	}
	want := map[string]bool{"/q?a=1&b=2": false, "/plain": false, "/single": false}
	for _, g := range got {
		if _, ok := want[g]; ok {
			want[g] = true
		}
	}
	for k, seen := range want {
		if !seen {
			t.Errorf("missing href %q in %v", k, got)
		}
	}
}

func TestNormalizeURL(t *testing.T) {
	cases := map[string]string{
		"http://Host.Example/a":       "http://host.example/a",
		"http://host.example/a#top":   "http://host.example/a",
		"http://host.example:80/a":    "http://host.example/a",
		"https://host.example:443/a":  "https://host.example/a",
		"http://host.example/a?b=1#x": "http://host.example/a?b=1",
	}
	for in, want := range cases {
		u, err := url.Parse(in)
		if err != nil {
			t.Fatalf("parse %q: %v", in, err)
		}
		if got := normalizeURL(u); got != want {
			t.Errorf("normalizeURL(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestCrawl_ResolvesRelativeAgainstCurrentPage pins the bug where a
// relative href on a deep page was being resolved against the seed URL
// instead of the page that contained it.
func TestCrawl_ResolvesRelativeAgainstCurrentPage(t *testing.T) {
	var sawNested int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<a href="sub/page2.html">p2</a>`)
	})
	mux.HandleFunc("/sub/page2.html", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		// relative link on a deep page — must resolve to /sub/nested.html
		fmt.Fprint(w, `<a href="nested.html">n</a>`)
	})
	mux.HandleFunc("/sub/nested.html", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&sawNested, 1)
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `ok`)
	})
	// Guard against the old bug: resolving against the seed would hit /nested.html.
	mux.HandleFunc("/nested.html", func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("relative href resolved against seed, not current page")
		w.WriteHeader(http.StatusNotFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := &CrawlSeeds{MaxDepth: 3, MaxPages: 50}
	client, err := httpx.New(httpx.Options{})
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	_, discovered, err := c.Run(context.Background(), client, engine.Endpoint{URL: srv.URL + "/"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if atomic.LoadInt32(&sawNested) == 0 {
		t.Fatalf("crawler never fetched /sub/nested.html — discovered=%v", discovered)
	}
}

// TestCrawl_FragmentDedup ensures /x and /x#a collapse to a single page
// rather than being fetched twice.
func TestCrawl_FragmentDedup(t *testing.T) {
	var hits int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<a href="/x">a</a><a href="/x#top">b</a><a href="/x#bottom">c</a>`)
	})
	mux.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `ok`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := &CrawlSeeds{MaxDepth: 2, MaxPages: 50}
	client, err := httpx.New(httpx.Options{})
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	_, discovered, err := c.Run(context.Background(), client, engine.Endpoint{URL: srv.URL + "/"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("/x fetched %d times, want 1", got)
	}
	// Fragment variants should not appear as distinct endpoints either.
	for _, d := range discovered {
		if strings.Contains(d.URL, "#") {
			t.Errorf("discovered endpoint retained fragment: %q", d.URL)
		}
	}
}

// TestCrawl_StaysOnHost ensures off-host links don't get fetched.
func TestCrawl_StaysOnHost(t *testing.T) {
	var offHostHit int32
	off := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&offHostHit, 1)
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `off`)
	}))
	defer off.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<a href="%s/evil">x</a><a href="/inside">y</a>`, off.URL)
	})
	mux.HandleFunc("/inside", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `inside`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := &CrawlSeeds{MaxDepth: 2, MaxPages: 50}
	client, err := httpx.New(httpx.Options{})
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	_, discovered, err := c.Run(context.Background(), client, engine.Endpoint{URL: srv.URL + "/"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := atomic.LoadInt32(&offHostHit); got != 0 {
		t.Fatalf("crawler fetched off-host URL %d times, want 0", got)
	}
	for _, d := range discovered {
		if strings.Contains(d.URL, off.URL) {
			t.Errorf("off-host endpoint leaked into discovery: %q", d.URL)
		}
	}
}

// TestCrawl_VariedHrefFormats covers the common shapes href extraction
// must handle: absolute URL, root-relative path, directory-relative
// path with and without trailing slash, single quotes, and mixed-case
// attribute names. All six links point to distinct endpoints that must
// be discovered from a single seed page.
func TestCrawl_VariedHrefFormats(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		// The base URL placeholder is patched in once the test server starts,
		// since httptest picks a random port.
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Re-register the root handler now that we know srv.URL, so the
	// absolute-URL variant can be literal.
	mux.HandleFunc("/index", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `
<a href="%s/abs">abs</a>
<a href="/root-rel">root-rel</a>
<a href='rel-no-slash'>rel</a>
<a href="sub/">rel-with-slash</a>
<A HREF="/UPPER">upper</A>
<a  href = "/spaces" >spaces</a>`, srv.URL)
	})
	endpoints := []string{"/abs", "/root-rel", "/rel-no-slash", "/sub/", "/UPPER", "/spaces"}
	for _, p := range endpoints {
		p := p
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "ok")
		})
	}

	c := &CrawlSeeds{MaxDepth: 2, MaxPages: 50}
	client, err := httpx.New(httpx.Options{})
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	_, discovered, err := c.Run(context.Background(), client, engine.Endpoint{URL: srv.URL + "/index"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	got := map[string]bool{}
	for _, d := range discovered {
		got[d.URL] = true
	}
	for _, p := range endpoints {
		want := srv.URL + p
		if !got[want] {
			t.Errorf("missing discovered endpoint %q in %v", want, discovered)
		}
	}
}

// TestCrawl_DefaultPortSameHost pins the DVWA regression: when the seed
// is parsed with an explicit default port (http://host:80) but extracted
// hrefs resolve without one, sameHost must still treat them as in-scope.
func TestCrawl_DefaultPortSameHost(t *testing.T) {
	var sawChild int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<a href="/child">c</a>`)
	})
	mux.HandleFunc("/child", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&sawChild, 1)
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `ok`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Rewrite the seed so the base URL carries an explicit :80 even
	// though the server listens on an ephemeral port — this simulates
	// the config layer pinning cfg.Port=80 and appending it to the
	// target before the scheme's default is stripped elsewhere.
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	// Force the base to look like "host:DEFAULT_PORT" without changing the
	// real listening port (the test server's port stays in u.Host — we
	// override with "host:80" to pin the compare-path bug).
	hostOnly := u.Hostname()
	seed := "http://" + hostOnly + ":80/"

	// Skip the network part by redirecting the underlying client's
	// requests back to the real test server. Easiest way: rewrite the
	// URL used in crawl enqueue via a proxy. Instead, point the client
	// at the actual server URL for transport and separately pass the
	// port-pinned seed URL — sameHost operates on the seed URL, not the
	// transport. But client.Get will literally connect to :80. So we
	// need a different approach: instead of a fabricated :80 seed,
	// verify sameHost directly on both orientations of URL values.
	_ = seed // (left for doc; the direct-unit assertion below is authoritative)

	// Direct sameHost assertions — the production regression was that
	// these four orientations should all be considered same-host.
	type pair struct{ a, b string }
	cases := []pair{
		{"http://host:80/", "http://host/page"},
		{"http://host/", "http://host:80/page"},
		{"https://host:443/", "https://host/page"},
		{"https://host/", "https://host:443/page"},
	}
	for _, p := range cases {
		ua, _ := url.Parse(p.a)
		ub, _ := url.Parse(p.b)
		if !sameHost(ua, ub) {
			t.Errorf("sameHost(%q, %q) = false, want true", p.a, p.b)
		}
	}
	// Non-default ports must not collapse.
	ua, _ := url.Parse("http://host:8080/")
	ub, _ := url.Parse("http://host/")
	if sameHost(ua, ub) {
		t.Errorf("sameHost(:8080, no-port) = true, want false (non-default port)")
	}
	// Different schemes never match even if host matches.
	ua, _ = url.Parse("http://host/")
	ub, _ = url.Parse("https://host/")
	if sameHost(ua, ub) {
		t.Errorf("sameHost(http, https) = true, want false")
	}

	// End-to-end: crawl through the real test server and confirm the
	// child is reached. This exercises the full pipeline even though
	// httptest uses a non-default port for the base.
	c := &CrawlSeeds{MaxDepth: 2, MaxPages: 50}
	client, err := httpx.New(httpx.Options{})
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	_, _, err = c.Run(context.Background(), client, engine.Endpoint{URL: srv.URL + "/"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if atomic.LoadInt32(&sawChild) == 0 {
		t.Fatalf("/child never fetched")
	}
}

// TestCrawl_BFSMultiHop verifies links discovered on a non-seed page are
// enqueued and visited — a grandchild two hops from the seed must be
// reached when MaxDepth >= 2, and must NOT be reached when MaxDepth=1.
func TestCrawl_BFSMultiHop(t *testing.T) {
	mkSrv := func() (*httptest.Server, *int32) {
		var sawGrand int32
		mux := http.NewServeMux()
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<a href="/child">c</a>`)
		})
		mux.HandleFunc("/child", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<a href="/grand">g</a>`)
		})
		mux.HandleFunc("/grand", func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&sawGrand, 1)
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `ok`)
		})
		return httptest.NewServer(mux), &sawGrand
	}

	// MaxDepth=2: grandchild reachable.
	srv1, got1 := mkSrv()
	defer srv1.Close()
	c := &CrawlSeeds{MaxDepth: 2, MaxPages: 50}
	client, err := httpx.New(httpx.Options{})
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	if _, _, err := c.Run(context.Background(), client, engine.Endpoint{URL: srv1.URL + "/"}); err != nil {
		t.Fatalf("Run depth=2: %v", err)
	}
	if atomic.LoadInt32(got1) == 0 {
		t.Fatalf("MaxDepth=2: /grand never fetched via BFS expansion")
	}

	// MaxDepth=1: grandchild must be out of reach (seed=0 → child=1,
	// child's links would be depth=2 which exceeds the limit).
	srv2, got2 := mkSrv()
	defer srv2.Close()
	c = &CrawlSeeds{MaxDepth: 1, MaxPages: 50}
	if _, _, err := c.Run(context.Background(), client, engine.Endpoint{URL: srv2.URL + "/"}); err != nil {
		t.Fatalf("Run depth=1: %v", err)
	}
	if atomic.LoadInt32(got2) != 0 {
		t.Fatalf("MaxDepth=1: /grand was fetched but should have been out of depth")
	}
}

// TestCrawl_JSMining_InlineAndBundle covers the end-to-end wiring of
// the jsmine package through CrawlSeeds.RunSeeds. The page exposes one
// inline fetch() and links to a same-origin bundle that holds an axios
// call + an object-literal param list. After RunSeeds completes both
// URLs should appear in MinedURLs and the param names should land in
// MinedParams.
func TestCrawl_JSMining_InlineAndBundle(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><head>
			<script src="/static/app.js"></script>
			<script>
				fetch("/api/inline-only");
			</script>
		</head><body>page</body></html>`)
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `
			axios.post("/api/from-bundle");
			var body = { id: 1, debug: true, isAdmin: false };
		`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := &CrawlSeeds{MaxDepth: 2, MaxPages: 50, JSMining: true}
	client, err := httpx.New(httpx.Options{})
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	if _, _, err := c.RunSeeds(context.Background(), client, []engine.Endpoint{{URL: srv.URL + "/"}}); err != nil {
		t.Fatalf("RunSeeds: %v", err)
	}

	for _, want := range []string{srv.URL + "/api/inline-only", srv.URL + "/api/from-bundle"} {
		if _, ok := c.MinedURLs[want]; !ok {
			t.Errorf("expected mined URL %s, MinedURLs=%v", want, c.MinedURLs)
		}
	}
	wantParams := map[string]bool{"id": false, "debug": false, "isAdmin": false}
	for _, p := range c.MinedParams {
		if _, ok := wantParams[p]; ok {
			wantParams[p] = true
		}
	}
	for k, seen := range wantParams {
		if !seen {
			t.Errorf("expected param %q in MinedParams=%v", k, c.MinedParams)
		}
	}
}

// TestCrawl_JSMining_DisabledByDefault confirms JSMining stays off
// unless explicitly enabled — the same HTML/JS that produces hits in
// the test above must yield empty MinedURLs/MinedParams when JSMining
// is false.
func TestCrawl_JSMining_DisabledByDefault(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><script>fetch("/api/users");</script></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := &CrawlSeeds{MaxDepth: 1, MaxPages: 5} // JSMining left as zero-value (false)
	client, err := httpx.New(httpx.Options{})
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	if _, _, err := c.RunSeeds(context.Background(), client, []engine.Endpoint{{URL: srv.URL + "/"}}); err != nil {
		t.Fatalf("RunSeeds: %v", err)
	}
	if len(c.MinedURLs) != 0 || len(c.MinedParams) != 0 {
		t.Errorf("JSMining off: expected empty mined sets, got URLs=%v params=%v", c.MinedURLs, c.MinedParams)
	}
}

// TestCrawl_SharedQueueAcrossSeeds ensures links extracted on a page
// reached from one seed are globally enqueued — not isolated to the
// subtree that seed started.
func TestCrawl_SharedQueueAcrossSeeds(t *testing.T) {
	var sawShared int32
	mux := http.NewServeMux()
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<a href="/shared">s</a>`)
	})
	mux.HandleFunc("/b", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `plain`)
	})
	mux.HandleFunc("/shared", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&sawShared, 1)
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `ok`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := &CrawlSeeds{MaxDepth: 2, MaxPages: 50}
	client, err := httpx.New(httpx.Options{})
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	seeds := []engine.Endpoint{{URL: srv.URL + "/a"}, {URL: srv.URL + "/b"}}
	if _, _, err := c.RunSeeds(context.Background(), client, seeds); err != nil {
		t.Fatalf("RunSeeds: %v", err)
	}
	if atomic.LoadInt32(&sawShared) == 0 {
		t.Fatalf("/shared never fetched — link from seed /a did not reach global queue")
	}
}
