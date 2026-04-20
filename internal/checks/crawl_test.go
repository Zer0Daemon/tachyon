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

func TestParseFormInputNames(t *testing.T) {
	form := `<form action="/search" method="GET"><input name="q"><input name="page"><textarea name="note"></textarea></form>`
	names := parseFormInputNames(form)
	set := map[string]bool{}
	for _, n := range names {
		set[n] = true
	}
	for _, want := range []string{"q", "page", "note"} {
		if !set[want] {
			t.Fatalf("missing %q in %#v", want, names)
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
