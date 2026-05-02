package checks

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/Zer0Daemon/tachyon/internal/httpx"
)

// catchAllHomepage simulates a server that maps every unknown path to
// the same homepage HTML — exactly what trips B-001/D-001/M-001 into
// emitting hundreds of false-positive findings.
func newCatchAllServer(body string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, body)
	}))
}

func newSoft404TestClient(t *testing.T) *httpx.Client {
	t.Helper()
	c, err := httpx.New(httpx.Options{RateLimitRPS: 50})
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	return c
}

func TestSoft404Probe_DetectsCatchAll(t *testing.T) {
	resetSoft404Cache()
	srv := newCatchAllServer("<html><body><h1>Test Shop</h1></body></html>")
	defer srv.Close()

	client := newSoft404TestClient(t)
	base, _ := url.Parse(srv.URL)

	profile := soft404Probe(context.Background(), client, base)
	if !profile.triggered {
		t.Fatalf("expected catch-all to be detected, profile=%+v", profile)
	}
	if profile.statusCode != 200 {
		t.Errorf("statusCode = %d, want 200", profile.statusCode)
	}
	// A response with the same body should now be flagged.
	if !profile.looksLikeSoft404(200, []byte("<html><body><h1>Test Shop</h1></body></html>")) {
		t.Error("expected matching body to be flagged as soft-404")
	}
	// Different body shouldn't match.
	if profile.looksLikeSoft404(200, []byte("real file content")) {
		t.Error("non-matching body should not look like soft-404")
	}
}

func TestSoft404Probe_NotTriggeredOnVaryingBodies(t *testing.T) {
	resetSoft404Cache()
	// Each request returns a different body — typical of a real
	// 404 page that includes the request URL, timestamps, etc.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprintf(w, "Not Found: %s", r.URL.Path)
	}))
	defer srv.Close()

	client := newSoft404TestClient(t)
	base, _ := url.Parse(srv.URL)
	profile := soft404Probe(context.Background(), client, base)
	if profile.triggered {
		t.Errorf("varying-404 server should not trigger soft404; profile=%+v", profile)
	}
}

func TestSoft404Probe_CachedPerHost(t *testing.T) {
	resetSoft404Cache()
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		fmt.Fprint(w, "stable")
	}))
	defer srv.Close()

	client := newSoft404TestClient(t)
	base, _ := url.Parse(srv.URL)

	_ = soft404Probe(context.Background(), client, base)
	firstRound := hits
	_ = soft404Probe(context.Background(), client, base)
	if hits != firstRound {
		t.Errorf("second probe should be cached; first=%d second=%d", firstRound, hits)
	}
}
