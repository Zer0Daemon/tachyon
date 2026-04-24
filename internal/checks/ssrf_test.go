package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Zer0Daemon/tachyon/internal/engine"
)

// simulateFetcher mounts a handler that reads the `url` parameter,
// pretends to fetch it, and returns a body that matches `behavior`:
//
//   - "refused": error page echoing the host + a connect-error fragment
//   - "reflect": 200 page that merely echoes the param value (common
//                false-positive source)
//   - "ignore":  200 page that doesn't acknowledge the param at all
//   - "no-echo": error page with a connect-error fragment but NOT the
//                target host (so detection should not fire)
func simulateFetcher(behavior string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("url")
		switch behavior {
		case "refused":
			host := target
			if u, err := url.Parse(target); err == nil && u != nil && u.Host != "" {
				host = u.Host
			}
			w.WriteHeader(http.StatusInternalServerError)
			// Mimic a Go dial error surfaced up to the user.
			_, _ = w.Write([]byte("upstream fetch failed: dial tcp " + host + ": connection refused\n"))
		case "reflect":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html><body>We could not load: " + target + "</body></html>"))
		case "ignore":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html><body>welcome</body></html>"))
		case "no-echo":
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("upstream error: connection refused by upstream"))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
}

func TestSSRF_DetectsLoopbackIPv4_WhenServerShowsConnectError(t *testing.T) {
	srv := simulateFetcher("refused")
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	findings, _, _ := NewSSRF().Run(ctx, newTestClient(t), engine.Endpoint{URL: srv.URL + "/proxy?url=http://example.com"})
	if len(findings) == 0 {
		t.Fatal("expected at least one SSRF finding")
	}
	// First hit should be the 127.0.0.1 probe (our target list is ordered).
	found := false
	for _, f := range findings {
		if strings.Contains(f.Description, "127.0.0.1") {
			found = true
			if f.Severity != "HIGH" {
				t.Errorf("expected HIGH severity, got %s", f.Severity)
			}
			if f.VulnerabilityID != "S-003" {
				t.Errorf("expected S-003, got %s", f.VulnerabilityID)
			}
		}
	}
	if !found {
		t.Errorf("expected 127.0.0.1 finding, got %+v", findings)
	}
}

func TestSSRF_DoesNotFireOnPlainReflection(t *testing.T) {
	// Reflection WITHOUT a connect-error fragment is the common false
	// positive we deliberately engineered around.
	srv := simulateFetcher("reflect")
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	findings, _, _ := NewSSRF().Run(ctx, newTestClient(t), engine.Endpoint{URL: srv.URL + "/proxy?url=http://example.com"})
	if len(findings) != 0 {
		t.Fatalf("reflection-only response should not fire S-003; got %d findings: %+v", len(findings), findings)
	}
}

func TestSSRF_DoesNotFireWhenHostNotEchoed(t *testing.T) {
	// A connect error without the host mentioned is not enough signal:
	// the server may just be reporting an unrelated upstream issue.
	srv := simulateFetcher("no-echo")
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	findings, _, _ := NewSSRF().Run(ctx, newTestClient(t), engine.Endpoint{URL: srv.URL + "/proxy?url=http://example.com"})
	if len(findings) != 0 {
		t.Fatalf("host-less error should not fire S-003; got %+v", findings)
	}
}

func TestSSRF_OnlyTargetsFetcherLikeParams(t *testing.T) {
	srv := simulateFetcher("refused")
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// `name` / `page` are not fetcher-like. ExtractParams does synthesize
	// fetcher-looking defaults (like `url`) from types.GlobalParameters,
	// so the check still probes one — we just want to confirm the
	// non-fetcher URL keys don't show up as injected params.
	findings, _, _ := NewSSRF().Run(ctx, newTestClient(t), engine.Endpoint{URL: srv.URL + "/p?name=alice&page=1"})
	for _, f := range findings {
		if f.Request.InjectedParam == "name" || f.Request.InjectedParam == "page" {
			t.Errorf("unexpected probe against non-fetcher param %q", f.Request.InjectedParam)
		}
		if !paramSuggestsFetcher(f.Request.InjectedParam) {
			t.Errorf("injected param %q should satisfy paramSuggestsFetcher", f.Request.InjectedParam)
		}
	}
}

func TestSSRF_StopsAtFirstHitPerParam(t *testing.T) {
	srv := simulateFetcher("refused")
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	findings, _, _ := NewSSRF().Run(ctx, newTestClient(t), engine.Endpoint{URL: srv.URL + "/proxy?url=http://example.com"})
	// One fetcher param → at most one finding. The check stops after
	// the first hit to keep request count bounded.
	if len(findings) > 1 {
		t.Fatalf("expected at most 1 finding per param, got %d: %+v", len(findings), findings)
	}
}

func TestSSRF_NonFetcherBackend_NoFinding(t *testing.T) {
	// A backend that ignores the `url` param produces no error
	// fragment AND no host echo, so the check must not fire even
	// though ExtractParams synthesizes fetcher-looking defaults.
	srv := simulateFetcher("ignore")
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	findings, _, _ := NewSSRF().Run(ctx, newTestClient(t), engine.Endpoint{URL: srv.URL + "/"})
	if len(findings) != 0 {
		t.Fatalf("non-fetcher backend should not trigger S-003; got %+v", findings)
	}
}

func TestSSRF_MetaFields(t *testing.T) {
	if got := NewSSRF().ID(); got != "S-003" {
		t.Errorf("ID=%q want S-003", got)
	}
	if got := NewSSRF().Name(); got == "" {
		t.Error("Name empty")
	}
}
