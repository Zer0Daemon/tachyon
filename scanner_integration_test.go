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

	"github.com/Zer0Daemon/tachyon/internal/config"
	"github.com/Zer0Daemon/tachyon/types"
)

func TestScanner_EndToEnd_JSON(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "unit-test-server/1.0")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		q := r.URL.Query()
		if q.Get("q") != "" {
			// Reflect parameter to trigger XSS suspicion.
			_, _ = w.Write([]byte("you searched: " + q.Get("q")))
			return
		}
		_, _ = w.Write([]byte("search"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Ensure it runs within budget/time and produces output in JSON mode.
	// We don't parse stdout here; this is a smoke/integration test ensuring no panic/hang.
	ctx := context.Background()
	err := RunScanner(ctx, srv.URL, "json", 8, 3*time.Second, 0, 200, "", false)
	if err != nil {
		t.Fatalf("RunScanner error: %v", err)
	}
}

func BenchmarkScanner_SmallTarget(b *testing.B) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "bench/1.0")
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/api", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("api ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = RunScanner(context.Background(), strings.TrimSpace(srv.URL), "json", 16, 2*time.Second, 0, 500, "", false)
	}
}

func TestScanner_OutputPath_WriteFile(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "unit-test-server/1.0")
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	tmp := t.TempDir()
	out := filepath.Join(tmp, "report.json")
	cfg := config.RuntimeConfig{
		Target:      srv.URL,
		Threads:     4,
		Timeout:     2 * time.Second,
		Output:      "json",
		OutputPath:  out,
		MaxRequests: 200,
	}
	if err := RunScannerWithConfig(context.Background(), cfg); err != nil {
		t.Fatalf("RunScannerWithConfig: %v", err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read output file: %v", err)
	}
	if len(b) == 0 || !strings.Contains(string(b), "\"scan_target\"") {
		t.Fatalf("unexpected output content: %q", string(b))
	}
}

func TestScanner_DetectsCoreFindings(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.49")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`
<html>
  <a href="/search?q=hello">search</a>
  <a href="/item?id=1">item</a>
  <form action="/search" method="GET"><input name="q"></form>
</html>`))
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		q := r.URL.Query().Get("q")
		if q == "" {
			q = "none"
		}
		_, _ = w.Write([]byte("<div>query=" + q + "</div>"))
	})
	mux.HandleFunc("/item", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		id := r.URL.Query().Get("id")
		if strings.Contains(id, "'") || strings.Contains(strings.ToLower(id), "or 1=1") {
			http.Error(w, "You have an error in your SQL syntax", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("item ok"))
	})
	mux.HandleFunc("/.git/HEAD", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ref: refs/heads/main\n"))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	tmp := t.TempDir()
	out := filepath.Join(tmp, "report.json")
	cfg := config.RuntimeConfig{
		Target:      srv.URL,
		Threads:     8,
		Timeout:     10 * time.Second,
		Output:      "json",
		OutputPath:  out,
		MaxRequests: 5000,
		Profile:     "aggressive",
	}
	if err := RunScannerWithConfig(context.Background(), cfg); err != nil {
		t.Fatalf("RunScannerWithConfig: %v", err)
	}

	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read output file: %v", err)
	}
	var results types.Results
	if err := json.Unmarshal(raw, &results); err != nil {
		t.Fatalf("unmarshal json report: %v", err)
	}

	ids := map[string]bool{}
	for _, f := range results.Findings {
		ids[strings.ToUpper(strings.TrimSpace(f.VulnerabilityID))] = true
	}
	for _, want := range []string{"X-001", "S-001", "G-001"} {
		if !ids[want] {
			t.Fatalf("expected finding %s, got ids=%v", want, ids)
		}
	}
}

func TestScanner_AuthenticatedHeadersAffectReachability(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<a href="/private?id=1">private</a>`))
	})
	mux.HandleFunc("/private", func(w http.ResponseWriter, r *http.Request) {
		cookie := r.Header.Get("Cookie")
		if !strings.Contains(cookie, "auth=ok") {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		raw := strings.ToLower(r.URL.RawQuery)
		if strings.Contains(raw, "'") || strings.Contains(raw, "%27") || strings.Contains(raw, "or+1%3d1") || strings.Contains(raw, "or 1=1") {
			http.Error(w, "SQL syntax error near '", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("private ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	readIDs := func(path string) map[string]bool {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read output: %v", err)
		}
		var results types.Results
		if err := json.Unmarshal(b, &results); err != nil {
			t.Fatalf("unmarshal output: %v", err)
		}
		out := map[string]bool{}
		for _, f := range results.Findings {
			out[strings.ToUpper(strings.TrimSpace(f.VulnerabilityID))] = true
		}
		return out
	}

	tmp := t.TempDir()
	outNoAuth := filepath.Join(tmp, "noauth.json")
	cfgNoAuth := config.RuntimeConfig{
		Target:      srv.URL,
		Threads:     6,
		Timeout:     8 * time.Second,
		Output:      "json",
		OutputPath:  outNoAuth,
		MaxRequests: 2000,
		Profile:     "aggressive",
	}
	if err := RunScannerWithConfig(context.Background(), cfgNoAuth); err != nil {
		t.Fatalf("noauth run: %v", err)
	}
	noAuthIDs := readIDs(outNoAuth)
	if noAuthIDs["S-001"] {
		t.Fatalf("unexpected S-001 without auth headers")
	}

	outAuth := filepath.Join(tmp, "auth.json")
	cfgAuth := cfgNoAuth
	cfgAuth.OutputPath = outAuth
	cfgAuth.AddHeaders = []string{"Cookie: auth=ok"}
	if err := RunScannerWithConfig(context.Background(), cfgAuth); err != nil {
		t.Fatalf("auth run: %v", err)
	}
	authIDs := readIDs(outAuth)
	if !authIDs["S-001"] {
		t.Fatalf("expected S-001 with auth header, got ids=%v", authIDs)
	}
}

