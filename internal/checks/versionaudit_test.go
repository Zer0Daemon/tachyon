package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Zer0Daemon/tachyon/internal/engine"
	"github.com/Zer0Daemon/tachyon/internal/httpx"
)

func TestVersionAudit_ApacheTraversalRule(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.49 (Unix)")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	})
	// Confirmation probe path from versiondb.yaml
	mux.HandleFunc("/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("root:x:0:0:root:/root:/bin/bash\n"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c, err := httpx.New(httpx.Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("client: %v", err)
	}

	va := NewVersionAudit()
	findings, _, _ := va.Run(context.Background(), c, engine.Endpoint{URL: srv.URL})
	if len(findings) == 0 {
		t.Fatalf("expected at least one finding")
	}
	found := false
	for _, f := range findings {
		if f.VulnerabilityID == "V-APACHE-2021-41773" {
			found = true
			if f.Verification.Status != "verified" {
				t.Fatalf("expected verified, got %q", f.Verification.Status)
			}
		}
	}
	if !found {
		t.Fatalf("expected V-APACHE-2021-41773 finding")
	}
}

