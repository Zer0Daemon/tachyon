package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Zer0Daemon/tachyon/internal/engine"
)

func TestSecurityHeaders_AllMissing_OnHTTP_FlagsHighMediumOnly(t *testing.T) {
	// No headers set → expect HIGH (CSP), MEDIUM (XFO, XCTO, Referrer).
	// HSTS is HTTPS-only so it should NOT fire on an HTTP server.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	findings, _, _ := NewSecurityHeaders().Run(ctx, newTestClient(t), engine.Endpoint{URL: srv.URL})

	byName := map[string]string{} // header name → severity
	for _, f := range findings {
		if len(f.Evidence) == 0 {
			continue
		}
		// Evidence notes format: "header=NAME severity=SEV observed=..."
		notes := f.Evidence[0].Notes
		var name string
		for _, kv := range strings.Split(notes, " ") {
			if strings.HasPrefix(kv, "header=") {
				name = strings.TrimPrefix(kv, "header=")
			}
		}
		if name != "" {
			byName[name] = f.Severity
		}
	}

	if byName["Content-Security-Policy"] != "HIGH" {
		t.Errorf("expected Content-Security-Policy HIGH, got %q", byName["Content-Security-Policy"])
	}
	if byName["X-Frame-Options"] != "MEDIUM" {
		t.Errorf("expected X-Frame-Options MEDIUM, got %q", byName["X-Frame-Options"])
	}
	if byName["X-Content-Type-Options"] != "MEDIUM" {
		t.Errorf("expected X-Content-Type-Options MEDIUM, got %q", byName["X-Content-Type-Options"])
	}
	if byName["Referrer-Policy"] != "MEDIUM" {
		t.Errorf("expected Referrer-Policy MEDIUM, got %q", byName["Referrer-Policy"])
	}
	// HSTS is HTTPS-only and should NOT appear.
	if _, ok := byName["Strict-Transport-Security"]; ok {
		t.Errorf("HSTS should not fire on HTTP target")
	}
}

func TestSecurityHeaders_PresentHeaders_SuppressTheirMissingFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.WriteHeader(200)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	findings, _, _ := NewSecurityHeaders().Run(ctx, newTestClient(t), engine.Endpoint{URL: srv.URL})

	for _, f := range findings {
		if len(f.Evidence) == 0 {
			continue
		}
		notes := f.Evidence[0].Notes
		for _, present := range []string{"Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy"} {
			if strings.Contains(notes, "header="+present+" ") && strings.Contains(notes, "observed=(absent)") {
				t.Errorf("%s should not be reported as missing; got notes=%q", present, notes)
			}
		}
	}
}

func TestSecurityHeaders_DisclosureEmittedAsLow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.49 (Debian)")
		w.Header().Set("X-Powered-By", "PHP/7.4.3")
		w.WriteHeader(200)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	findings, _, _ := NewSecurityHeaders().Run(ctx, newTestClient(t), engine.Endpoint{URL: srv.URL})

	sawServer, sawPowered := false, false
	for _, f := range findings {
		if len(f.Evidence) == 0 {
			continue
		}
		notes := f.Evidence[0].Notes
		if strings.Contains(notes, "header=Server ") {
			if f.Severity != "LOW" {
				t.Errorf("Server disclosure should be LOW, got %s", f.Severity)
			}
			if !strings.Contains(f.Evidence[0].Snippet, "Apache/2.4.49") {
				t.Errorf("expected snippet to carry observed value, got %q", f.Evidence[0].Snippet)
			}
			sawServer = true
		}
		if strings.Contains(notes, "header=X-Powered-By ") {
			if f.Severity != "LOW" {
				t.Errorf("X-Powered-By disclosure should be LOW, got %s", f.Severity)
			}
			sawPowered = true
		}
	}
	if !sawServer || !sawPowered {
		t.Fatalf("expected both Server and X-Powered-By disclosures; server=%v xpb=%v", sawServer, sawPowered)
	}
}
