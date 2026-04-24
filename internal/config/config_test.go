package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseArgs_BasicTargetAndTimeout(t *testing.T) {
	cfg, err := ParseArgs([]string{"--target", "example.com", "--timeout", "90s"})
	if err != nil {
		t.Fatalf("ParseArgs error: %v", err)
	}
	if cfg.Target == "" {
		t.Fatalf("expected target")
	}
	if cfg.Timeout.Seconds() != 90 {
		t.Fatalf("expected timeout 90s, got %s", cfg.Timeout)
	}
}

func TestParseArgs_LegacyAliases(t *testing.T) {
	cfg, err := ParseArgs([]string{"-host", "example.com", "-maxtime", "60", "-Format", "htm"})
	if err != nil {
		t.Fatalf("ParseArgs error: %v", err)
	}
	if cfg.Target == "" {
		t.Fatalf("expected target via -host")
	}
	if cfg.Timeout.Seconds() != 60 {
		t.Fatalf("expected timeout 60s, got %s", cfg.Timeout)
	}
	if cfg.Output != "html" {
		t.Fatalf("expected html format, got %s", cfg.Output)
	}
}

func TestParseArgs_AddHeadersAndPause(t *testing.T) {
	cfg, err := ParseArgs([]string{
		"--target", "http://example.com",
		"-Add-header", "X-Test: one",
		"-Add-header", "X-Trace: two",
		"-Pause", "2",
	})
	if err != nil {
		t.Fatalf("ParseArgs error: %v", err)
	}
	if len(cfg.AddHeaders) != 2 {
		t.Fatalf("expected 2 headers, got %d", len(cfg.AddHeaders))
	}
	if cfg.RPS <= 0 {
		t.Fatalf("expected pause to map to rps, got %f", cfg.RPS)
	}
}

func TestParseArgs_DiscoveryDB(t *testing.T) {
	cfg, err := ParseArgs([]string{
		"--target", "http://example.com",
		"--discovery-db", "./wordlists/common.txt,./db_tests",
	})
	if err != nil {
		t.Fatalf("ParseArgs error: %v", err)
	}
	if cfg.DiscoveryDB != "./wordlists/common.txt,./db_tests" {
		t.Fatalf("unexpected discovery db value: %q", cfg.DiscoveryDB)
	}
}

func TestParseArgs_WordlistAlias(t *testing.T) {
	cfg, err := ParseArgs([]string{
		"--target", "http://example.com",
		"--wordlist", "./wordlist/wordlist.txt",
	})
	if err != nil {
		t.Fatalf("ParseArgs error: %v", err)
	}
	if cfg.DiscoveryDB != "./wordlist/wordlist.txt" {
		t.Fatalf("--wordlist did not populate DiscoveryDB: %q", cfg.DiscoveryDB)
	}
}

func TestParseArgs_ProfileAggressiveAlias(t *testing.T) {
	cfg, err := ParseArgs([]string{"--target", "http://example.com", "-A"})
	if err != nil {
		t.Fatalf("ParseArgs error: %v", err)
	}
	if cfg.Profile != "aggressive" {
		t.Fatalf("expected aggressive profile, got %q", cfg.Profile)
	}
	if !cfg.Searchsploit {
		t.Fatalf("expected searchsploit enabled in aggressive profile")
	}
	if cfg.Threads <= 50 {
		t.Fatalf("expected boosted threads in aggressive profile, got %d", cfg.Threads)
	}
}

func TestParseArgs_ProfileSafe(t *testing.T) {
	// `safe` is a legacy alias for `stealth`. Both --profile safe and
	// -S should resolve to stealth with the stealth profile's defaults
	// (5 threads, 2 rps, 500 req budget).
	cfg, err := ParseArgs([]string{"--target", "http://example.com", "--profile", "safe"})
	if err != nil {
		t.Fatalf("ParseArgs error: %v", err)
	}
	if cfg.Profile != "stealth" {
		t.Fatalf("expected safe profile to alias to stealth, got %q", cfg.Profile)
	}
	if cfg.RPS != 2 {
		t.Fatalf("expected stealth-alias rps=2, got %v", cfg.RPS)
	}
	if cfg.Threads != 5 {
		t.Fatalf("expected stealth-alias threads=5, got %d", cfg.Threads)
	}
}

func TestParseArgs_SearchsploitDefaultEnabled(t *testing.T) {
	cfg, err := ParseArgs([]string{"--target", "http://example.com"})
	if err != nil {
		t.Fatalf("ParseArgs error: %v", err)
	}
	if !cfg.Searchsploit {
		t.Fatalf("expected searchsploit enabled by default")
	}
}

func TestParseArgs_NoSearchsploit(t *testing.T) {
	cfg, err := ParseArgs([]string{"--target", "http://example.com", "--no-searchsploit"})
	if err != nil {
		t.Fatalf("ParseArgs error: %v", err)
	}
	if cfg.Searchsploit {
		t.Fatalf("expected searchsploit disabled with --no-searchsploit")
	}
}

func TestParseArgs_AuthFlags(t *testing.T) {
	cfg, err := ParseArgs([]string{
		"--target", "http://example.com",
		"--auth-header", "X-Auth: yes",
		"--cookie", "a=b; c=d",
		"--bearer-token", "tok123",
	})
	if err != nil {
		t.Fatalf("ParseArgs error: %v", err)
	}
	joined := strings.Join(cfg.AddHeaders, "\n")
	for _, want := range []string{"X-Auth: yes", "Cookie: a=b; c=d", "Authorization: Bearer tok123"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected merged header %q in %q", want, joined)
		}
	}
}

func TestParseArgs_CookieFile(t *testing.T) {
	td := t.TempDir()
	cf := filepath.Join(td, "cookies.txt")
	content := ".example.com\tTRUE\t/\tFALSE\t0\tPHPSESSID\tabc123\n"
	if err := os.WriteFile(cf, []byte(content), 0o644); err != nil {
		t.Fatalf("write cookie file: %v", err)
	}
	cfg, err := ParseArgs([]string{"--target", "http://example.com", "--cookie-file", cf})
	if err != nil {
		t.Fatalf("ParseArgs error: %v", err)
	}
	joined := strings.Join(cfg.AddHeaders, "\n")
	if !strings.Contains(joined, "Cookie: PHPSESSID=abc123") {
		t.Fatalf("expected cookie header from file, got %q", joined)
	}
}

func TestParseArgs_AuthProfileFile(t *testing.T) {
	td := t.TempDir()
	p := filepath.Join(td, "auth.yaml")
	body := "headers:\n  - \"X-Role: tester\"\ncookie: sid=xyz\n"
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatalf("write auth profile: %v", err)
	}
	cfg, err := ParseArgs([]string{"--target", "http://example.com", "--auth-profile", p})
	if err != nil {
		t.Fatalf("ParseArgs error: %v", err)
	}
	joined := strings.Join(cfg.AddHeaders, "\n")
	if !strings.Contains(joined, "X-Role: tester") || !strings.Contains(joined, "Cookie: sid=xyz") {
		t.Fatalf("expected auth profile headers merged, got %q", joined)
	}
}

func TestParseArgs_AuthRequired(t *testing.T) {
	_, err := ParseArgs([]string{"--target", "http://example.com", "--auth-required"})
	if err == nil {
		t.Fatalf("expected auth-required to fail without auth headers")
	}
}

func TestParseArgs_AuthPrecedence(t *testing.T) {
	td := t.TempDir()
	p := filepath.Join(td, "auth.yaml")
	body := "headers:\n  - \"Authorization: Bearer profileToken\"\n"
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatalf("write auth profile: %v", err)
	}
	cfg, err := ParseArgs([]string{
		"--target", "http://example.com",
		"-Add-header", "Authorization: Bearer legacyToken",
		"--auth-profile", p,
		"--bearer-token", "explicitToken",
	})
	if err != nil {
		t.Fatalf("ParseArgs error: %v", err)
	}
	last := ""
	for _, h := range cfg.AddHeaders {
		if strings.HasPrefix(strings.ToLower(h), "authorization:") {
			last = h
		}
	}
	if !strings.Contains(last, "explicitToken") {
		t.Fatalf("expected explicit auth to win precedence, got %q", last)
	}
}

func TestParseArgs_InvalidHeader(t *testing.T) {
	_, err := ParseArgs([]string{"--target", "http://example.com", "--auth-header", "InvalidHeaderValue"})
	if err == nil {
		t.Fatalf("expected invalid auth-header parse error")
	}
}

func TestParseArgs_LoginJSONBody(t *testing.T) {
	cfg, err := ParseArgs([]string{
		"--target", "http://example.com",
		"--login-url", "http://example.com/auth",
		"--login-user", "alice",
		"--login-pass", "s3cret",
		"--login-json", `{"email":"{{user}}","password":"{{pass}}"}`,
	})
	if err != nil {
		t.Fatalf("ParseArgs error: %v", err)
	}
	if cfg.LoginJSON == "" {
		t.Fatalf("LoginJSON should be captured")
	}
	if cfg.LoginData != "" {
		t.Fatalf("LoginData should be empty")
	}
}

func TestParseArgs_LoginDataBody(t *testing.T) {
	cfg, err := ParseArgs([]string{
		"--target", "http://example.com",
		"--login-url", "http://example.com/auth",
		"--login-user", "alice",
		"--login-pass", "s3cret",
		"--login-data", "u={{user}}&p={{pass}}",
	})
	if err != nil {
		t.Fatalf("ParseArgs error: %v", err)
	}
	if cfg.LoginData == "" {
		t.Fatalf("LoginData should be captured")
	}
}

func TestParseArgs_LoginDataAndJSONMutuallyExclusive(t *testing.T) {
	_, err := ParseArgs([]string{
		"--target", "http://example.com",
		"--login-url", "http://example.com/auth",
		"--login-user", "alice",
		"--login-pass", "s3cret",
		"--login-data", "u={{user}}",
		"--login-json", `{}`,
	})
	if err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("expected mutually-exclusive error, got: %v", err)
	}
}

func TestParseArgs_LoginTemplateWithoutCreds(t *testing.T) {
	// Templates may embed creds, so creds are optional when a
	// template is supplied.
	cfg, err := ParseArgs([]string{
		"--target", "http://example.com",
		"--login-url", "http://example.com/auth",
		"--login-json", `{"token":"baked-in"}`,
	})
	if err != nil {
		t.Fatalf("ParseArgs error: %v", err)
	}
	if cfg.LoginJSON == "" {
		t.Fatalf("LoginJSON should be captured")
	}
}

func TestParseArgs_AuthCookieFoldsIntoHeaders(t *testing.T) {
	cfg, err := ParseArgs([]string{
		"--target", "http://example.com",
		"--auth-cookie", "session=abc",
		"--auth-cookie", "xsrf=def",
	})
	if err != nil {
		t.Fatalf("ParseArgs error: %v", err)
	}
	var got string
	for _, h := range cfg.AddHeaders {
		if strings.HasPrefix(strings.ToLower(h), "cookie:") {
			got = h
			break
		}
	}
	if got == "" {
		t.Fatalf("expected a Cookie header, have: %v", cfg.AddHeaders)
	}
	if !strings.Contains(got, "session=abc") || !strings.Contains(got, "xsrf=def") {
		t.Fatalf("cookie header missing entries: %q", got)
	}
}

func TestParseArgs_HeadlessFlag(t *testing.T) {
	cfg, err := ParseArgs([]string{"--target", "http://example.com"})
	if err != nil {
		t.Fatalf("ParseArgs error: %v", err)
	}
	if cfg.Headless {
		t.Fatalf("Headless should default off")
	}
	cfg, err = ParseArgs([]string{"--target", "http://example.com", "--headless"})
	if err != nil {
		t.Fatalf("ParseArgs error: %v", err)
	}
	if !cfg.Headless {
		t.Fatalf("--headless should enable Headless")
	}
}

func TestParseArgs_InvalidCookieFileLine(t *testing.T) {
	td := t.TempDir()
	cf := filepath.Join(td, "badcookies.txt")
	if err := os.WriteFile(cf, []byte("broken-line"), 0o644); err != nil {
		t.Fatalf("write bad cookie file: %v", err)
	}
	_, err := ParseArgs([]string{"--target", "http://example.com", "--cookie-file", cf})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "line") {
		t.Fatalf("expected line-level cookie file error, got: %v", err)
	}
}

