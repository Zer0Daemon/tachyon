package report

import (
	"strings"
	"testing"
)

func TestRedactSensitive_CookieHeader(t *testing.T) {
	got := RedactSensitive("Cookie: SESSION=abc123; csrftoken=zzz")
	if strings.Contains(got, "abc123") || strings.Contains(got, "csrftoken=zzz") {
		t.Fatalf("Cookie values not redacted: %q", got)
	}
	if !strings.Contains(strings.ToLower(got), "cookie:") {
		t.Fatalf("Cookie header prefix lost: %q", got)
	}
}

func TestRedactSensitive_SetCookieHeader(t *testing.T) {
	got := RedactSensitive("Set-Cookie: SESSION=abc123; Path=/; HttpOnly")
	if strings.Contains(got, "abc123") {
		t.Fatalf("Set-Cookie value not redacted: %q", got)
	}
	if !strings.Contains(got, "HttpOnly") {
		t.Fatalf("Set-Cookie attributes should be preserved: %q", got)
	}
	if !strings.Contains(got, "SESSION=***") {
		t.Fatalf("cookie name should be preserved with masked value: %q", got)
	}
}

func TestRedactSensitive_BearerToken(t *testing.T) {
	got := RedactSensitive("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.signature")
	if strings.Contains(got, "eyJhbGciOiJIUzI1NiJ9.payload.signature") {
		t.Fatalf("Bearer token not redacted: %q", got)
	}
	if !strings.Contains(got, "Bearer ***") {
		t.Fatalf("Bearer prefix lost: %q", got)
	}
}

func TestRedactSensitive_BasicAuth(t *testing.T) {
	got := RedactSensitive("Authorization: Basic dXNlcjpwYXNz")
	if strings.Contains(got, "dXNlcjpwYXNz") {
		t.Fatalf("Basic credentials not redacted: %q", got)
	}
	if !strings.Contains(got, "Basic ***") {
		t.Fatalf("Basic prefix lost: %q", got)
	}
}

func TestRedactSensitive_StandaloneJWT(t *testing.T) {
	raw := `{"access_token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature","type":"Bearer"}`
	got := RedactSensitive(raw)
	if strings.Contains(got, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature") {
		t.Fatalf("standalone JWT not redacted: %q", got)
	}
	if !strings.Contains(got, "eyJ***") {
		t.Fatalf("redaction marker missing: %q", got)
	}
}

func TestRedactSensitive_CredentialKeys(t *testing.T) {
	cases := []struct {
		name string
		in   string
		mask string
	}{
		{"password", "login params: password=hunter2 user=alice", "password=***"},
		{"api_key", "debug: api_key=deadbeef", "api_key=***"},
		{"apikey", "apikey=abc123", "apikey=***"},
		{"access_token", "access_token=XYZ", "access_token=***"},
		{"sessionid", "sessionid=ABC123", "sessionid=***"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := RedactSensitive(c.in)
			if !strings.Contains(got, c.mask) {
				t.Fatalf("expected %q in redacted output, got %q", c.mask, got)
			}
		})
	}
}

func TestRedactSensitive_PreservesNonSensitive(t *testing.T) {
	cases := []string{
		"HTTP 200 · 18 bytes · ok",
		"param=q payload=<script>alert(1)</script>",
		"response contains marker=tachyon_abc123 payload=reflected",
	}
	for _, s := range cases {
		if RedactSensitive(s) != s {
			t.Fatalf("non-sensitive text altered: input=%q output=%q", s, RedactSensitive(s))
		}
	}
}

func TestRedactSensitive_EmptyInput(t *testing.T) {
	if RedactSensitive("") != "" {
		t.Fatalf("empty input should return empty")
	}
}
