package httpx

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"
)

// makeJWT builds a syntactically valid JWT with the supplied claims.
// Signature segment is intentionally empty — we never verify it here.
func makeJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	hdr := map[string]any{"alg": "HS256", "typ": "JWT"}
	hb, _ := json.Marshal(hdr)
	cb, _ := json.Marshal(claims)
	return fmt.Sprintf("%s.%s.%s",
		base64.RawURLEncoding.EncodeToString(hb),
		base64.RawURLEncoding.EncodeToString(cb),
		"sig",
	)
}

func TestIsJWT_AcceptsValidTokens(t *testing.T) {
	tok := makeJWT(t, map[string]any{"sub": "alice"})
	if !isJWT(tok) {
		t.Fatalf("expected %q to be recognised as a JWT", tok)
	}
}

func TestIsJWT_RejectsRandomStrings(t *testing.T) {
	cases := []string{
		"",
		"abc.def.ghi",           // not base64url
		"eyJ.eyJ",                // missing third segment
		"eyJhbGciOiJIUzI1NiJ9..", // payload not JSON
	}
	for _, s := range cases {
		if isJWT(s) {
			t.Fatalf("expected %q to be rejected", s)
		}
	}
}

func TestJwtExp_ReadsEpochClaim(t *testing.T) {
	want := time.Now().Add(time.Hour).Unix()
	tok := makeJWT(t, map[string]any{"exp": want})
	if got := jwtExp(tok); got != want {
		t.Fatalf("jwtExp = %d, want %d", got, want)
	}
}

func TestJwtExp_ZeroWhenMissing(t *testing.T) {
	tok := makeJWT(t, map[string]any{"sub": "alice"})
	if got := jwtExp(tok); got != 0 {
		t.Fatalf("jwtExp = %d, want 0 for missing exp claim", got)
	}
}

func TestExtractJWT_FromAuthorizationHeader(t *testing.T) {
	tok := makeJWT(t, map[string]any{"sub": "alice"})
	h := http.Header{}
	h.Set("Authorization", "Bearer "+tok)
	if got := extractJWT(h, nil); got != tok {
		t.Fatalf("got %q, want %q", got, tok)
	}
}

func TestExtractJWT_FromJSONBody(t *testing.T) {
	tok := makeJWT(t, map[string]any{"sub": "alice"})
	body := []byte(fmt.Sprintf(`{"access_token":%q,"refresh_token":"r"}`, tok))
	if got := extractJWT(nil, body); got != tok {
		t.Fatalf("got %q, want %q", got, tok)
	}
}

func TestExtractJWT_FromNestedJSONBody(t *testing.T) {
	tok := makeJWT(t, map[string]any{"sub": "alice"})
	body := []byte(fmt.Sprintf(`{"data":{"token":%q}}`, tok))
	if got := extractJWT(nil, body); got != tok {
		t.Fatalf("got %q, want %q", got, tok)
	}
}

func TestExtractJWT_FromSetCookie(t *testing.T) {
	tok := makeJWT(t, map[string]any{"sub": "alice"})
	h := http.Header{}
	h.Add("Set-Cookie", "jwt="+tok+"; Path=/")
	if got := extractJWT(h, nil); got != tok {
		t.Fatalf("got %q, want %q", got, tok)
	}
}

func TestExtractJWT_NoMatch(t *testing.T) {
	if got := extractJWT(nil, []byte(`{"error":"nope"}`)); got != "" {
		t.Fatalf("expected empty, got %q", got)
	}
}
