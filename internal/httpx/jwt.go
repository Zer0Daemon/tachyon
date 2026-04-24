package httpx

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
)

// jwtPattern matches the rough shape of a JWT (three dot-separated
// base64url segments). The prefix `eyJ` is the base64 of `{"` — every
// JWT header starts that way because it's a JSON object. This guards
// us from matching unrelated tokens and is cheap to substring-check
// before falling through to isJWT for real validation.
var jwtPattern = regexp.MustCompile(`eyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*`)

// jsonTokenKeys is the set of field names we probe when the login
// response is a JSON object. Ordered by ubiquity — most apps return
// "token" or "access_token".
var jsonTokenKeys = []string{"token", "access_token", "jwt", "id_token", "bearer", "accessToken", "idToken"}

// extractJWT scans an HTTP response's headers and body for a JWT and
// returns the first one it can confirm parses. Priority order:
//
//  1. Authorization: Bearer <tok> echoed by the server (rotation)
//  2. Set-Cookie values (some apps set the JWT as a cookie)
//  3. Known JSON fields in the body (token/access_token/etc.)
//  4. Raw regex scan over the body as a last resort
//
// Empty string means no JWT was seen.
func extractJWT(header http.Header, body []byte) string {
	if header != nil {
		if a := strings.TrimSpace(header.Get("Authorization")); strings.HasPrefix(a, "Bearer ") {
			tok := strings.TrimSpace(strings.TrimPrefix(a, "Bearer "))
			if isJWT(tok) {
				return tok
			}
		}
		for _, sc := range header.Values("Set-Cookie") {
			for _, m := range jwtPattern.FindAllString(sc, -1) {
				if isJWT(m) {
					return m
				}
			}
		}
	}

	if tok := extractJWTFromJSON(body); tok != "" {
		return tok
	}

	// Last-ditch: full-body regex scan. Only engages when the body
	// contains the literal `eyJ` prefix so we don't spend cycles
	// running the regex on unrelated responses.
	if len(body) == 0 || !bytes.Contains(body, []byte("eyJ")) {
		return ""
	}
	if m := jwtPattern.Find(body); m != nil {
		s := string(m)
		if isJWT(s) {
			return s
		}
	}
	return ""
}

// extractJWTFromJSON walks known top-level + nested auth keys in the
// body and returns the first JWT-shaped value. Handles both
// `{"token": "..."}` and `{"data": {"access_token": "..."}}` shapes.
func extractJWTFromJSON(body []byte) string {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ""
	}
	var root map[string]any
	if err := json.Unmarshal(trimmed, &root); err != nil {
		return ""
	}
	if tok := pickJWTKey(root); tok != "" {
		return tok
	}
	// One-level descent — covers the common `{"data": {...}}` shape
	// without opening the door to unbounded recursion.
	for _, v := range root {
		if nested, ok := v.(map[string]any); ok {
			if tok := pickJWTKey(nested); tok != "" {
				return tok
			}
		}
	}
	return ""
}

func pickJWTKey(m map[string]any) string {
	for _, k := range jsonTokenKeys {
		if v, ok := m[k].(string); ok && isJWT(v) {
			return v
		}
	}
	return ""
}

// isJWT validates that s is a well-formed JWT: three dot-separated
// base64url segments with the first two decoding to parsable JSON
// and the header carrying an `alg` claim. This is intentionally
// stricter than the regex so random base64-shaped strings don't get
// adopted as the scan's auth token.
func isJWT(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return false
	}
	hdr, err := decodeJWTSegment(parts[0])
	if err != nil {
		return false
	}
	var hdrObj map[string]any
	if err := json.Unmarshal(hdr, &hdrObj); err != nil {
		return false
	}
	if _, ok := hdrObj["alg"]; !ok {
		return false
	}
	payload, err := decodeJWTSegment(parts[1])
	if err != nil {
		return false
	}
	var payloadObj map[string]any
	if err := json.Unmarshal(payload, &payloadObj); err != nil {
		return false
	}
	return true
}

// decodeJWTSegment tolerates both RawURL (the spec) and padded URL
// encodings — real-world JWTs sometimes arrive with padding.
func decodeJWTSegment(seg string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(seg); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(seg)
}

// jwtExp returns the Unix-seconds `exp` claim from token, or 0 when
// the token has no exp or can't be parsed. Used for proactive
// refresh: when the current token is within the refresh window, the
// client triggers a re-login ahead of the next request.
func jwtExp(token string) int64 {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return 0
	}
	b, err := decodeJWTSegment(parts[1])
	if err != nil {
		return 0
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return 0
	}
	switch v := m["exp"].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case json.Number:
		n, _ := v.Int64()
		return n
	}
	return 0
}
