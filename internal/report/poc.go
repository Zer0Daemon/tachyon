package report

// poc.go
//
// Builds reproduction artefacts for a finding. Called during
// BakeResults so every downstream renderer (text, HTML, SARIF,
// pentest-html, pentest-md) gets the same PoC fields populated.
//
// Three artefacts per finding:
//
//   Curl      — a shell-ready one-liner. Properly quoted for bash/zsh.
//               Preserves method, headers, body, injected parameter.
//
//   RawHTTP   — the full HTTP/1.1 wire request. Paste into Burp
//               Repeater, run, done.
//
//   Expected  — human-readable description of "what to look for" in
//               the response. Derived from the check ID + evidence.
//
// Findings without a request (discovery-only) or without enough
// context to reproduce (chain findings) get an empty Reproduction.
// Renderers must tolerate nil / empty fields.

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/Zer0Daemon/tachyon/types"
)

// BuildReproduction produces a *types.Reproduction for a finding.
// Returns nil when the finding can't meaningfully be reproduced
// (missing URL, discovery-only, synthetic chain finding, etc.).
func BuildReproduction(f types.Finding) *types.Reproduction {
	u := strings.TrimSpace(f.Request.URL)
	if u == "" {
		return nil
	}
	// Chain findings (CH-xxx) reference components and don't have
	// a single reproducible request of their own.
	if strings.HasPrefix(strings.ToUpper(f.VulnerabilityID), "CH-") {
		return nil
	}

	method := strings.ToUpper(strings.TrimSpace(f.Request.Method))
	if method == "" {
		method = "GET"
	}

	repro := &types.Reproduction{
		Curl:     buildCurl(method, u, f.Request.Headers, f.Request.Body),
		RawHTTP:  buildRawHTTP(method, u, f.Request.Headers, f.Request.Body),
		Expected: buildExpected(f),
	}
	return repro
}

// ---------------------------------------------------------------------------
// curl renderer
// ---------------------------------------------------------------------------

// buildCurl produces a single-line curl command safe to paste into
// bash / zsh. Uses single quotes for arguments to minimise shell
// escaping. Long header lists break into multiple -H flags.
func buildCurl(method, rawURL string, headers map[string]string, body string) string {
	var b strings.Builder
	b.WriteString("curl")

	// -i shows response headers (useful for open redirect etc.)
	b.WriteString(" -i")

	// -s so the progress meter doesn't muddy paste output
	b.WriteString(" -s")

	// Method
	if method != "GET" {
		b.WriteString(" -X ")
		b.WriteString(method)
	}

	// Headers — sort for deterministic output
	if len(headers) > 0 {
		keys := make([]string, 0, len(headers))
		for k := range headers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := headers[k]
			b.WriteString(" -H ")
			b.WriteString(shellQuote(k + ": " + v))
		}
	}

	// Body
	if body != "" {
		if method == "GET" {
			// curl --data-urlencode coerces to POST, but at GET-time
			// the body probably belongs to a framework that accepts
			// it. Emit as --data-raw and flag the method.
			b.WriteString(" --data-raw ")
		} else {
			b.WriteString(" --data-raw ")
		}
		b.WriteString(shellQuote(body))
	}

	// URL last — conventional, also means a careless tail-edit
	// doesn't break flag parsing.
	b.WriteString(" ")
	b.WriteString(shellQuote(rawURL))

	return b.String()
}

// shellQuote wraps s in single quotes, escaping any embedded single
// quotes by closing-quoting-inserting-reopening: foo'bar → 'foo'\''bar'
func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	// Fast path for strings that need no quoting — alphanumeric
	// plus a conservative set of safe characters.
	if isShellSafe(s) {
		return s
	}
	var b strings.Builder
	b.WriteByte('\'')
	for i := 0; i < len(s); i++ {
		if s[i] == '\'' {
			b.WriteString(`'\''`)
			continue
		}
		b.WriteByte(s[i])
	}
	b.WriteByte('\'')
	return b.String()
}

func isShellSafe(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
		case c == '-' || c == '_' || c == '.' || c == '/' || c == ':':
		default:
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// raw HTTP renderer
// ---------------------------------------------------------------------------

// buildRawHTTP formats the request as an HTTP/1.1 wire message.
// Output is deliberately vanilla so it works with Burp Repeater,
// `nc`, and similar tools.
func buildRawHTTP(method, rawURL string, headers map[string]string, body string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	path := u.Path
	if path == "" {
		path = "/"
	}
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", method, path)
	fmt.Fprintf(&b, "Host: %s\r\n", u.Host)

	// Ensure a few defaults so the request works in Burp without edits.
	hasUA := false
	hasAccept := false
	hasConn := false
	hasCT := false
	if headers != nil {
		keys := make([]string, 0, len(headers))
		for k := range headers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			lk := strings.ToLower(k)
			switch lk {
			case "host":
				continue // already emitted
			case "user-agent":
				hasUA = true
			case "accept":
				hasAccept = true
			case "connection":
				hasConn = true
			case "content-type":
				hasCT = true
			}
			fmt.Fprintf(&b, "%s: %s\r\n", k, headers[k])
		}
	}
	if !hasUA {
		b.WriteString("User-Agent: TachyonScanner/1.0\r\n")
	}
	if !hasAccept {
		b.WriteString("Accept: */*\r\n")
	}
	if !hasConn {
		b.WriteString("Connection: close\r\n")
	}
	if body != "" {
		if !hasCT {
			b.WriteString("Content-Type: application/x-www-form-urlencoded\r\n")
		}
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
	}
	b.WriteString("\r\n")
	if body != "" {
		b.WriteString(body)
	}
	return b.String()
}

// ---------------------------------------------------------------------------
// Expected-response indicator
// ---------------------------------------------------------------------------

// buildExpected returns a human-readable "what success looks like"
// for this finding. Check-ID driven, with evidence-specific detail
// pulled in when available.
func buildExpected(f types.Finding) string {
	id := strings.ToUpper(strings.TrimSpace(f.VulnerabilityID))
	// Default: pull the matched fingerprint out of evidence notes.
	fingerprint := extractFingerprint(f)

	switch id {
	case "S-001":
		if fingerprint != "" {
			return "Response body contains a SQL error fragment (e.g. " + fingerprint + "). Status code or response length may also differ significantly from a benign request."
		}
		return "Response body contains a SQL error message, or status/length differs significantly from a benign request sent to the same parameter."
	case "S-002":
		return "Response time exceeds the baseline by approximately the injected sleep duration (3+ seconds). Response body should otherwise be similar to a benign request."
	case "X-001":
		return "Response body contains the injected marker unescaped in an HTML-script, attribute, or text context — confirming the payload is interpreted by the browser rather than treated as data."
	case "T-001":
		if fingerprint != "" {
			return "Response body contains file content — specifically the fingerprint '" + fingerprint + "' — that could only be present if the target read an arbitrary file from disk."
		}
		return "Response body contains file content (e.g. '/etc/passwd' entries, '[fonts]' from win.ini, etc.) that only appears if the target read the requested file from disk."
	case "R-001":
		return "Response is a 30x redirect (or HTML meta-refresh) whose Location points at the canary host — proving the parameter controls the redirect destination without host validation."
	case "I-001":
		return "Response body contains the evaluated arithmetic result (e.g. '49' for a 7*7 payload) AND does NOT contain the raw template expression — confirming server-side evaluation rather than reflection."
	case "C-002":
		return "Response time exceeds the baseline by approximately the sleep duration (4 seconds). Unlike blind SQLi, the body should otherwise be identical to a benign request."
	case "G-001":
		return "The URL returns a 200 status and body containing Git metadata markers ('[core]', 'ref: refs/heads/', binary pack headers, etc.)."
	}
	// Generic fallback — use evidence notes as best-effort.
	if fingerprint != "" {
		return "Response matches the fingerprint: " + fingerprint
	}
	return ""
}

// extractFingerprint pulls a matched-fingerprint or matched-pattern
// string out of evidence notes. Evidence notes follow an informal
// `key=value` convention; we look for a few known keys.
func extractFingerprint(f types.Finding) string {
	wantKeys := []string{"matched_fingerprint", "canary", "fingerprint", "match", "indicator"}
	for _, ev := range f.Evidence {
		for _, k := range wantKeys {
			if v := extractNoteValue(ev.Notes, k); v != "" {
				return v
			}
		}
	}
	return ""
}

// extractNoteValue looks for `key=value` or `key="value"` in a note
// string and returns the value. Handles spaces before the key and
// both quote styles.
func extractNoteValue(notes, key string) string {
	lower := strings.ToLower(notes)
	lkey := strings.ToLower(key) + "="
	i := strings.Index(lower, lkey)
	if i < 0 {
		return ""
	}
	raw := notes[i+len(lkey):]
	if raw == "" {
		return ""
	}
	// Quoted?
	if raw[0] == '"' || raw[0] == '\'' {
		q := raw[0]
		end := strings.IndexByte(raw[1:], q)
		if end < 0 {
			return strings.TrimSpace(raw[1:])
		}
		return raw[1 : 1+end]
	}
	// Unquoted — up to whitespace.
	end := strings.IndexAny(raw, " \t\n")
	if end < 0 {
		return strings.TrimSpace(raw)
	}
	return strings.TrimSpace(raw[:end])
}
