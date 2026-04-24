package report

import "regexp"

// RedactSensitive scrubs obvious secrets from free-form text that's
// about to be rendered into a human-facing report (text terminal +
// HTML dashboard). The goal is to keep evidence snippets useful for
// triage while never exposing session cookies, bearer tokens, JWTs,
// or common credential-like query/body values in a shareable report.
//
// Machine outputs (JSON, SARIF, CSV) are left alone on purpose —
// those feed triage tooling that may legitimately need the raw value.
//
// The function is conservative: anything that doesn't match one of
// the patterns below is returned unchanged. When a match does fire,
// the captured value is replaced with `***` so the surrounding
// context (cookie name, header key, parameter name) remains
// readable.
func RedactSensitive(s string) string {
	if s == "" {
		return s
	}
	out := s
	for _, r := range redactors {
		out = r.re.ReplaceAllString(out, r.repl)
	}
	return out
}

type redactor struct {
	re   *regexp.Regexp
	repl string
}

// The pattern set deliberately bounds what we'll touch. Each entry
// captures the key/prefix and replaces only the sensitive value.
//
//   - Set-Cookie: name=value; attributes...  → name=***
//   - Cookie: name=value; name2=value2       → name=***; name2=***
//   - Authorization: Bearer <token>          → Bearer ***
//   - Authorization: Basic <b64>             → Basic ***
//   - key=value pairs for known credential-ish names
//     (password/passwd/pwd/token/access_token/refresh_token/
//      api_key/apikey/secret)                → key=***
//   - standalone JWT-shaped strings          → eyJ***.***.***
//
// Patterns are case-insensitive where the header / key naming is
// conventional (cookies are spec-case-sensitive but we treat them
// loosely here — the noise cost is low, the safety win is real).
var redactors = []redactor{
	{
		re:   regexp.MustCompile(`(?i)(Set-Cookie:\s*[A-Za-z0-9_\-]+)=[^\s;]+`),
		repl: `$1=***`,
	},
	{
		// Match "Cookie:" only when it's at line start or
		// preceded by a non-dash character. Prevents the rule
		// from chewing the "Cookie:" substring inside an
		// already-redacted "Set-Cookie:" line. Go's RE2 has no
		// lookbehind, so we use a one-char capture to keep the
		// preceding byte.
		re:   regexp.MustCompile(`(?im)(^|[^-])(Cookie:\s*)([^\n\r]+)`),
		repl: `${1}${2}[redacted]`,
	},
	{
		re:   regexp.MustCompile(`(?i)(Authorization:\s*Bearer\s+)[^\s"']+`),
		repl: `${1}***`,
	},
	{
		re:   regexp.MustCompile(`(?i)(Authorization:\s*Basic\s+)[^\s"']+`),
		repl: `${1}***`,
	},
	{
		re:   regexp.MustCompile(`(?i)\bBearer\s+eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*`),
		repl: `Bearer ***`,
	},
	{
		// Credential-ish key=value in query strings, form bodies,
		// or log lines. Value ends at the next ampersand / space /
		// quote / semicolon so we don't chew through adjacent data.
		re:   regexp.MustCompile(`(?i)\b(password|passwd|pwd|token|access_token|refresh_token|id_token|api[_-]?key|apikey|secret|session_id|sessionid|phpsessid|jsessionid)\s*[:=]\s*[^&\s";]+`),
		repl: `$1=***`,
	},
	{
		// Standalone JWTs (not preceded by Bearer) — common in JSON
		// bodies. Kept last so the Bearer rule above gets first
		// crack at the same string.
		re:   regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*`),
		repl: `eyJ***.***.***`,
	},
}

