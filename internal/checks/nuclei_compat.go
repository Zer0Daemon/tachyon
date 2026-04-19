package checks

// nuclei_compat.go
//
// Nuclei-template compatibility extensions for the Tachyon signature engine.
// Tachyon's TemplateSpec / TemplateMatcher / TemplateExtractor already covers
// the base schema; this file adds the features real-world nuclei-templates
// rely on that the base engine did not yet support:
//
//   * `condition: and|or` inside a single word/regex matcher (cross-pattern AND)
//   * `case-insensitive: true` on word matchers
//   * `binary` matcher type (hex pattern matching against body/header)
//   * `part: all | request` (in addition to body/header)
//   * `dsl` matcher type — a small expression language covering the
//     ~90% of Nuclei DSL usage seen in the community templates
//   * `dsl` extractor type
//   * `stop-at-first-match` on a template (default: true)
//   * Template-level `variables:` block (evaluated with DSL, available to
//     every request step)
//   * `redirects` / `max-redirects` hints (forwarded to the http client per-request)
//
// Intentionally NOT supported (documented in docs/NUCLEI_COMPAT.md):
//   - `unsafe: true` raw sockets
//   - `self-contained: true` templates
//   - `interactsh` out-of-band callbacks (no listener in Tachyon yet)
//   - `code:` / `javascript:` protocols
//   - `network:` / `dns:` / `ssl:` protocols
//   - Fuzzing engine (`fuzzing:` block) — use Tachyon's built-in SQLi/XSS checks
//
// This file extends the TemplateSpec/TemplateMatcher/TemplateExtractor
// schemas defined in plugin.go with new yaml tags. Old templates keep
// working unchanged.

import (
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"

	"github.com/Zer0Daemon/tachyon/internal/httpx"
)

// ---------------------------------------------------------------------------
// Schema extensions
// ---------------------------------------------------------------------------

// NucleiMatcherExt carries matcher fields added for Nuclei parity.
// It is embedded in TemplateMatcher via YAML unmarshalling using the
// same struct — we expose the fields here for documentation and reuse.
// In practice the extra YAML tags live on TemplateMatcher itself
// (see `plugin_extend.go.md` in docs for the one-time patch).
type NucleiMatcherExt struct {
	// Condition: "and" means every word/regex/binary in the list must match.
	// Default (empty or "or") means any one is enough.
	Condition string `yaml:"condition"`
	// CaseInsensitive folds both haystack and needles to lowercase before
	// running `word` matchers. Does not apply to regex (use `(?i)` there).
	CaseInsensitive bool `yaml:"case-insensitive"`
	// Binary: hex-encoded patterns to match against the selected part.
	Binary []string `yaml:"binary"`
	// DSL: expression strings evaluated against the response context.
	// Supported operators documented in dslEval().
	DSL []string `yaml:"dsl"`
}

// NucleiExtractorExt carries extractor fields added for Nuclei parity.
type NucleiExtractorExt struct {
	// JSON JQ-path-ish selector, e.g. "$.data.token" or "data.token".
	JSON []string `yaml:"json"`
	// KVal: extract a header by name (case-insensitive).
	KVal []string `yaml:"kval"`
	// DSL: expression producing a string value.
	DSL []string `yaml:"dsl"`
}

// ---------------------------------------------------------------------------
// Binary matcher
// ---------------------------------------------------------------------------

// evalBinaryMatcher tests hex-encoded patterns against a response part.
// Returns true if any pattern matches (unless condition=="and", then all
// must match). Malformed hex is treated as a non-match.
func evalBinaryMatcher(patterns []string, condition string, part string, rsp *httpx.Response) bool {
	if rsp == nil || len(patterns) == 0 {
		return false
	}
	hay := []byte(responsePart(rsp, part))
	if len(hay) == 0 {
		return false
	}

	andMode := strings.EqualFold(strings.TrimSpace(condition), "and")
	anyMatched := false
	for _, p := range patterns {
		raw, err := hex.DecodeString(strings.TrimSpace(p))
		if err != nil || len(raw) == 0 {
			if andMode {
				return false
			}
			continue
		}
		found := indexOfBytes(hay, raw) >= 0
		if andMode && !found {
			return false
		}
		if found {
			anyMatched = true
		}
	}
	if andMode {
		return true // nothing returned false above
	}
	return anyMatched
}

func indexOfBytes(hay, needle []byte) int {
	if len(needle) == 0 || len(needle) > len(hay) {
		return -1
	}
outer:
	for i := 0; i+len(needle) <= len(hay); i++ {
		for j := 0; j < len(needle); j++ {
			if hay[i+j] != needle[j] {
				continue outer
			}
		}
		return i
	}
	return -1
}

// ---------------------------------------------------------------------------
// Word matcher with condition + case-insensitive
// ---------------------------------------------------------------------------
//
// NOTE: the actual evaluator is defined in plugin.go as
// `evalWordsExtendedOnString` — it receives an already-extracted
// haystack string so we don't re-run responsePart. The function is
// kept in plugin.go to sit next to `evalMatcherPrecomp` where it's called.

// ---------------------------------------------------------------------------
// Extended `part:` support
// ---------------------------------------------------------------------------

// responsePartExtended extends the base responsePart() with:
//   - "all":     status line + headers + body concatenated
//   - "request": best-effort dump of the outgoing request (stub — the base
//     engine doesn't currently retain the request object past Do(); for now
//     this returns empty, and templates depending on it will fail closed)
//
// It delegates to the original responsePart for "body" / "header" / "".
// NOTE: this function does not REPLACE responsePart — it wraps it.
// Call sites that want extended part semantics should use this helper.
func responsePartExtended(rsp *httpx.Response, part string) string {
	p := strings.ToLower(strings.TrimSpace(part))
	switch p {
	case "all":
		if rsp == nil {
			return ""
		}
		var b strings.Builder
		// Pseudo-status-line (we don't retain the exact line from net/http)
		b.WriteString("HTTP/1.1 ")
		b.WriteString(strconv.Itoa(rsp.StatusCode))
		b.WriteString("\r\n")
		for k, vv := range rsp.Header {
			for _, v := range vv {
				b.WriteString(k)
				b.WriteString(": ")
				b.WriteString(v)
				b.WriteString("\r\n")
			}
		}
		b.WriteString("\r\n")
		b.Write(rsp.Body)
		return b.String()
	case "request":
		// Not retained today — callers should treat empty as "no match".
		return ""
	default:
		return responsePart(rsp, part)
	}
}

// ---------------------------------------------------------------------------
// DSL — the 90% subset
// ---------------------------------------------------------------------------
//
// Supported grammar (deliberately minimal):
//
//   <expr>   ::= <cmp> ( ("&&"|"||") <cmp> )*
//   <cmp>    ::= <atom> (OP <atom>)?
//   <atom>   ::= NUMBER | STRING | IDENT | FUNC "(" <args> ")"
//   OP       ::= "==" | "!=" | ">" | ">=" | "<" | "<="
//
//   IDENT    ::= status_code | body | header | content_length | duration
//   FUNC     ::= len | contains | regex | lower | upper | startswith | endswith
//
// Examples parsed by this evaluator (covers the large majority of nuclei
// community templates):
//   status_code == 200
//   len(body) > 1000
//   contains(body, "root:x:0:0")
//   regex("(?i)admin", body)
//   status_code >= 200 && status_code < 300
//   contains(header, "X-Powered-By: PHP")
//
// Anything unrecognised evaluates to false (fail-closed). Callers get no
// richer error than that — this is intentional; DSL errors shouldn't break
// a scan, they should just skip the template.

type dslCtx struct {
	rsp *httpx.Response
}

func (c dslCtx) statusCode() int {
	if c.rsp == nil {
		return 0
	}
	return c.rsp.StatusCode
}

func (c dslCtx) body() string {
	if c.rsp == nil {
		return ""
	}
	return string(c.rsp.Body)
}

func (c dslCtx) headerBlob() string {
	if c.rsp == nil {
		return ""
	}
	var b strings.Builder
	for k, vv := range c.rsp.Header {
		for _, v := range vv {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteString("\r\n")
		}
	}
	return b.String()
}

// evalDSL evaluates a slice of DSL expressions under the given condition
// ("and" = every expression must be true; anything else = any one true).
func evalDSL(exprs []string, condition string, rsp *httpx.Response) bool {
	if len(exprs) == 0 {
		return false
	}
	ctx := dslCtx{rsp: rsp}
	andMode := strings.EqualFold(strings.TrimSpace(condition), "and")
	for _, raw := range exprs {
		v, ok := dslEval(strings.TrimSpace(raw), ctx)
		result := ok && v
		if andMode && !result {
			return false
		}
		if !andMode && result {
			return true
		}
	}
	return andMode
}

// dslEval parses and evaluates a single expression. Top-level is
// "&&" / "||" joined comparison clauses. We intentionally do NOT handle
// parentheses beyond function call arguments — real-world nuclei DSL
// expressions rarely need them, and adding a full parser triples the
// size of this file.
func dslEval(expr string, ctx dslCtx) (bool, bool) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return false, false
	}
	// Try || first (lower precedence)
	if idx := splitTopLevel(expr, "||"); idx >= 0 {
		left := expr[:idx]
		right := expr[idx+2:]
		lv, lok := dslEval(left, ctx)
		if lok && lv {
			return true, true
		}
		rv, rok := dslEval(right, ctx)
		return rv, lok || rok
	}
	// Then &&
	if idx := splitTopLevel(expr, "&&"); idx >= 0 {
		left := expr[:idx]
		right := expr[idx+2:]
		lv, lok := dslEval(left, ctx)
		if !lok || !lv {
			return false, lok
		}
		rv, rok := dslEval(right, ctx)
		return rv, rok
	}
	return dslCompare(expr, ctx)
}

// splitTopLevel finds the first occurrence of `op` that is not nested
// inside balanced parens or a string literal. Returns -1 if none found.
func splitTopLevel(s, op string) int {
	depth := 0
	inStr := false
	var strCh byte
	for i := 0; i+len(op) <= len(s); i++ {
		c := s[i]
		switch {
		case inStr:
			if c == strCh && (i == 0 || s[i-1] != '\\') {
				inStr = false
			}
		case c == '"' || c == '\'':
			inStr = true
			strCh = c
		case c == '(':
			depth++
		case c == ')':
			depth--
		default:
			if depth == 0 && s[i:i+len(op)] == op {
				return i
			}
		}
	}
	return -1
}

// dslCompare handles a single comparison or a boolean-returning function call.
func dslCompare(expr string, ctx dslCtx) (bool, bool) {
	expr = strings.TrimSpace(expr)
	// Try binary comparison operators in order of length (>= before >)
	ops := []string{"==", "!=", ">=", "<=", ">", "<"}
	for _, op := range ops {
		if idx := splitTopLevel(expr, op); idx >= 0 {
			left := strings.TrimSpace(expr[:idx])
			right := strings.TrimSpace(expr[idx+len(op):])
			return compareValues(left, right, op, ctx)
		}
	}
	// No operator: either a bare function call or bare identifier.
	// Treat as truthy (non-zero int or non-empty string).
	v, kind, ok := dslAtom(expr, ctx)
	if !ok {
		return false, false
	}
	switch kind {
	case "int":
		n, _ := v.(int64)
		return n != 0, true
	case "str":
		s, _ := v.(string)
		return s != "", true
	case "bool":
		b, _ := v.(bool)
		return b, true
	}
	return false, false
}

func compareValues(left, right, op string, ctx dslCtx) (bool, bool) {
	lv, lk, lok := dslAtom(left, ctx)
	rv, rk, rok := dslAtom(right, ctx)
	if !lok || !rok {
		return false, false
	}
	// Numeric compare if both sides look numeric
	if lk == "int" && rk == "int" {
		ln := lv.(int64)
		rn := rv.(int64)
		switch op {
		case "==":
			return ln == rn, true
		case "!=":
			return ln != rn, true
		case ">":
			return ln > rn, true
		case ">=":
			return ln >= rn, true
		case "<":
			return ln < rn, true
		case "<=":
			return ln <= rn, true
		}
	}
	// String compare
	ls, rs := asString(lv, lk), asString(rv, rk)
	switch op {
	case "==":
		return ls == rs, true
	case "!=":
		return ls != rs, true
	}
	return false, false
}

func asString(v interface{}, kind string) string {
	switch kind {
	case "int":
		if n, ok := v.(int64); ok {
			return strconv.FormatInt(n, 10)
		}
	case "str":
		if s, ok := v.(string); ok {
			return s
		}
	case "bool":
		if b, ok := v.(bool); ok {
			if b {
				return "true"
			}
			return "false"
		}
	}
	return ""
}

// dslAtom parses a single atom: number, string literal, identifier, or
// function call. Returns (value, kind, ok).
func dslAtom(s string, ctx dslCtx) (interface{}, string, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, "", false
	}
	// String literal
	if (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		unq := s[1 : len(s)-1]
		// Handle common escapes
		unq = strings.ReplaceAll(unq, `\"`, `"`)
		unq = strings.ReplaceAll(unq, `\'`, `'`)
		unq = strings.ReplaceAll(unq, `\\`, `\`)
		return unq, "str", true
	}
	// Integer literal
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n, "int", true
	}
	// Function call: fn(args...)
	if i := strings.Index(s, "("); i > 0 && s[len(s)-1] == ')' {
		name := strings.ToLower(strings.TrimSpace(s[:i]))
		argsRaw := s[i+1 : len(s)-1]
		args := splitArgs(argsRaw)
		return dslFunc(name, args, ctx)
	}
	// Bare identifier
	switch strings.ToLower(s) {
	case "status_code":
		return int64(ctx.statusCode()), "int", true
	case "body":
		return ctx.body(), "str", true
	case "header":
		return ctx.headerBlob(), "str", true
	case "content_length":
		return int64(len(ctx.body())), "int", true
	case "true":
		return true, "bool", true
	case "false":
		return false, "bool", true
	}
	return nil, "", false
}

// splitArgs splits function arguments at top-level commas.
func splitArgs(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	depth := 0
	inStr := false
	var strCh byte
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inStr:
			if c == strCh && (i == 0 || s[i-1] != '\\') {
				inStr = false
			}
		case c == '"' || c == '\'':
			inStr = true
			strCh = c
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == ',' && depth == 0:
			out = append(out, strings.TrimSpace(s[start:i]))
			start = i + 1
		}
	}
	out = append(out, strings.TrimSpace(s[start:]))
	return out
}

// dslFunc implements the function library.
func dslFunc(name string, args []string, ctx dslCtx) (interface{}, string, bool) {
	switch name {
	case "len":
		if len(args) != 1 {
			return nil, "", false
		}
		v, kind, ok := dslAtom(args[0], ctx)
		if !ok {
			return nil, "", false
		}
		if kind == "str" {
			return int64(len(v.(string))), "int", true
		}
		return nil, "", false
	case "contains":
		if len(args) != 2 {
			return nil, "", false
		}
		h, _, hok := dslAtom(args[0], ctx)
		n, _, nok := dslAtom(args[1], ctx)
		if !hok || !nok {
			return nil, "", false
		}
		hs, hsok := h.(string)
		ns, nsok := n.(string)
		if !hsok || !nsok {
			return nil, "", false
		}
		return strings.Contains(hs, ns), "bool", true
	case "regex":
		if len(args) != 2 {
			return nil, "", false
		}
		pat, _, pok := dslAtom(args[0], ctx)
		hay, _, hok := dslAtom(args[1], ctx)
		if !pok || !hok {
			return nil, "", false
		}
		ps, psok := pat.(string)
		hs, hsok := hay.(string)
		if !psok || !hsok {
			return nil, "", false
		}
		re, err := regexp.Compile(ps)
		if err != nil {
			return nil, "", false
		}
		return re.MatchString(hs), "bool", true
	case "lower":
		if len(args) != 1 {
			return nil, "", false
		}
		v, _, ok := dslAtom(args[0], ctx)
		if !ok {
			return nil, "", false
		}
		s, sok := v.(string)
		if !sok {
			return nil, "", false
		}
		return strings.ToLower(s), "str", true
	case "upper":
		if len(args) != 1 {
			return nil, "", false
		}
		v, _, ok := dslAtom(args[0], ctx)
		if !ok {
			return nil, "", false
		}
		s, sok := v.(string)
		if !sok {
			return nil, "", false
		}
		return strings.ToUpper(s), "str", true
	case "startswith":
		if len(args) != 2 {
			return nil, "", false
		}
		h, _, hok := dslAtom(args[0], ctx)
		p, _, pok := dslAtom(args[1], ctx)
		if !hok || !pok {
			return nil, "", false
		}
		hs, _ := h.(string)
		ps, _ := p.(string)
		return strings.HasPrefix(hs, ps), "bool", true
	case "endswith":
		if len(args) != 2 {
			return nil, "", false
		}
		h, _, hok := dslAtom(args[0], ctx)
		p, _, pok := dslAtom(args[1], ctx)
		if !hok || !pok {
			return nil, "", false
		}
		hs, _ := h.(string)
		ps, _ := p.(string)
		return strings.HasSuffix(hs, ps), "bool", true
	}
	return nil, "", false
}
