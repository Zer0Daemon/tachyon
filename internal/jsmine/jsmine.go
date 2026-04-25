// Package jsmine extracts hidden endpoints and parameter names from
// inline <script> blocks and external JavaScript bundles. It is
// deliberately lightweight: regex scans rather than a real JS parser,
// since we only need URL-shaped strings, fetch/axios/XHR call sites,
// and object-key fragments. Anything more would balloon both compile
// time and false-positive rate.
//
// Output endpoints are normalized to absolute URLs against the page
// they were extracted from, scope-filtered by host, and deduplicated
// by (path + sorted param names) so two literals that differ only in
// query values collapse to one.
package jsmine

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// MaxJSBytes caps the size of any single JS resource we scan.
// JS files larger than this are skipped — they're typically minified
// vendor bundles, where the regex pass produces noise without signal.
const MaxJSBytes = 1024 * 1024 // 1MB

// MaxJSFilesPerPage limits how many external JS files we'll fetch and
// scan per HTML page. Large SPAs may load dozens of chunks; this cap
// keeps the request budget predictable.
const MaxJSFilesPerPage = 10

// MaxEndpointsPerPage caps how many extracted endpoints any single
// page can contribute to discovery. Prevents a runaway minified bundle
// from drowning the attack surface.
const MaxEndpointsPerPage = 50

// libraryNameHints is a substring deny-list applied to JS source URLs
// to skip well-known third-party libraries. Mining these almost never
// yields target-specific endpoints — it just produces noise from the
// library's own example strings.
var libraryNameHints = []string{
	"react", "react-dom", "vue", "angular", "jquery", "zepto",
	"lodash", "underscore", "moment", "bootstrap", "tailwind",
	"vendor", "vendors", "polyfill", "polyfills",
	"chunk-vendors", "runtime", "webpack",
	"prototype", "ember", "backbone", "knockout",
	"d3", "three", "chart.js", "chartjs",
	"axios.min", "fetch.min",
}

// SkipScriptURL reports whether u points at a known static-library
// bundle that should be excluded from mining. Match is on path basename
// only so query strings or hashed filename suffixes don't defeat it.
func SkipScriptURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u == nil {
		return false
	}
	base := strings.ToLower(u.Path)
	if i := strings.LastIndexByte(base, '/'); i >= 0 {
		base = base[i+1:]
	}
	if base == "" {
		return false
	}
	for _, hint := range libraryNameHints {
		if strings.Contains(base, hint) {
			return true
		}
	}
	return false
}

// MinedEndpoint is one extracted (URL, method, param-names) tuple.
// Method may be empty when the literal didn't appear inside a known
// HTTP-call shape (e.g. a bare "/api/users" string). Params merges
// query-string keys with object-literal keys observed near the URL.
type MinedEndpoint struct {
	URL    string
	Method string
	Params []string
}

// Result bundles every endpoint and every standalone parameter name
// extracted from a single source. Standalone params are names that
// appeared in object literals but couldn't be tied to a specific URL
// — callers feed them into the global mutation system so subsequent
// fuzzing exercises them.
type Result struct {
	Endpoints []MinedEndpoint
	Params    []string
}

// Options tunes Mine. PageURL is the page the source came from;
// relative URLs are resolved against it. AllowHost is consulted on
// every absolute candidate; non-matching hosts are dropped.
type Options struct {
	// PageURL is the URL the JS was served on (or, for inline
	// scripts, the URL of the HTML host page). Used as the base for
	// resolving relative endpoints.
	PageURL *url.URL

	// AllowHost is called on every fully-resolved candidate URL.
	// Returning false drops it. When nil, same-host-as-PageURL is
	// used.
	AllowHost func(*url.URL) bool

	// MaxEndpoints caps how many endpoints Mine returns. Zero falls
	// back to MaxEndpointsPerPage.
	MaxEndpoints int
}

// Regexes. The set is intentionally small. They run in this order:
// fetch/axios calls, XHR open(), then bare URL string literals. Each
// captures the URL group; methods come from named regexes where
// applicable, default GET otherwise.
var (
	// fetch("...") / fetch('...')  - assumes GET unless method appears
	// in the second arg, which we sniff separately.
	reFetch = regexp.MustCompile(`(?i)\bfetch\s*\(\s*["'` + "`" + `]([^"'` + "`" + `]+)["'` + "`" + `]`)

	// axios.get("..."), axios.post('...'), axios.put(...), etc.
	reAxiosVerb = regexp.MustCompile(`(?i)\baxios\s*\.\s*(get|post|put|patch|delete|head|options)\s*\(\s*["'` + "`" + `]([^"'` + "`" + `]+)["'` + "`" + `]`)

	// axios("...") or axios({url:"..."}); the bare-call form gets a
	// fallback method GET.
	reAxiosCall = regexp.MustCompile(`(?i)\baxios\s*\(\s*["'` + "`" + `]([^"'` + "`" + `]+)["'` + "`" + `]`)

	// new XMLHttpRequest().open("METHOD","URL")  or  xhr.open("M","U")
	reXHROpen = regexp.MustCompile(`(?i)\.\s*open\s*\(\s*["'` + "`" + `]([A-Z]+)["'` + "`" + `]\s*,\s*["'` + "`" + `]([^"'` + "`" + `]+)["'` + "`" + `]`)

	// Bare URL/path literals: absolute http(s) URL, or a path that
	// looks like an API entrypoint. The second alternative requires a
	// leading slash plus at least one segment so we don't sweep up
	// every "/" in the source.
	reURLLiteral = regexp.MustCompile(`["'` + "`" + `](https?://[^"'` + "`" + `\s<>]+|/(?:api|rest|v[0-9]+|graphql|admin|internal|auth|user|users|account|login|logout|register|search|query|upload|download|files|assets|static)(?:/[^"'` + "`" + `\s<>?#]*)?(?:\?[^"'` + "`" + `\s<>]*)?)["'` + "`" + `]`)

	// Object-literal key extraction. JS object keys come in three
	// shapes: bare-word { foo: ... }, quoted "foo": ..., and
	// shorthand { foo, bar }. We capture all three with one alt,
	// then post-filter to identifier-shaped names.
	reObjKey = regexp.MustCompile(`(?:[{,]\s*)(?:["']([A-Za-z_][A-Za-z0-9_]{0,40})["']\s*:|([A-Za-z_][A-Za-z0-9_]{0,40})\s*[:,}])`)
)

// Mine returns the endpoints and parameter names extracted from src.
// src is the raw script body — inline or downloaded JS file. Caller
// is responsible for size capping (MaxJSBytes) and library skipping
// (SkipScriptURL); Mine does not re-check those.
func Mine(src string, opts Options) Result {
	if src == "" {
		return Result{}
	}
	maxEP := opts.MaxEndpoints
	if maxEP <= 0 {
		maxEP = MaxEndpointsPerPage
	}

	allowHost := opts.AllowHost
	if allowHost == nil && opts.PageURL != nil {
		base := opts.PageURL
		allowHost = func(u *url.URL) bool {
			if u == nil || base == nil {
				return false
			}
			return strings.EqualFold(stripDefaultPort(u), stripDefaultPort(base))
		}
	}

	type rawEP struct {
		raw    string
		method string
	}
	var raws []rawEP

	// fetch("URL")  → GET
	for _, m := range reFetch.FindAllStringSubmatch(src, -1) {
		raws = append(raws, rawEP{raw: m[1], method: "GET"})
	}
	// axios.<verb>("URL")
	for _, m := range reAxiosVerb.FindAllStringSubmatch(src, -1) {
		raws = append(raws, rawEP{raw: m[2], method: strings.ToUpper(m[1])})
	}
	// axios("URL")  → GET
	for _, m := range reAxiosCall.FindAllStringSubmatch(src, -1) {
		raws = append(raws, rawEP{raw: m[1], method: "GET"})
	}
	// xhr.open("M", "URL")
	for _, m := range reXHROpen.FindAllStringSubmatch(src, -1) {
		raws = append(raws, rawEP{raw: m[2], method: strings.ToUpper(m[1])})
	}
	// Bare URL/path literals
	for _, m := range reURLLiteral.FindAllStringSubmatch(src, -1) {
		raws = append(raws, rawEP{raw: m[1], method: ""})
	}

	// Object-literal keys → standalone params (post-filtered).
	paramSeen := map[string]struct{}{}
	for _, m := range reObjKey.FindAllStringSubmatch(src, -1) {
		key := m[1]
		if key == "" {
			key = m[2]
		}
		key = strings.TrimSpace(key)
		if !looksLikeParamName(key) {
			continue
		}
		if _, ok := paramSeen[key]; ok {
			continue
		}
		paramSeen[key] = struct{}{}
	}

	// Resolve, scope-filter, dedupe by (path + sorted-param-names).
	type endpointBucket struct {
		url    string
		method string
		params []string
	}
	dedupe := map[string]*endpointBucket{}
	order := make([]string, 0, len(raws))

	for _, r := range raws {
		resolved, qParams, ok := resolveAndExtract(r.raw, opts.PageURL)
		if !ok {
			continue
		}
		if allowHost != nil && !allowHost(resolved) {
			continue
		}
		key := dedupKey(resolved, qParams)
		if existing, found := dedupe[key]; found {
			// Promote the most specific HTTP method we've seen.
			if existing.method == "" && r.method != "" {
				existing.method = r.method
			}
			continue
		}
		dedupe[key] = &endpointBucket{
			url:    resolved.String(),
			method: r.method,
			params: qParams,
		}
		order = append(order, key)
		if len(order) >= maxEP {
			break
		}
	}

	out := Result{
		Endpoints: make([]MinedEndpoint, 0, len(order)),
		Params:    make([]string, 0, len(paramSeen)),
	}
	for _, k := range order {
		b := dedupe[k]
		out.Endpoints = append(out.Endpoints, MinedEndpoint{
			URL:    b.url,
			Method: b.method,
			Params: b.params,
		})
	}
	for p := range paramSeen {
		out.Params = append(out.Params, p)
	}
	sort.Strings(out.Params)
	return out
}

// resolveAndExtract turns a raw URL/path into an absolute *url.URL
// resolved against base, and returns the sorted set of query-string
// keys observed in it.
func resolveAndExtract(raw string, base *url.URL) (*url.URL, []string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil, false
	}
	// Drop template-literal placeholders before parsing — `${id}` and
	// `{id}` aren't valid in URLs and would either fail to parse or
	// poison the query.
	if strings.ContainsAny(raw, "${}") {
		return nil, nil, false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, nil, false
	}
	if base != nil {
		u = base.ResolveReference(u)
	}
	if u == nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, nil, false
	}
	if u.Host == "" {
		return nil, nil, false
	}
	u.Fragment = ""

	q := u.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return u, keys, true
}

// dedupKey collapses two URL literals that share path + same set of
// query parameter names. This matches the spec's "deduplicate by
// (path + sorted param names)" rule.
func dedupKey(u *url.URL, params []string) string {
	if u == nil {
		return ""
	}
	host := strings.ToLower(stripDefaultPort(u))
	path := u.Path
	if path == "" {
		path = "/"
	}
	return u.Scheme + "://" + host + path + "?" + strings.Join(params, "&")
}

// stripDefaultPort returns the host of u with the scheme's default
// port removed so http://h and http://h:80 compare equal.
func stripDefaultPort(u *url.URL) string {
	if u == nil {
		return ""
	}
	h := u.Host
	switch strings.ToLower(u.Scheme) {
	case "http":
		h = strings.TrimSuffix(h, ":80")
	case "https":
		h = strings.TrimSuffix(h, ":443")
	}
	return h
}

// looksLikeParamName drops object keys that are obviously not request
// parameters: too short, too long, all-uppercase constants, JS reserved
// words, and our own internal markers. The bar is intentionally low —
// false positives feed into the mutation engine, where they're cheap.
func looksLikeParamName(s string) bool {
	if len(s) < 2 || len(s) > 40 {
		return false
	}
	// First char already constrained by regex; double-check.
	c := s[0]
	if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_') {
		return false
	}
	switch s {
	// JS keywords / common non-parameter object keys.
	case "true", "false", "null", "undefined", "NaN", "Infinity",
		"function", "return", "if", "else", "for", "while", "switch",
		"case", "break", "continue", "var", "let", "const", "new",
		"typeof", "instanceof", "this", "self", "void", "delete",
		"throw", "try", "catch", "finally", "default", "do", "in",
		"of", "yield", "async", "await", "class", "extends", "super",
		"export", "import", "from", "as":
		return false
	}
	// All-uppercase identifiers are usually constants, not params.
	allUpper := true
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch >= 'a' && ch <= 'z' {
			allUpper = false
			break
		}
	}
	if allUpper {
		return false
	}
	return true
}

// ExtractScriptSrcs scans an HTML body for <script src="..."> tags and
// returns the raw src values in document order. This is a
// regex-and-friends pass intentionally — the package elsewhere uses a
// real HTML tokenizer in checks/crawl.go, but mining is downstream of
// crawling and we'd otherwise duplicate that import. Inline script
// extraction lives in ExtractInlineScripts.
func ExtractScriptSrcs(html string) []string {
	if html == "" {
		return nil
	}
	matches := reScriptSrc.FindAllStringSubmatch(html, -1)
	out := make([]string, 0, len(matches))
	seen := map[string]struct{}{}
	for _, m := range matches {
		v := strings.TrimSpace(m[1])
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

// ExtractInlineScripts returns the bodies of every inline <script>
// block in html. Scripts with a src attribute return empty content
// (their body is loaded separately via ExtractScriptSrcs) so we don't
// double-count.
func ExtractInlineScripts(html string) []string {
	if html == "" {
		return nil
	}
	matches := reInlineScript.FindAllStringSubmatch(html, -1)
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		// m[1] is the opening tag's attribute soup. If it carries a
		// src=, the body is empty per spec — skip.
		if reHasSrc.MatchString(m[1]) {
			continue
		}
		body := strings.TrimSpace(m[2])
		if body == "" {
			continue
		}
		out = append(out, body)
	}
	return out
}

var (
	reScriptSrc    = regexp.MustCompile(`(?is)<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']`)
	reInlineScript = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)
	reHasSrc       = regexp.MustCompile(`(?i)\bsrc\s*=\s*["']`)
)
