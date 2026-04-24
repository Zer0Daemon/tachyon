// Package mutate synthesizes additional endpoints for the active scan
// phase by toggling, extending, and seeding URL query parameters on
// endpoints produced by discovery and crawl.
//
// Mutations are expressed as new URL entries rather than a new
// request-description type. Each check already parses ep.URL and calls
// ExtractParams(u), so every mutation propagates transparently through
// the existing detection pipeline — no check touches are required.
//
// Scope:
//   - This package is deterministic: same input produces the same
//     ordered output. Tests rely on that.
//   - It does NOT issue HTTP. It only emits engine.Endpoint values.
//   - Method / body-format variants (GET→POST mirrors, JSON/XML bodies)
//     are intentionally out of scope: engine.Endpoint carries only a
//     URL, and the SQLi / XSS checks already fuzz GET, POST-form, and
//     POST-JSON themselves on any endpoint they see. Broadening the
//     param set with new URL mutations is what actually increases
//     coverage without modifying detection logic.
package mutate

import (
	"net/url"
	"sort"
	"strings"

	"github.com/Zer0Daemon/tachyon/internal/engine"
)

// Level controls how aggressively MutateEndpoints generates variants.
type Level int

const (
	LevelLow Level = iota
	LevelNormal
	LevelHigh
)

// ParseLevel accepts "low", "normal", "high" (case-insensitive, with
// "medium" and "med" aliases for normal). Empty or unknown → LevelNormal.
func ParseLevel(s string) Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "low", "l":
		return LevelLow
	case "high", "h", "aggressive":
		return LevelHigh
	default:
		return LevelNormal
	}
}

// Options controls MutateEndpoints behavior.
type Options struct {
	// Level sets mutation breadth.
	Level Level

	// PerEndpointCap limits mutations produced per input endpoint
	// (not counting the input itself). Zero → pick from Level.
	PerEndpointCap int

	// GlobalCap limits total new mutated endpoints across the whole
	// input set. Zero → no global cap.
	GlobalCap int

	// ScopeAllowed, if non-nil, is called on every candidate URL.
	// Candidates that return false are dropped.
	ScopeAllowed func(rawURL string) bool
}

// commonParams is the seed-in-if-absent list. Ordered so the
// highest-signal probes (sensitive gates first) land before any
// PerEndpointCap clips the tail. Matches the requirement list.
var commonParams = []string{
	"admin", "debug", "id", "page", "q",
	"search", "file", "url", "redirect", "next",
}

// boolFlips are name/value pairs flipped when the param is present.
var boolFlips = map[string][]string{
	"admin":    {"true", "false"},
	"debug":    {"1", "0"},
	"test":     {"1", "0"},
	"dev":      {"1", "0"},
	"staging":  {"1", "0"},
	"preview":  {"1", "0"},
	"verbose":  {"1", "0"},
	"trace":    {"1", "0"},
	"readonly": {"false", "true"},
	"isAdmin":  {"true", "false"},
	"is_admin": {"true", "false"},
	"role":     {"admin", "superuser"},
}

// numericVariants are substituted for params whose baseline looks
// numeric. Chosen to cover common IDOR pivots (0, -1) and overflow
// surfaces (999999, large).
var numericVariants = []string{"0", "-1", "999999"}

// commonParamFor returns the baseline value to seed for a common param
// that wasn't present. Chosen to look plausible so handlers don't reject
// at the edge.
var commonParamSeeds = map[string]string{
	"id":       "1",
	"page":     "1",
	"q":        "tachyon",
	"search":   "tachyon",
	"file":     "index.html",
	"url":      "http://example.com",
	"redirect": "http://example.com",
	"next":     "/",
	"admin":    "true",
	"debug":    "1",
}

// MutateEndpoints takes the discovered attack surface and returns a
// deduplicated slice containing every input endpoint plus the
// generated mutation endpoints. Inputs are preserved in order; new
// mutations follow, ordered stably so snapshots are reproducible.
//
// The returned mutated-URL set is the set of URLs that were newly
// created by this call (not including inputs that already existed).
// Callers use it to tag findings with source=mutation.
//
// Dedup rules:
//   - Pass 1 preserves every input that passes scope and doesn't
//     URL-collide with another input (e.g., the same URL in the
//     list twice).
//   - Pass 2 groups inputs by (path + sorted param names) and mutates
//     ONE representative per group. Two inputs that differ only in
//     values (e.g. /search?q=a and /search?q=b) would produce the
//     same mutation set, so collapsing the generator side avoids the
//     explosion the spec warns about — without losing either input.
//   - Static assets (.js/.css/etc.) are preserved as inputs (in case a
//     caller passes a mixed list) but skipped as mutation sources so
//     we don't emit ?admin=true on a .png.
func MutateEndpoints(inputs []engine.Endpoint, opts Options) (out []engine.Endpoint, mutated map[string]struct{}) {
	mutated = make(map[string]struct{})
	seen := make(map[string]struct{}, len(inputs))
	out = make([]engine.Endpoint, 0, len(inputs))

	add := func(u string, isMutation bool) bool {
		u = strings.TrimSpace(u)
		if u == "" {
			return false
		}
		if opts.ScopeAllowed != nil && !opts.ScopeAllowed(u) {
			return false
		}
		key := dedupKey(u)
		if key == "" {
			return false
		}
		if _, ok := seen[key]; ok {
			return false
		}
		seen[key] = struct{}{}
		out = append(out, engine.Endpoint{URL: u})
		if isMutation {
			mutated[u] = struct{}{}
		}
		return true
	}

	// Pass 1: preserve every input.
	for _, ep := range inputs {
		add(ep.URL, false)
	}

	perEP := resolvePerEndpointCap(opts)
	globalCap := opts.GlobalCap
	produced := 0

	// Pass 2: mutate one representative per (path+names) group.
	// Static-asset sources are skipped (defense-in-depth — callers
	// like scanner already filter, but this keeps the package
	// self-contained).
	mutSeen := make(map[string]struct{}, len(inputs))
	for _, ep := range inputs {
		if isStaticAssetURL(ep.URL) {
			continue
		}
		key := mutationGroupKey(ep.URL)
		if key == "" {
			continue
		}
		if _, ok := mutSeen[key]; ok {
			continue
		}
		mutSeen[key] = struct{}{}

		variants := variantsFor(ep.URL, opts.Level)
		count := 0
		for _, v := range variants {
			if count >= perEP {
				break
			}
			if globalCap > 0 && produced >= globalCap {
				return out, mutated
			}
			if add(v, true) {
				count++
				produced++
			}
		}
	}
	return out, mutated
}

// resolvePerEndpointCap applies the requirement's "max 8–12 per
// endpoint" rule with level-based steps. Explicit Opt wins.
func resolvePerEndpointCap(opts Options) int {
	if opts.PerEndpointCap > 0 {
		return opts.PerEndpointCap
	}
	switch opts.Level {
	case LevelLow:
		return 4
	case LevelHigh:
		return 12
	default:
		return 8
	}
}

// variantsFor produces the mutation URLs for one input. Output is
// deterministic. Callers are responsible for capping / scope filtering.
func variantsFor(raw string, level Level) []string {
	base, err := url.Parse(raw)
	if err != nil || base == nil {
		return nil
	}
	if base.Scheme == "" || base.Host == "" {
		return nil
	}

	existing := base.Query()
	existingNames := sortedKeys(existing)

	// Seed-if-absent. These prepend fresh coverage regardless of
	// whether the endpoint already has params.
	var seeds []string
	for _, name := range commonParams {
		if _, ok := existing[name]; ok {
			continue
		}
		seeds = append(seeds, name)
	}

	var out []string
	emit := func(key, val string) {
		// Clone the query so we don't mutate caller state across iterations.
		q := cloneValues(existing)
		q.Set(key, val)
		out = append(out, rebuild(base, q))
	}

	// (a) Seed common params one at a time.
	for _, name := range seeds {
		emit(name, commonParamSeeds[name])
	}

	// (b) Bool flips on existing params.
	for _, name := range existingNames {
		lower := strings.ToLower(name)
		flips, ok := boolFlips[lower]
		if !ok {
			continue
		}
		for _, val := range flips {
			emit(name, val)
		}
	}

	// (c) Numeric variants on existing params whose baseline looks
	// numeric. At LevelLow we skip this to keep the request
	// budget small; LevelNormal/High emit all three variants.
	if level >= LevelNormal {
		for _, name := range existingNames {
			if !looksNumeric(existing.Get(name)) {
				continue
			}
			for _, val := range numericVariants {
				emit(name, val)
			}
		}
	}

	// (d) LevelHigh also pairs the top-2 seed params with every
	// existing param, so we cover combinations like ?id=1&admin=true.
	if level == LevelHigh && len(seeds) > 0 {
		pair := seeds
		if len(pair) > 2 {
			pair = pair[:2]
		}
		for _, pName := range pair {
			for _, eName := range existingNames {
				q := cloneValues(existing)
				q.Set(pName, commonParamSeeds[pName])
				q.Set(eName, existing.Get(eName))
				out = append(out, rebuild(base, q))
			}
		}
	}

	return out
}

func rebuild(base *url.URL, q url.Values) string {
	u := *base
	u.RawQuery = q.Encode()
	u.Fragment = ""
	return u.String()
}

func cloneValues(v url.Values) url.Values {
	out := make(url.Values, len(v))
	for k, vs := range v {
		cp := make([]string, len(vs))
		copy(cp, vs)
		out[k] = cp
	}
	return out
}

func sortedKeys(v url.Values) []string {
	out := make([]string, 0, len(v))
	for k := range v {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// looksNumeric is the liberal numeric test we need: allow leading minus,
// digits only, no decimals (IDs, pagination, boolean-as-int).
func looksNumeric(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	i := 0
	if s[0] == '-' || s[0] == '+' {
		if len(s) == 1 {
			return false
		}
		i = 1
	}
	for ; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// dedupKey normalizes a full URL (scheme+host+path+sorted-query)
// so two equivalent inputs don't appear twice in the output. Values
// are preserved here — id=1 and id=2 key differently — so that
// legitimate payload variants survive.
func dedupKey(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil {
		return ""
	}
	u.Fragment = ""
	if u.Path == "" {
		u.Path = "/"
	}
	if u.RawQuery != "" {
		u.RawQuery = u.Query().Encode()
	}
	return u.String()
}

// mutationGroupKey keys inputs by (scheme + host + path + sorted param
// NAMES), ignoring values. Two inputs sharing a key produce identical
// mutation sets, so we mutate only the first representative per group
// to prevent input multiplicity from inflating output. Distinct from
// dedupKey, which preserves values.
func mutationGroupKey(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil {
		return ""
	}
	if u.Scheme == "" || u.Host == "" {
		return ""
	}
	path := u.Path
	if path == "" {
		path = "/"
	}
	names := sortedKeys(u.Query())
	return u.Scheme + "://" + strings.ToLower(u.Host) + path + "?" + strings.Join(names, "&")
}

// staticExt is the set of file extensions we refuse to mutate.
// Matches the scanner.go attack-surface filter but kept separate so
// this package compiles and tests standalone.
var staticExt = map[string]struct{}{
	".js": {}, ".mjs": {}, ".css": {}, ".map": {},
	".png": {}, ".jpg": {}, ".jpeg": {}, ".gif": {}, ".webp": {}, ".svg": {}, ".ico": {},
	".woff": {}, ".woff2": {}, ".ttf": {}, ".eot": {},
	".mp4": {}, ".webm": {}, ".mp3": {}, ".wav": {},
	".pdf": {}, ".zip": {}, ".tar": {}, ".gz": {}, ".rar": {}, ".7z": {},
}

// isStaticAssetURL reports whether the URL's path looks like a static
// asset we shouldn't mutate (would just produce /app.js?admin=true
// noise). Query presence is NOT a reason to keep it — a parameterized
// .js is still a .js.
func isStaticAssetURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil {
		return false
	}
	path := strings.ToLower(u.Path)
	if path == "" || path == "/" {
		return false
	}
	for ext := range staticExt {
		if strings.HasSuffix(path, ext) {
			return true
		}
	}
	return false
}
