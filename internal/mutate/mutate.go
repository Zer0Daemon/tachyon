// Package mutate synthesizes additional endpoints for the active scan
// phase by toggling, extending, and seeding URL query parameters on
// endpoints produced by discovery and crawl.
//
// Mutations are expressed as new URL entries rather than a new
// request-description type. Each check already parses ep.URL and calls
// ExtractParams(u), so every mutation propagates transparently through
// the existing detection pipeline — no check touches are required.
//
// Body mutations (POST form fields, JSON bodies) are emitted as
// synthetic URLs that carry the body payload in the URL fragment under
// a discriminator marker (__POST__ or __JSON__). The original method
// and field map are stored in a package-level metadata table that
// callers can query via LookupBodyMetadata. Existing checks that only
// look at the URL/path are unaffected; body-aware callers can opt in.
//
// Scope:
//   - This package is deterministic: same input produces the same
//     ordered output. Tests rely on that.
//   - It does NOT issue HTTP. It only emits engine.Endpoint values.
package mutate

import (
	"net/url"
	"sort"
	"strings"
	"sync"

	"github.com/Zer0Daemon/tachyon/internal/engine"
)

// Synthetic URL discriminators. Encoded as URL fragments so the rest
// of the scanner pipeline (which only looks at scheme/host/path/query)
// is unaffected, while body-aware lookups can pull the original
// method/body via LookupBodyMetadata.
const (
	postMarker = "__POST__"
	jsonMarker = "__JSON__"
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

	// Forms supplies discovered HTML form / x-www-form-urlencoded
	// surfaces. POST forms are mutated into synthetic URLs with the
	// __POST__ marker. GET forms should be passed as URL inputs
	// instead; they're skipped here.
	Forms []Form

	// JSONBodies supplies discovered JSON request surfaces (from
	// captured requests, JS mining, etc.). Mutated into synthetic
	// URLs with the __JSON__ marker. Only shallow keys are used —
	// callers are responsible for flattening nested objects to the
	// depth they want exercised (≤ 2 per spec).
	JSONBodies []JSONBody

	// MaxJSONKeys caps the number of keys mutated per JSON body.
	// Zero → 10. Bodies whose key count exceeds the cap are
	// truncated, not skipped.
	MaxJSONKeys int

	// MaxJSONBodyBytes is the upper bound (in bytes) on the
	// rendered JSON body size; bodies exceeding it are skipped to
	// avoid request-budget blowup. Zero → 2048.
	MaxJSONBodyBytes int

	// PerBodyCap limits mutations per Form / JSONBody (not counting
	// the input itself). Zero → 4 (low) / 6 (normal) / 8 (high) per
	// the safety-controls budget.
	PerBodyCap int
}

// Form is a discovered application/x-www-form-urlencoded surface
// (typically from <form method="post">).
type Form struct {
	Action string   // absolute action URL
	Method string   // "POST" or "GET"; GET forms are skipped (use URL inputs)
	Fields []string // form input names
}

// JSONBody is a discovered JSON request surface.
type JSONBody struct {
	URL  string   // absolute endpoint URL the JSON was sent to
	Keys []string // shallow keys to mutate (caller flattens depth ≤ 2)
}

// BodyMetadata describes the original method and body payload behind
// a synthetic mutation URL. Returned by LookupBodyMetadata.
type BodyMetadata struct {
	Method      string            // "POST"
	ContentType string            // "application/x-www-form-urlencoded" or "application/json"
	Fields      map[string]string // field/key → mutated value (snapshot at emission)
}

var (
	bodyMetaMu sync.RWMutex
	bodyMeta   = map[string]BodyMetadata{}
)

// LookupBodyMetadata returns the body-mutation context registered for
// a synthetic mutation URL emitted by this package. ok is false if the
// URL isn't a synthetic body mutation (or hasn't been registered).
func LookupBodyMetadata(syntheticURL string) (BodyMetadata, bool) {
	bodyMetaMu.RLock()
	defer bodyMetaMu.RUnlock()
	m, ok := bodyMeta[syntheticURL]
	return m, ok
}

// ResetBodyMetadata clears the package-level metadata table. Intended
// for tests; production code accumulates metadata across MutateEndpoints
// calls (each synthetic URL is unique by design).
func ResetBodyMetadata() {
	bodyMetaMu.Lock()
	defer bodyMetaMu.Unlock()
	bodyMeta = map[string]BodyMetadata{}
}

func registerBodyMeta(u string, m BodyMetadata) {
	bodyMetaMu.Lock()
	defer bodyMetaMu.Unlock()
	bodyMeta[u] = m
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

	// Pass 3: form (POST) mutations. Each form group produces up to
	// PerBodyCap synthetic URLs registered in the metadata table.
	bodyCap := resolveBodyCap(opts)
	for _, f := range opts.Forms {
		if globalCap > 0 && produced >= globalCap {
			return out, mutated
		}
		method := strings.ToUpper(strings.TrimSpace(f.Method))
		if method == "" {
			method = "POST"
		}
		if method != "POST" {
			// GET forms are URL-shaped — caller should pass them as
			// URL inputs so they flow through the URL mutation path.
			continue
		}
		if isStaticAssetURL(f.Action) {
			continue
		}
		key := bodyGroupKey(method, f.Action, f.Fields)
		if key == "" {
			continue
		}
		if _, ok := mutSeen[key]; ok {
			continue
		}
		mutSeen[key] = struct{}{}

		variants := formVariantsFor(f.Action, f.Fields, opts.Level)
		count := 0
		for _, v := range variants {
			if count >= bodyCap {
				break
			}
			if globalCap > 0 && produced >= globalCap {
				return out, mutated
			}
			if add(v.URL, true) {
				registerBodyMeta(v.URL, BodyMetadata{
					Method:      "POST",
					ContentType: "application/x-www-form-urlencoded",
					Fields:      v.Fields,
				})
				count++
				produced++
			}
		}
	}

	// Pass 4: JSON-body mutations.
	maxKeys := opts.MaxJSONKeys
	if maxKeys <= 0 {
		maxKeys = 10
	}
	maxBodyBytes := opts.MaxJSONBodyBytes
	if maxBodyBytes <= 0 {
		maxBodyBytes = 2048
	}
	for _, j := range opts.JSONBodies {
		if globalCap > 0 && produced >= globalCap {
			return out, mutated
		}
		if isStaticAssetURL(j.URL) {
			continue
		}
		keys := dedupNonEmpty(j.Keys)
		if len(keys) == 0 {
			continue
		}
		if len(keys) > maxKeys {
			keys = keys[:maxKeys]
		}
		// Estimate rendered body size before producing variants. The
		// estimate is the encoded "k=v" pair list, which matches the
		// per-variant payload — a simple, conservative gate.
		if estimatedJSONBodySize(keys) > maxBodyBytes {
			continue
		}
		key := bodyGroupKey("JSON", j.URL, keys)
		if key == "" {
			continue
		}
		if _, ok := mutSeen[key]; ok {
			continue
		}
		mutSeen[key] = struct{}{}

		variants := jsonVariantsFor(j.URL, keys, opts.Level)
		count := 0
		for _, v := range variants {
			if count >= bodyCap {
				break
			}
			if globalCap > 0 && produced >= globalCap {
				return out, mutated
			}
			if add(v.URL, true) {
				registerBodyMeta(v.URL, BodyMetadata{
					Method:      "POST",
					ContentType: "application/json",
					Fields:      v.Fields,
				})
				count++
				produced++
			}
		}
	}

	return out, mutated
}

// resolveBodyCap mirrors resolvePerEndpointCap for body mutations.
// Spec: max 4–8 per endpoint.
func resolveBodyCap(opts Options) int {
	if opts.PerBodyCap > 0 {
		return opts.PerBodyCap
	}
	switch opts.Level {
	case LevelLow:
		return 4
	case LevelHigh:
		return 8
	default:
		return 6
	}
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
//
// Synthetic body-mutation fragments (__POST__... / __JSON__...) are
// preserved and their embedded body params normalized so two
// equivalent body mutations dedupe. Non-synthetic fragments are
// stripped per RFC (fragments aren't sent server-side).
func dedupKey(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil {
		return ""
	}
	if marker, body, ok := splitSyntheticFragment(u.Fragment); ok {
		// Normalize the body payload (sorted) so equivalent mutations
		// collapse.
		if body != "" {
			if vals, perr := url.ParseQuery(body); perr == nil {
				body = vals.Encode()
			}
		}
		u.Fragment = marker + "?" + body
	} else {
		u.Fragment = ""
	}
	if u.Path == "" {
		u.Path = "/"
	}
	if u.RawQuery != "" {
		u.RawQuery = u.Query().Encode()
	}
	return u.String()
}

// mutationGroupKey keys inputs by (method + scheme + host + path +
// sorted param NAMES), ignoring values. Two inputs sharing a key
// produce identical mutation sets, so we mutate only the first
// representative per group. Distinct from dedupKey, which preserves
// values.
//
// Method awareness: a URL whose fragment carries the __POST__ or
// __JSON__ marker keys under that method, so GET:id, POST:id and
// JSON:id are independent groups.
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
	method := "GET"
	var names []string
	if marker, body, ok := splitSyntheticFragment(u.Fragment); ok {
		switch marker {
		case postMarker:
			method = "POST"
		case jsonMarker:
			method = "JSON"
		}
		if vals, perr := url.ParseQuery(body); perr == nil {
			names = sortedKeys(vals)
		}
	} else {
		names = sortedKeys(u.Query())
	}
	return method + "|" + u.Scheme + "://" + strings.ToLower(u.Host) + path + "?" + strings.Join(names, "&")
}

// bodyGroupKey produces the dedup-group key for a body mutation
// source (Form or JSONBody) without round-tripping through a URL.
// Same shape as mutationGroupKey so the two key spaces collide
// (intentionally — a URL input and a same-shape body input shouldn't
// both be mutated as if independent).
func bodyGroupKey(method, rawURL string, names []string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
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
	cp := dedupNonEmpty(names)
	sort.Strings(cp)
	return method + "|" + u.Scheme + "://" + strings.ToLower(u.Host) + path + "?" + strings.Join(cp, "&")
}

// splitSyntheticFragment recognises fragments shaped like
//   __POST__?k=v&k2=v2   or   __JSON__?k=v
// and returns the marker, the body-param substring (without the leading
// "?"), and ok. Other fragments return ok=false.
func splitSyntheticFragment(frag string) (marker, body string, ok bool) {
	if frag == "" {
		return "", "", false
	}
	for _, m := range []string{postMarker, jsonMarker} {
		if !strings.HasPrefix(frag, m) {
			continue
		}
		rest := frag[len(m):]
		if rest == "" {
			return m, "", true
		}
		if rest[0] != '?' {
			return "", "", false
		}
		return m, rest[1:], true
	}
	return "", "", false
}

// bodyVariant pairs a synthetic URL with the field map that produced it.
type bodyVariant struct {
	URL    string
	Fields map[string]string
}

// formVariantsFor produces synthetic POST mutation URLs for one form.
// The mutation rules mirror variantsFor (URL params): seed common
// params absent from the form, flip booleans on existing fields, swap
// numeric values. Output is deterministic.
func formVariantsFor(action string, fields []string, level Level) []bodyVariant {
	base, err := url.Parse(strings.TrimSpace(action))
	if err != nil || base == nil {
		return nil
	}
	if base.Scheme == "" || base.Host == "" {
		return nil
	}
	baseline := baselineFieldValues(fields)
	existingNames := sortedNames(baseline)

	var seeds []string
	for _, name := range commonParams {
		if _, ok := baseline[name]; ok {
			continue
		}
		seeds = append(seeds, name)
	}

	emit := func(out *[]bodyVariant, key, val string) {
		fmap := cloneStringMap(baseline)
		fmap[key] = val
		*out = append(*out, bodyVariant{
			URL:    buildSyntheticURL(base, postMarker, fmap),
			Fields: fmap,
		})
	}

	var out []bodyVariant
	// (a) Seed common params absent from the form.
	for _, name := range seeds {
		emit(&out, name, commonParamSeeds[name])
	}
	// (b) Bool flips on existing fields with bool-shaped names.
	for _, name := range existingNames {
		flips, ok := boolFlips[strings.ToLower(name)]
		if !ok {
			continue
		}
		for _, val := range flips {
			emit(&out, name, val)
		}
	}
	// (c) Numeric variants on numeric-looking baselines (LevelNormal+).
	if level >= LevelNormal {
		for _, name := range existingNames {
			if !looksNumeric(baseline[name]) {
				continue
			}
			for _, val := range numericVariants {
				emit(&out, name, val)
			}
		}
	}
	return out
}

// jsonVariantsFor produces synthetic JSON mutation URLs. Same rule set
// as forms plus a small string-injection-marker pass on string-valued
// shallow keys (LevelNormal+).
func jsonVariantsFor(rawURL string, keys []string, level Level) []bodyVariant {
	base, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || base == nil {
		return nil
	}
	if base.Scheme == "" || base.Host == "" {
		return nil
	}
	baseline := baselineFieldValues(keys)
	existingNames := sortedNames(baseline)

	var seeds []string
	for _, name := range commonParams {
		if _, ok := baseline[name]; ok {
			continue
		}
		seeds = append(seeds, name)
	}

	emit := func(out *[]bodyVariant, key, val string) {
		fmap := cloneStringMap(baseline)
		fmap[key] = val
		*out = append(*out, bodyVariant{
			URL:    buildSyntheticURL(base, jsonMarker, fmap),
			Fields: fmap,
		})
	}

	var out []bodyVariant
	for _, name := range seeds {
		emit(&out, name, commonParamSeeds[name])
	}
	for _, name := range existingNames {
		flips, ok := boolFlips[strings.ToLower(name)]
		if !ok {
			continue
		}
		for _, val := range flips {
			emit(&out, name, val)
		}
	}
	if level >= LevelNormal {
		for _, name := range existingNames {
			if !looksNumeric(baseline[name]) {
				continue
			}
			for _, val := range numericVariants {
				emit(&out, name, val)
			}
		}
		for _, name := range existingNames {
			if looksNumeric(baseline[name]) {
				continue
			}
			for _, val := range stringInjectionMarkers {
				emit(&out, name, val)
			}
		}
	}
	return out
}

// stringInjectionMarkers are short canary values that broaden coverage
// for handlers that branch on string content (empty, null, quote).
// Detection probes from individual checks still run on top.
var stringInjectionMarkers = []string{"", "null", "tachyon'"}

// baselineFieldValues maps each field name to a plausible default
// value. Field names matching commonParamSeeds inherit those seeds;
// others get a generic "tachyon" placeholder.
func baselineFieldValues(names []string) map[string]string {
	out := make(map[string]string, len(names))
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if v, ok := commonParamSeeds[strings.ToLower(n)]; ok {
			out[n] = v
			continue
		}
		out[n] = "tachyon"
	}
	return out
}

// buildSyntheticURL returns base + "#<marker>?<encoded fields>". The
// fragment carries the body so the URL is a stable identifier the
// scanner pipeline can dedupe on.
func buildSyntheticURL(base *url.URL, marker string, fields map[string]string) string {
	u := *base
	u.RawQuery = "" // body lives in the fragment, not the query
	vals := url.Values{}
	for k, v := range fields {
		vals.Set(k, v)
	}
	u.Fragment = marker + "?" + vals.Encode()
	return u.String()
}

func cloneStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func sortedNames(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func dedupNonEmpty(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// estimatedJSONBodySize approximates the rendered JSON body for a key
// list using a baseline map. Used to gate against the
// MaxJSONBodyBytes safety cap before producing variants.
func estimatedJSONBodySize(keys []string) int {
	baseline := baselineFieldValues(keys)
	n := 2 // {}
	first := true
	for k, v := range baseline {
		if !first {
			n++ // ,
		}
		first = false
		n += len(k) + len(v) + 5 // "k":"v"
	}
	return n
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
