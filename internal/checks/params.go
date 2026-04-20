package checks

import (
	"net/url"
	"sort"
	"strings"

	"github.com/Zer0Daemon/tachyon/types"
)

// ParamSource identifies where a Param was discovered. It lets checks
// decide how much weight to give the carried value — URL-observed
// values describe real traffic, defaults are synthesized for coverage.
type ParamSource int

const (
	// ParamSourceURL: observed as a key in the URL query string.
	ParamSourceURL ParamSource = iota
	// ParamSourceDefault: synthesized from types.GlobalParameters so
	// checks still exercise common names even when the endpoint has
	// no query string of its own.
	ParamSourceDefault
)

// crawlSeedSentinel is the placeholder value the crawler writes into
// form-harvested query keys (see internal/checks/crawl.go). It exists
// to mark the parameter as fuzz-worthy, not to describe real traffic,
// so checks must not use it as a baseline value.
const crawlSeedSentinel = "tachyon-seed"

// Param bundles a parameter name with the value the scanner should
// treat as its realistic baseline and the source that supplied it.
// Checks usually iterate Params, send a payload as the value for
// attack cases, and substitute BaselineValue(p) for benign/control
// requests.
type Param struct {
	Name   string
	Value  string
	Source ParamSource
}

// ExtractParams returns the merged set of parameters the attack layer
// should fuzz for a given URL: every key observed in u's query string
// (with its observed value preserved, unless that value is the
// crawler's seed sentinel) plus every name in types.GlobalParameters
// that wasn't already present.
//
// URL-sourced params come first in the slice so checks that short-
// circuit on the first hit prioritize real traffic over synthesized
// defaults. Within each source the ordering is stable (query order,
// then GlobalParameters order) so evidence snippets are reproducible.
func ExtractParams(u *url.URL) []Param {
	out := make([]Param, 0, len(types.GlobalParameters)+8)
	seen := map[string]struct{}{}
	add := func(name, value string, src ParamSource) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		if _, ok := seen[name]; ok {
			return
		}
		seen[name] = struct{}{}
		if value == crawlSeedSentinel {
			value = ""
		}
		out = append(out, Param{Name: name, Value: value, Source: src})
	}

	if u != nil {
		// Walk u.Query() in the order the keys appeared in RawQuery so
		// callers see a deterministic iteration order. url.Values is a
		// map, so we can't rely on its native iteration.
		q := u.Query()
		for _, k := range queryKeysInOrder(u.RawQuery) {
			add(k, q.Get(k), ParamSourceURL)
		}
	}
	for _, p := range types.GlobalParameters {
		add(p, "", ParamSourceDefault)
	}
	return out
}

// queryKeysInOrder returns the distinct query keys from raw in the
// order they first appear. url.ParseQuery drops order because its
// result is a map; preserving order keeps scan output reproducible
// across runs.
func queryKeysInOrder(raw string) []string {
	if raw == "" {
		return nil
	}
	seen := map[string]struct{}{}
	var out []string
	for _, pair := range strings.Split(raw, "&") {
		if pair == "" {
			continue
		}
		k := pair
		if i := strings.IndexByte(pair, '='); i >= 0 {
			k = pair[:i]
		}
		decoded, err := url.QueryUnescape(k)
		if err != nil {
			decoded = k
		}
		if decoded == "" {
			continue
		}
		if _, ok := seen[decoded]; ok {
			continue
		}
		seen[decoded] = struct{}{}
		out = append(out, decoded)
	}
	return out
}

// DefaultValue maps a parameter name to a plausible baseline value.
// The point is to give baseline requests something that looks like
// real traffic to the target: hitting ?id=1 and ?email=test@example.com
// is far more likely to reach the same code path as a real user than
// ?id=tachyon or ?email=tachyon, which many apps reject at the edge.
//
// Matching is case-insensitive and uses substring hints so variants
// like user_id, page_num, or email_address resolve to sensible
// defaults without an exhaustive table.
func DefaultValue(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	switch {
	case n == "":
		return "tachyon"
	case n == "id" || strings.HasSuffix(n, "_id") || strings.HasSuffix(n, "id"):
		return "1"
	case strings.Contains(n, "page") || n == "cat" || strings.Contains(n, "category"):
		return "1"
	case strings.Contains(n, "email") || strings.Contains(n, "mail"):
		return "test@example.com"
	case strings.Contains(n, "url") || strings.Contains(n, "uri") || strings.Contains(n, "redirect") || strings.Contains(n, "next") || strings.Contains(n, "return"):
		return "http://example.com"
	case strings.Contains(n, "file") || strings.Contains(n, "path") || strings.Contains(n, "doc"):
		return "index.html"
	case strings.Contains(n, "token") || strings.Contains(n, "key") || strings.Contains(n, "secret"):
		return "tachyon-token"
	case strings.Contains(n, "user") || strings.Contains(n, "name") || strings.Contains(n, "login"):
		return "tachyon"
	case strings.Contains(n, "search") || strings.Contains(n, "query") || n == "q":
		return "tachyon"
	}
	return "tachyon"
}

// BaselineValue returns the value a check should send for p when
// issuing a benign/control request. If the Param carries a real
// observed value it wins — that maximizes the chance the baseline
// reaches the same handler the real user does. Otherwise we fall
// back to DefaultValue so defaults-only params still produce a
// meaningful baseline instead of an empty string.
func BaselineValue(p Param) string {
	v := strings.TrimSpace(p.Value)
	if v != "" && v != crawlSeedSentinel {
		return p.Value
	}
	return DefaultValue(p.Name)
}

// attackParams is the legacy string-only accessor. Existing checks
// consume []string, so the enhancement keeps this shim on top of
// ExtractParams and lets callers migrate incrementally. New code
// should prefer ExtractParams (for values) or iterate Params and
// read BaselineValue.
func attackParams(u *url.URL) []string {
	params := ExtractParams(u)
	out := make([]string, 0, len(params))
	seen := map[string]struct{}{}
	for _, p := range params {
		if _, ok := seen[p.Name]; ok {
			continue
		}
		seen[p.Name] = struct{}{}
		out = append(out, p.Name)
	}
	sort.Strings(out)
	return out
}
