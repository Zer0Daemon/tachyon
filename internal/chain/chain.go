// Package chain implements the attack-chaining follow-up pipeline.
//
// When enabled via --chain, the scanner hands every finding from
// Phase 2 (and every finding subsequently produced by chain-triggered
// checks) to an Engine. The Engine applies a small, hand-curated set
// of extraction rules — SSRF responses, open redirects, path
// traversal output — to derive new candidate scan targets, filters
// them through scope + dedup + depth + global-budget guards, and
// hands the survivors back to the scanner's existing check pipeline
// as additional seeds.
//
// The package owns no detection logic. It is strictly a graph of
// "finding X produced target Y at depth D" with knobs to cap blast
// radius. The scanner is responsible for actually running checks
// against drained targets and re-ingesting the resulting findings.
package chain

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"

	"github.com/Zer0Daemon/tachyon/types"
)

// DefaultMaxDepth is the ceiling on how many chained hops we'll
// pursue from any single originating finding. Depth 2 is plenty for
// the rule set today (SSRF → internal endpoint → second-order
// finding) and bounds the worst case so a pathological response
// full of URLs doesn't derail a scan.
const DefaultMaxDepth = 2

// Target is one candidate URL the chain engine has decided is worth
// re-scanning. Origin carries the provenance so findings produced
// from scanning this target can be tagged back to the upstream
// finding that led us here.
type Target struct {
	URL    string
	Origin types.ChainOrigin
}

// Options configures a chain.Engine at construction time.
type Options struct {
	// MaxDepth caps chained follow-ups. 0 or negative means use
	// DefaultMaxDepth.
	MaxDepth int

	// Budget is the maximum number of NEW targets the engine will
	// ever hand back across the whole scan (summed across Drain
	// calls). 0 disables the budget — not recommended. A typical
	// setting is +30% of the initial attack surface.
	Budget int

	// ScopeAllowed filters candidate URLs before they're enqueued.
	// Nil allows everything; callers that care about in-scope only
	// should wire in their scope.Scope.Allowed.
	ScopeAllowed func(string) bool

	// Verbose enables one-line log entries for each accepted /
	// rejected extraction. Wired from cfg.Verbose.
	Logf func(format string, args ...any)
}

// Engine is the per-scan chaining state. Concurrency-safe.
type Engine struct {
	opts Options

	mu       sync.Mutex
	seenURL  map[string]struct{} // dedup across every ingestion
	seenFind map[string]struct{} // finding fingerprint — avoid re-extracting
	nodes    []node              // findings observed, for optional inspection
	queue    []Target            // pending targets awaiting Drain
	used     int                 // targets already handed out via Drain
}

type node struct {
	id    string
	url   string
	depth int
}

// New constructs an Engine. Budget<=0 disables the cap.
func New(opts Options) *Engine {
	if opts.MaxDepth <= 0 {
		opts.MaxDepth = DefaultMaxDepth
	}
	return &Engine{
		opts:     opts,
		seenURL:  map[string]struct{}{},
		seenFind: map[string]struct{}{},
	}
}

// MaxDepth returns the engine's configured depth ceiling. Useful for
// the scanner's outer loop to avoid calling Drain after the last
// productive iteration.
func (e *Engine) MaxDepth() int { return e.opts.MaxDepth }

// Remaining reports how many more targets Drain could hand out
// before the budget is exhausted. Math.MaxInt when no budget is set.
func (e *Engine) Remaining() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.opts.Budget <= 0 {
		return 1 << 30
	}
	rem := e.opts.Budget - e.used
	if rem < 0 {
		return 0
	}
	return rem
}

// Ingest hands a finding to the engine at the given depth. Depth is
// the chain depth of the finding itself — 0 for findings produced
// by the initial Phase 2 pass, 1 for findings produced by scanning a
// depth-1 target, and so on. When depth >= MaxDepth, ingestion is a
// no-op: we'll never extract further targets from this finding.
//
// Returns the number of new targets enqueued.
func (e *Engine) Ingest(f types.Finding, depth int) int {
	if depth >= e.opts.MaxDepth {
		return 0
	}
	fp := findingFingerprint(f)
	e.mu.Lock()
	if _, ok := e.seenFind[fp]; ok {
		e.mu.Unlock()
		return 0
	}
	e.seenFind[fp] = struct{}{}
	e.nodes = append(e.nodes, node{id: f.VulnerabilityID, url: f.Request.URL, depth: depth})
	e.mu.Unlock()

	// Candidate URLs come from per-family extraction rules. The
	// rules dispatcher lives in rules.go so this file stays focused
	// on graph mechanics.
	source, candidates := extractTargets(f)
	if len(candidates) == 0 {
		return 0
	}

	origin := types.ChainOrigin{
		Source:    source,
		ParentID:  f.VulnerabilityID,
		ParentURL: f.Request.URL,
		Depth:     depth + 1,
	}

	added := 0
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, raw := range candidates {
		norm := normalizeURL(raw)
		if norm == "" {
			continue
		}
		if _, seen := e.seenURL[norm]; seen {
			continue
		}
		if e.opts.ScopeAllowed != nil && !e.opts.ScopeAllowed(norm) {
			if e.opts.Logf != nil {
				e.opts.Logf("chain: reject out-of-scope %s (source=%s parent=%s)", norm, source, f.VulnerabilityID)
			}
			continue
		}
		e.seenURL[norm] = struct{}{}
		e.queue = append(e.queue, Target{URL: norm, Origin: origin})
		added++
		if e.opts.Logf != nil {
			e.opts.Logf("chain: enqueued %s (source=%s parent=%s depth=%d)", norm, source, f.VulnerabilityID, origin.Depth)
		}
	}
	return added
}

// Drain returns up to `max` pending targets and records them against
// the budget. If max <= 0 the engine returns everything currently
// queued (still subject to the global budget). Returned targets are
// deterministic-ordered by URL so the caller's output is stable
// across runs.
func (e *Engine) Drain(max int) []Target {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.queue) == 0 {
		return nil
	}
	remaining := 1 << 30
	if e.opts.Budget > 0 {
		remaining = e.opts.Budget - e.used
	}
	if remaining <= 0 {
		return nil
	}

	n := len(e.queue)
	if max > 0 && max < n {
		n = max
	}
	if n > remaining {
		n = remaining
	}
	if n <= 0 {
		return nil
	}

	// Stable-sort by URL so two identical-state engines drain the
	// same slice in the same order regardless of insertion race.
	sort.SliceStable(e.queue, func(i, j int) bool {
		if e.queue[i].Origin.Depth != e.queue[j].Origin.Depth {
			return e.queue[i].Origin.Depth < e.queue[j].Origin.Depth
		}
		return e.queue[i].URL < e.queue[j].URL
	})

	out := make([]Target, n)
	copy(out, e.queue[:n])
	e.queue = append(e.queue[:0], e.queue[n:]...)
	e.used += n
	return out
}

// Stats is a snapshot of the engine's state. Intended for logging.
type Stats struct {
	Nodes    int
	Queue    int
	Produced int // total enqueued over the engine's lifetime
	Budget   int
}

// Stats returns a snapshot. The snapshot is by value and safe to
// print outside the lock.
func (e *Engine) Stats() Stats {
	e.mu.Lock()
	defer e.mu.Unlock()
	return Stats{
		Nodes:    len(e.nodes),
		Queue:    len(e.queue),
		Produced: e.used + len(e.queue),
		Budget:   e.opts.Budget,
	}
}

// findingFingerprint returns a stable string identifying a finding
// for dedup. Two findings with the same ID + request URL + injected
// param are treated as "the same input" — extracting from one is
// enough; the second is a no-op.
func findingFingerprint(f types.Finding) string {
	var b strings.Builder
	b.WriteString(strings.ToLower(strings.TrimSpace(f.VulnerabilityID)))
	b.WriteByte('|')
	b.WriteString(strings.ToLower(strings.TrimSpace(f.Request.URL)))
	b.WriteByte('|')
	b.WriteString(strings.ToLower(strings.TrimSpace(f.Request.InjectedParam)))
	return b.String()
}

// normalizeURL canonicalizes a URL for dedup purposes: lowercase
// scheme + host, strip fragment, ensure at least "/", sort query
// keys. Returns "" for anything that doesn't parse as an http(s)
// URL with a host.
func normalizeURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}
	if u.Host == "" {
		return ""
	}
	u.Host = strings.ToLower(u.Host)
	u.Fragment = ""
	if u.Path == "" {
		u.Path = "/"
	}
	u.Path = strings.ReplaceAll(u.Path, "//", "/")
	if u.RawQuery != "" {
		u.RawQuery = u.Query().Encode()
	}
	return u.String()
}

// TagFinding annotates a finding with the ChainOrigin metadata that
// produced the target it was scanned against. Idempotent: if the
// finding already carries a ChainOrigin, the older one is preserved
// (don't clobber the first attribution).
func TagFinding(f *types.Finding, origin types.ChainOrigin) {
	if f == nil {
		return
	}
	if f.ChainOrigin != nil {
		return
	}
	cp := origin
	f.ChainOrigin = &cp
}

// String renders a short human-readable origin description for logs.
func OriginLabel(o types.ChainOrigin) string {
	return fmt.Sprintf("source=%s depth=%d parent=%s", o.Source, o.Depth, o.ParentID)
}
