// tachyon/scanner_chain.go
package main

import (
	"context"
	"log"
	"net/url"
	"strings"

	"github.com/Zer0Daemon/tachyon/internal/chain"
	"github.com/Zer0Daemon/tachyon/internal/config"
	"github.com/Zer0Daemon/tachyon/internal/engine"
	"github.com/Zer0Daemon/tachyon/internal/scope"
	"github.com/Zer0Daemon/tachyon/types"
)

// tagMutationFindings annotates findings whose Request.URL (or first
// evidence URL, if the check didn't populate Request.URL) originated
// from a mutated endpoint. The tag is applied as a "source=mutation"
// suffix on Verification.Method so it surfaces in both the terminal
// output and the JSON/Markdown report without adding a new field.
// Mutates the slice in place.
// chainPhaseResult bundles the findings collected during attack
// chaining with the telemetry the scan summary wants to show.
type chainPhaseResult struct {
        Findings     []types.Finding
        TargetsAdded int
        MaxDepth     int
}

// runChainPhase executes the attack-chaining follow-up when --chain
// is on. Seeds the chain engine with the initial Phase 2 findings,
// drains new targets depth-by-depth, runs the vuln checks against
// them, tags each produced finding with its ChainOrigin, and folds
// those findings back into the engine so chain-on-chain hops are
// possible up to MaxDepth. Bounded by a budget proportional to the
// initial attack surface so a pathological response can't blow up
// the scan's request count.
func runChainPhase(
        ctx context.Context,
        cfg config.RuntimeConfig,
        eng *engine.Engine,
        vulnChecks []engine.Check,
        scopePolicy *scope.Scope,
        initialFindings []types.Finding,
        baseSurface int,
) chainPhaseResult {
        // Budget: ceil(baseSurface * 0.3) with a floor of 5 so small
        // scans still get some follow-up headroom and a ceiling of
        // 200 so huge Phase-1 surfaces don't blow this out.
        budget := (baseSurface*3 + 9) / 10
        if budget < 5 {
                budget = 5
        }
        if budget > 200 {
                budget = 200
        }

        // Scope predicate: explicit scope policy wins; otherwise
        // default to "same host as the target" so chain can't leak
        // outside the user's declared attack surface.
        var scopeFn func(string) bool
        switch {
        case scopePolicy != nil:
                scopeFn = scopePolicy.Allowed
        default:
                var targetHost string
                if u, err := url.Parse(cfg.Target); err == nil {
                        targetHost = strings.ToLower(u.Hostname())
                }
                scopeFn = func(raw string) bool {
                        if targetHost == "" {
                                return true
                        }
                        u, err := url.Parse(raw)
                        if err != nil {
                                return false
                        }
                        return strings.ToLower(u.Hostname()) == targetHost
                }
        }

        chainEng := chain.New(chain.Options{
                MaxDepth:     chain.DefaultMaxDepth,
                Budget:       budget,
                ScopeAllowed: scopeFn,
                Logf: func(format string, args ...any) {
                        if cfg.Verbose {
                                log.Printf(format, args...)
                        }
                },
        })

        // Seed with initial findings at depth 0. Depth represents
        // "this finding was produced at depth D" so extraction
        // targets get depth D+1.
        for _, f := range initialFindings {
                chainEng.Ingest(f, 0)
        }

        var collected []types.Finding
        maxDepthReached := 0
        for depth := 0; depth < chainEng.MaxDepth(); depth++ {
                targets := chainEng.Drain(0)
                if len(targets) == 0 {
                        break
                }
                // depth+1 is the depth of the TARGETS we're about to
                // scan, which is the user-facing "chain depth reached"
                // value — depth 0 of the engine corresponds to the
                // first follow-up hop.
                if depth+1 > maxDepthReached {
                        maxDepthReached = depth + 1
                }
                if cfg.Verbose {
                        log.Printf("Chain: depth=%d running %d check%s × %d target%s",
                                depth+1, len(vulnChecks), plural(len(vulnChecks)),
                                len(targets), plural(len(targets)))
                }

                eps := make([]engine.Endpoint, 0, len(targets))
                for _, t := range targets {
                        eps = append(eps, engine.Endpoint{URL: t.URL})
                }
                phase, _ := eng.RunPhase(ctx, vulnChecks, eps)
                tagChainFindings(phase.Findings, targets)

                collected = append(collected, phase.Findings...)
                // Feed the new findings back so second-order
                // chaining can fire within the depth budget.
                for _, f := range phase.Findings {
                        chainEng.Ingest(f, depth+1)
                }
        }

        s := chainEng.Stats()
        if cfg.Verbose {
                log.Printf("Chain: produced %d target%s (budget=%d), %d finding%s added",
                        s.Produced, plural(s.Produced), s.Budget,
                        len(collected), plural(len(collected)))
        }
        return chainPhaseResult{
                Findings:     collected,
                TargetsAdded: s.Produced,
                MaxDepth:     maxDepthReached,
        }
}

// tagChainFindings attributes each finding in `batch` back to the
// chained target whose URL best matches the finding's request. The
// match is by longest-URL-prefix so findings whose checks appended
// query params still get attributed to the right parent.
func tagChainFindings(batch []types.Finding, targets []chain.Target) {
        if len(batch) == 0 || len(targets) == 0 {
                return
        }
        for i := range batch {
                fURL := strings.TrimSpace(batch[i].Request.URL)
                if fURL == "" {
                        // Fall back to the first target — better a
                        // loose attribution than none at all.
                        chain.TagFinding(&batch[i], targets[0].Origin)
                        continue
                }
                var (
                        best     chain.Target
                        bestLen  int
                        matched  bool
                )
                for _, t := range targets {
                        if strings.HasPrefix(fURL, t.URL) && len(t.URL) > bestLen {
                                best = t
                                bestLen = len(t.URL)
                                matched = true
                        }
                }
                if !matched {
                        chain.TagFinding(&batch[i], targets[0].Origin)
                        continue
                }
                chain.TagFinding(&batch[i], best.Origin)
        }
}

func tagMutationFindings(findings []types.Finding, mutatedURLs map[string]struct{}) {
        tagSourceFindings(findings, mutatedURLs, "source=mutation")
}

// tagSourceFindings annotates each finding whose request URL (or first
// evidence URL) appears in the supplied set, appending tag to its
// Verification.Method field. Idempotent: if the tag is already present
// the finding is left alone, so callers can stack source attributions
// (e.g. mutation + js-mining) safely on the same finding.
func tagSourceFindings(findings []types.Finding, urls map[string]struct{}, tag string) {
        if len(urls) == 0 || tag == "" {
                return
        }
        for i := range findings {
                u := strings.TrimSpace(findings[i].Request.URL)
                if u == "" {
                        for _, ev := range findings[i].Evidence {
                                if strings.TrimSpace(ev.URL) != "" {
                                        u = strings.TrimSpace(ev.URL)
                                        break
                                }
                        }
                }
                if u == "" {
                        continue
                }
                if _, ok := urls[u]; !ok {
                        continue
                }
                m := strings.TrimSpace(findings[i].Verification.Method)
                switch {
                case m == "":
                        findings[i].Verification.Method = tag
                case strings.Contains(m, tag):
                        // already tagged
                default:
                        findings[i].Verification.Method = m + " · " + tag
                }
        }
}

