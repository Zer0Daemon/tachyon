// tachyon/scanner_filter.go
package main

import (
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Zer0Daemon/tachyon/internal/checks"
	"github.com/Zer0Daemon/tachyon/internal/config"
	"github.com/Zer0Daemon/tachyon/internal/engine"
	"github.com/Zer0Daemon/tachyon/internal/mutate"
)

// filterAttackSurfaceEndpoints removes obvious static assets from active vuln checks.
// We still keep static assets in discovery/recon style checks, but avoid SQLi/XSS noise.
// Parameterised endpoints are sorted first so active checks consume them before the
// request budget is exhausted by parameterless paths.
// resolveCrawlLevel picks the crawler depth/pages profile to use.
// An explicit --crawlN / --crawl-level always wins. Otherwise the
// default is 2 for most profiles and 4 (exhaustive same-host crawl)
// for aggressive (-A), so -A targets get full surface coverage.
// dynamicUpperBound recomputes the scan's upper-bound runtime once Phase 1
// has resolved the actual attack surface. It replaces the static startup
// estimate (MaxRequests / RPS) with a workload-aware one:
//
//   phase1Elapsed + (attackTargets * checks * avgProbesPerCheck) / RPS
//
// bounded by the hard timeout and the remaining request budget. The
// avgProbesPerCheck constant is a heuristic — error-based SQLi fires many
// payloads on parameterised endpoints and skips parameterless ones, so real
// runs land somewhere in the middle of the spread.
func dynamicUpperBound(attackTargets, checkCount int, rps float64, maxRequests int64, timeout, phase1Elapsed time.Duration) time.Duration {
        const avgProbesPerCheck = 10

        remaining := timeout - phase1Elapsed
        if remaining <= 0 {
                return timeout
        }
        if attackTargets <= 0 || checkCount <= 0 || rps <= 0 {
                return timeout
        }

        projected := int64(attackTargets) * int64(checkCount) * avgProbesPerCheck
        if maxRequests > 0 && projected > maxRequests {
                projected = maxRequests
        }
        phase2 := time.Duration(float64(projected)/rps) * time.Second
        if phase2 > remaining {
                phase2 = remaining
        }
        return phase1Elapsed + phase2
}

func resolveCrawlLevel(cfg config.RuntimeConfig) int {
        if cfg.CrawlLevel > 0 {
                return cfg.CrawlLevel
        }
        if strings.EqualFold(cfg.Profile, "aggressive") {
                return 4
        }
        return 2
}

func describeCrawlLevel(level int) string {
        switch level {
        case 1:
                return "shallow — depth 1, up to 10 pages"
        case 3:
                return "deep — depth 4, up to 200 pages"
        case 4:
                return "full — exhaustive same-host crawl"
        default:
                return "standard — depth 2, up to 40 pages"
        }
}

func filterAttackSurfaceEndpoints(endpoints []engine.Endpoint) []engine.Endpoint {
        out := make([]engine.Endpoint, 0, len(endpoints))
        for _, ep := range endpoints {
                if isAttackSurfaceURL(ep.URL) {
                        out = append(out, ep)
                }
        }
        sort.SliceStable(out, func(i, j int) bool {
                ui, _ := url.Parse(out[i].URL)
                uj, _ := url.Parse(out[j].URL)
                iHasParams := ui != nil && ui.RawQuery != ""
                jHasParams := uj != nil && uj.RawQuery != ""
                if iHasParams != jHasParams {
                        return iHasParams // parameterised endpoints first
                }
                return out[i].URL < out[j].URL // stable alphabetical within each group
        })
        return out
}

func isAttackSurfaceURL(raw string) bool {
        u, err := url.Parse(strings.TrimSpace(raw))
        if err != nil {
                return false
        }
        path := strings.ToLower(u.Path)
        if path == "" || path == "/" {
                return true
        }

        // If query parameters exist, keep it in-scope for active checks even on static-looking paths.
        if u.RawQuery != "" {
                return true
        }

        staticExt := map[string]struct{}{
                ".js": {}, ".mjs": {}, ".css": {}, ".map": {},
                ".png": {}, ".jpg": {}, ".jpeg": {}, ".gif": {}, ".webp": {}, ".svg": {}, ".ico": {},
                ".woff": {}, ".woff2": {}, ".ttf": {}, ".eot": {},
                ".mp4": {}, ".webm": {}, ".mp3": {}, ".wav": {},
                ".pdf": {}, ".zip": {}, ".tar": {}, ".gz": {}, ".rar": {}, ".7z": {},
        }
        for ext := range staticExt {
                if strings.HasSuffix(path, ext) {
                        return false
                }
        }
        return true
}

func filterChecksByPluginSelection(checksIn []engine.Check, plugins string) []engine.Check {
        p := strings.TrimSpace(strings.ToUpper(plugins))
        if p == "" || p == "ALL" {
                return checksIn
        }
        allowed := map[string]struct{}{}
        for _, part := range strings.Split(p, ",") {
                v := strings.TrimSpace(part)
                if v != "" {
                        allowed[v] = struct{}{}
                }
        }
        out := make([]engine.Check, 0, len(checksIn))
        for _, c := range checksIn {
                id := strings.ToUpper(strings.TrimSpace(c.ID()))
                name := strings.ToUpper(strings.TrimSpace(c.Name()))
                if _, ok := allowed[id]; ok {
                        out = append(out, c)
                        continue
                }
                if _, ok := allowed[name]; ok {
                        out = append(out, c)
                }
        }
        return out
}

func filterChecksByTuning(checksIn []engine.Check, tuning string) []engine.Check {
        t := strings.TrimSpace(strings.ToLower(tuning))
        if t == "" {
                return checksIn
        }
        // Legacy tuning-inspired coarse mapping:
        // 3 info disclosure, 4 injection, 9 sqli, b software identification
        allowInfo := strings.Contains(t, "3") || strings.Contains(t, "b")
        allowXSS := strings.Contains(t, "4")
        allowSQLi := strings.Contains(t, "9")
        out := make([]engine.Check, 0, len(checksIn))
        for _, c := range checksIn {
                id := strings.ToUpper(c.ID())
                switch {
                case strings.HasPrefix(id, "S-"):
                        if allowSQLi {
                                out = append(out, c)
                        }
                case strings.HasPrefix(id, "X-"):
                        if allowXSS {
                                out = append(out, c)
                        }
                default:
                        if allowInfo {
                                out = append(out, c)
                        }
                }
        }
        if len(out) == 0 {
                return checksIn
        }
        return out
}

// mutateLevelName is a human-readable tag for verbose logs.
func mutateLevelName(l mutate.Level) string {
        switch l {
        case mutate.LevelLow:
                return "low"
        case mutate.LevelHigh:
                return "high"
        default:
                return "normal"
        }
}

// collectMutationForms converts the crawler's discovered HTML forms
// into mutate.Form entries. Only POST forms are emitted — GET forms
// are already URL-shaped and flow through the normal URL mutation
// path (the crawler seeds the inputs into the query and that URL is
// in attackTargets). De-duplicates on (action, sorted-fields) so two
// pages exposing the same login form don't double-count toward the
// per-body cap. Filters out anything the scope policy rejects.
func collectMutationForms(crawler *checks.CrawlSeeds, scopeAllowed func(string) bool) []mutate.Form {
        if crawler == nil || len(crawler.MinedForms) == 0 {
                return nil
        }
        seen := map[string]struct{}{}
        out := make([]mutate.Form, 0, len(crawler.MinedForms))
        for _, f := range crawler.MinedForms {
                if !strings.EqualFold(strings.TrimSpace(f.Method), "post") {
                        continue
                }
                if scopeAllowed != nil && !scopeAllowed(f.Action) {
                        continue
                }
                if len(f.Fields) == 0 {
                        continue
                }
                fields := append([]string(nil), f.Fields...)
                sort.Strings(fields)
                key := f.Action + "|" + strings.Join(fields, ",")
                if _, ok := seen[key]; ok {
                        continue
                }
                seen[key] = struct{}{}
                out = append(out, mutate.Form{
                        Action: f.Action,
                        Method: "POST",
                        Fields: append([]string(nil), f.Fields...),
                })
        }
        return out
}

// collectMutationJSONBodies converts the crawler's JS-mined non-GET
// HTTP calls into mutate.JSONBody entries. De-dup is on
// (URL, sorted-keys); empty bodies are skipped. Scope-filtered.
func collectMutationJSONBodies(crawler *checks.CrawlSeeds, scopeAllowed func(string) bool) []mutate.JSONBody {
        if crawler == nil || len(crawler.MinedJSONBodies) == 0 {
                return nil
        }
        seen := map[string]struct{}{}
        out := make([]mutate.JSONBody, 0, len(crawler.MinedJSONBodies))
        for _, b := range crawler.MinedJSONBodies {
                if scopeAllowed != nil && !scopeAllowed(b.URL) {
                        continue
                }
                if len(b.Keys) == 0 {
                        continue
                }
                keys := append([]string(nil), b.Keys...)
                sort.Strings(keys)
                key := b.URL + "|" + strings.Join(keys, ",")
                if _, ok := seen[key]; ok {
                        continue
                }
                seen[key] = struct{}{}
                out = append(out, mutate.JSONBody{
                        URL:  b.URL,
                        Keys: append([]string(nil), b.Keys...),
                })
        }
        return out
}
