// tachyon/scanner.go
package main

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/Zer0Daemon/tachyon/internal/browser"
	"github.com/Zer0Daemon/tachyon/internal/checks"
	"github.com/Zer0Daemon/tachyon/internal/config"
	"github.com/Zer0Daemon/tachyon/internal/engine"
	"github.com/Zer0Daemon/tachyon/internal/httpx"
	"github.com/Zer0Daemon/tachyon/internal/mutate"
	"github.com/Zer0Daemon/tachyon/internal/oob"
	"github.com/Zer0Daemon/tachyon/internal/scope"
	"github.com/Zer0Daemon/tachyon/types"
)

func RunScanner(ctx context.Context, target string, outputFormat string, threads int, timeout time.Duration, rps float64, maxRequests int64, templatePaths string, enableSearchsploit bool) error {
        cfg := config.RuntimeConfig{
                Target:       target,
                Output:       outputFormat,
                Threads:      threads,
                Timeout:      timeout,
                RPS:          rps,
                MaxRequests:  maxRequests,
                Templates:    templatePaths,
                Searchsploit: enableSearchsploit,
        }
        return RunScannerWithConfig(ctx, cfg)
}

func RunScannerWithConfig(ctx context.Context, cfg config.RuntimeConfig) error {
        timeout := cfg.Timeout
        if timeout <= 0 {
                timeout = 30 * time.Second
        }
        ctx, cancel := context.WithTimeout(ctx, timeout)
        defer cancel()

        scanStart := time.Now()

        results := types.Results{
                ScanTarget: cfg.Target,
                RunDate:    time.Now().Format(time.RFC1123),
        }

        // OOB: pick a provider (NoopProvider when disabled), start it,
        // and hand it to the HTTP client so every check that calls
        // client.OOB() sees the same instance. The drain goroutine
        // below converts Interaction events into OOB-001 findings.
        oobProvider := oob.DefaultProvider(cfg.OOB, cfg.OOBDomain)
        if err := oobProvider.Start(ctx); err != nil {
                return fmt.Errorf("oob provider start: %w", err)
        }
        oobFindings := startOOBCollector(ctx, oobProvider)

        client, err := httpx.New(httpx.Options{
                Timeout:         cfg.Timeout,
                FollowRedirects: cfg.FollowRedirects,
                MaxBodyBytes:    1 << 20,
                RateLimitRPS:    cfg.RPS,
                MaxRequests:     cfg.MaxRequests,
                Proxy:           cfg.Proxy,
                UserAgent:       cfg.UserAgent,
                Headers:         buildHeaderMap(cfg),
                ForceIPv4:       cfg.IPv4Only,
                ForceIPv6:       cfg.IPv6Only,
                DisableCookies:  cfg.NoCookies,
                BaseURL:         cfg.Target,
                Login:           buildLoginConfig(cfg),
                ReloginEvery:    cfg.ReloginEvery,
                OOB:             oobProvider,
                Retries:         cfg.Retries,
                RetryDelay:      cfg.RetryDelay,
                Debug:           cfg.Verbose,
                Politeness: httpx.PolitenessOptions{
                        JitterFraction: cfg.JitterFraction,
                        PerHostMaxConc: cfg.PerHostConcurrency,
                        ErrorRateLimit: cfg.ErrorRateLimit,
                        BadStreakLimit: cfg.BadStreakLimit,
                        Cooldown:       cfg.Cooldown,
                        LatencySlow:    cfg.LatencySlow,
                        MaxIntervalMul: cfg.MaxIntervalMul,
                },
        })
        if err != nil {
                return err
        }
        if strings.TrimSpace(cfg.LoginURL) != "" {
                if err := client.Login(ctx); err != nil {
                        return fmt.Errorf("initial login failed: %w", err)
                }
                if cfg.Verbose {
                        log.Printf("Login: authenticated as %q via %s", cfg.LoginUser, cfg.LoginURL)
                }
        }
        if err := verifyAuthIfConfigured(ctx, client, cfg); err != nil {
                return err
        }
        eng := engine.New(client, engine.Options{Threads: cfg.Threads})
        store := engine.NewEndpointStore()
        seed, _ := store.Add(cfg.Target)
        extraDiscoveryPaths, err := checks.LoadDiscoveryPaths(cfg.DiscoveryDB)
        if err != nil {
                return err
        }

        // Load scope file if the user supplied one. A nil *Scope means
        // "no scope restrictions" — callers treat nil-safe all the way down.
        scopePolicy, err := scope.Load(cfg.ScopeFile)
        if err != nil {
                return err
        }
        if scopePolicy != nil {
                // Validate the target itself against scope first — a typo
                // in the CLI target shouldn't produce a "0 endpoints" scan
                // with no explanation.
                if !scopePolicy.Allowed(cfg.Target) {
                        return fmt.Errorf("target %q is not allowed by scope file %q", cfg.Target, cfg.ScopeFile)
                }
                if cfg.Verbose {
                        log.Printf("Scope loaded (%s): %s", cfg.ScopeFile, scopePolicy.Summary())
                }
        }

        // --- PHASE 1: RECON & DISCOVERY (recursive) ---
        //
        // Two-step loop so the crawler sees what the wordlist finds:
        //
        //   1A. D-001 fuzzes the wordlist (--wordlist / --discovery-db) +
        //       built-in GlobalPaths against the seed. Any 200/3xx counts
        //       as a discovered path (e.g. /admin/, /backup/, /.env).
        //   1B. Each newly-found path is fed back to the C-001 crawler as
        //       an additional seed, so it walks the subtree it couldn't
        //       see from the homepage. Per-host recon (WAF, header fp,
        //       version audit, git exposure) still runs on the base seed
        //       only — those are host-level, not per-path.
        if cfg.Verbose {
                log.Println("Phase 1: Recon and discovery")
        }
        crawlLevel := resolveCrawlLevel(cfg)
        if cfg.Verbose {
                log.Printf("Crawl level: %d (%s)", crawlLevel, describeCrawlLevel(crawlLevel))
        }

        // PHASE 1A — wordlist path discovery first.
        discoveryChecks := filterChecksByPluginSelection(
                []engine.Check{checks.NewDiscovery(extraDiscoveryPaths)},
                cfg.Plugins,
        )
        phase1a, _ := eng.RunPhase(ctx, discoveryChecks, []engine.Endpoint{seed})
        results.Findings = append(results.Findings, phase1a.Findings...)

        // Funnel D-001 hits back into the crawler as extra seeds.
        crawlSeeds := []engine.Endpoint{seed}
        for _, ep := range phase1a.Discovered {
                if scopePolicy != nil && !scopePolicy.Allowed(ep.URL) {
                        continue
                }
                added, isNew := store.Add(ep.URL)
                if isNew && added.URL != seed.URL {
                        crawlSeeds = append(crawlSeeds, added)
                }
        }
        if cfg.Verbose {
                log.Printf("Phase 1A: %d wordlist hit%s feeding %d crawl seed%s",
                        len(phase1a.Discovered), plural(len(phase1a.Discovered)),
                        len(crawlSeeds), plural(len(crawlSeeds)))
        }

        // PHASE 1B — crawler recurses from every discovered path; per-host
        // recon checks run once against the base seed only.
        hostChecks := []engine.Check{
                checks.NewWAFDetection(),
                checks.NewSecurityHeaders(),
                checks.NewVersionAudit(),
                checks.NewGitExposure(),
                checks.NewCORSCheck(),
                checks.NewCookieFlags(),
                checks.NewJWTCheck(),
        }
        if strings.TrimSpace(cfg.Templates) != "" {
                paths := strings.Split(cfg.Templates, ",")
                plugins, err := checks.LoadTemplatePlugins(paths)
                if err != nil {
                        return err
                }
                hostChecks = append(hostChecks, plugins...)
        }
        hostChecks = filterChecksByPluginSelection(hostChecks, cfg.Plugins)
        crawler := checks.NewCrawlSeedsWithLevel(crawlLevel)
        crawler.EmailHarvest = cfg.EmailHarvest
        crawler.JSMining = cfg.JSMining
        crawler.Verbose = cfg.Verbose
        crawlChecks := filterChecksByPluginSelection(
                []engine.Check{crawler},
                cfg.Plugins,
        )

        phase1bHost, _ := eng.RunPhase(ctx, hostChecks, []engine.Endpoint{seed})
        results.Findings = append(results.Findings, phase1bHost.Findings...)
        for _, ep := range phase1bHost.Discovered {
                if scopePolicy != nil && !scopePolicy.Allowed(ep.URL) {
                        continue
                }
                store.Add(ep.URL)
        }

        // Run the crawler once with all seeds sharing a queue + visited
        // set, so the base URL and wordlist hits are crawled equally and
        // links extracted on any page feed a global queue — instead of
        // one isolated BFS per seed that only explores its own subtree.
        jsMinedURLs := map[string]struct{}{}
        if len(crawlChecks) > 0 {
                crawlFindings, crawlDiscovered, _ := crawler.RunSeeds(ctx, client, crawlSeeds)
                results.Findings = append(results.Findings, crawlFindings...)
                for _, ep := range crawlDiscovered {
                        if scopePolicy != nil && !scopePolicy.Allowed(ep.URL) {
                                continue
                        }
                        store.Add(ep.URL)
                }
                // JS-mining surfaces extra parameter names (object-literal
                // keys) and a set of URLs that were only discoverable via
                // mining. The names are merged into the global fuzz set
                // before Phase 2 runs (single-threaded gate, so the slice
                // append is safe). The URL set is forwarded so Phase 2
                // findings on mined endpoints get a "source=js-mining" tag.
                if cfg.JSMining {
                        if len(crawler.MinedParams) > 0 {
                                types.GlobalParameters = mergeUnique(types.GlobalParameters, crawler.MinedParams)
                                if cfg.Verbose {
                                        log.Printf("JS mining: merged %d parameter name%s into fuzz set", len(crawler.MinedParams), plural(len(crawler.MinedParams)))
                                }
                        }
                        for u := range crawler.MinedURLs {
                                jsMinedURLs[u] = struct{}{}
                        }
                        if cfg.Verbose && len(jsMinedURLs) > 0 {
                                log.Printf("JS mining: %d endpoint%s discovered exclusively via JS", len(jsMinedURLs), plural(len(jsMinedURLs)))
                        }
                }
        }
        for _, extra := range buildCompatSeedEndpoints(cfg) {
                if scopePolicy != nil && !scopePolicy.Allowed(extra) {
                        continue
                }
                store.Add(extra)
        }

        discovered := store.List()
        // Additional scope pass over everything currently in the store
        // (the seed itself and anything added pre-scope-aware). Filter
        // in place so later phases never see out-of-scope endpoints.
        if scopePolicy != nil {
                kept := discovered[:0]
                dropped := 0
                for _, ep := range discovered {
                        if scopePolicy.Allowed(ep.URL) {
                                kept = append(kept, ep)
                        } else {
                                dropped++
                        }
                }
                discovered = kept
                if cfg.Verbose && dropped > 0 {
                        log.Printf("Scope filter: dropped %d out-of-scope endpoint%s", dropped, plural(dropped))
                }
        }
        if cfg.Verbose {
                log.Printf("Phase 1 complete: %d endpoint%s discovered\n", len(discovered), plural(len(discovered)))
        }

        // --- PHASE 2: DEEP VULNERABILITY SCAN ---
        //
        // Profile → active check set:
        //
        //   stealth:    none (passive recon only; phase 2 is skipped)
        //   polite:     SQLi (S-001) + XSS + Traversal + OpenRedirect + SSTI
        //   normal:     same as polite (baseline active checks)
        //   aggressive: baseline + blind SQLi (S-002) + command injection (C-002)
        //
        // Blind SQLi and command injection are time-based: each probe
        // intentionally burns wall-clock time. Gating them to -A keeps
        // default scans fast and keeps polite-mode unobtrusive.
        if cfg.Profile == "stealth" {
                if cfg.Verbose {
                        log.Println("Phase 2: skipped (stealth profile — passive recon only)")
                }
                results.Stats = buildScanStats(cfg, client, scanStart, len(discovered), 0, 0, 0)
                return saveResultsForConfig(results, cfg)
        }

        if cfg.Verbose {
                log.Printf("Phase 2: Active vulnerability checks (profile=%s)\n", cfg.Profile)
        }

        // Headless XSS verifier: allocated only when --headless is on
        // and torn down before Phase 2 returns so the Chrome process
        // doesn't linger past the scan.
        var xssCheck *checks.XSS
        if cfg.Headless {
                verifier := browser.New()
                defer verifier.Close()
                xssCheck = checks.NewXSSWithVerifier(verifier)
                if cfg.Verbose {
                        log.Println("X-001: headless browser verification enabled")
                }
        } else {
                xssCheck = checks.NewXSS()
        }

        vulnChecks := []engine.Check{
                checks.NewSQLInjection(),
                xssCheck,
                checks.NewTraversal(),
                checks.NewOpenRedirect(),
                checks.NewSSTI(),
                checks.NewMethodTamper(),
                checks.NewBackupFiles(),
                checks.NewSSRFMetadata(),
                checks.NewSSRF(),
        }
        if cfg.Profile == "aggressive" {
                vulnChecks = append(vulnChecks,
                        checks.NewBlindSQLi(),
                        checks.NewCmdInjection(),
                )
        }
        vulnChecks = filterChecksByPluginSelection(vulnChecks, cfg.Plugins)
        vulnChecks = filterChecksByTuning(vulnChecks, cfg.Tuning)
        attackTargets := filterAttackSurfaceEndpoints(discovered)
        // Apply scope to attack surface too (belt-and-braces — discovered
        // was already filtered, but filterAttackSurfaceEndpoints may
        // introduce synthetic candidates in some paths).
        if scopePolicy != nil {
                kept := attackTargets[:0]
                for _, ep := range attackTargets {
                        if scopePolicy.Allowed(ep.URL) {
                                kept = append(kept, ep)
                        }
                }
                attackTargets = kept
        }
        if cfg.Verbose {
                log.Printf("Phase 2 scope: %d endpoint%s found, %d attack-surface endpoint%s checked\n", len(discovered), plural(len(discovered)), len(attackTargets), plural(len(attackTargets)))
        }

        // Parameter mutation engine (off by default; --mutate enables).
        // Generates toggled/numeric/seeded URL variants per attack-surface
        // endpoint so existing checks exercise broader parameter
        // combinations without any detection-logic changes. Capped at
        // +50% over the attack surface to keep the request budget sane.
        //
        // Forms (POST x-www-form-urlencoded) and JSON bodies surfaced by
        // the crawler / JS mining are converted into mutate.Form and
        // mutate.JSONBody so the same engine emits synthetic POST/JSON
        // mutation URLs (carrying the body in the fragment marker).
        // Findings on those URLs are tagged source=mutation:post or
        // source=mutation:json so they're distinguishable in reports.
        mutatedURLs := map[string]struct{}{}
        mutatedPOSTURLs := map[string]struct{}{}
        mutatedJSONURLs := map[string]struct{}{}
        if cfg.MutateEnabled() {
                mopts := mutate.Options{
                        Level:     mutate.ParseLevel(cfg.MutateLevel),
                        GlobalCap: (len(attackTargets) + 1) / 2,
                }
                if scopePolicy != nil {
                        mopts.ScopeAllowed = scopePolicy.Allowed
                }
                var scopeFn func(string) bool
                if scopePolicy != nil {
                        scopeFn = scopePolicy.Allowed
                }
                mopts.Forms = collectMutationForms(crawler, scopeFn)
                mopts.JSONBodies = collectMutationJSONBodies(crawler, scopeFn)
                before := len(attackTargets)
                var expanded []engine.Endpoint
                var allMutated map[string]struct{}
                expanded, allMutated = mutate.MutateEndpoints(attackTargets, mopts)
                attackTargets = expanded
                // Split the mutated set into URL / POST / JSON buckets so
                // tagging is precise (source=mutation vs :post vs :json).
                for u := range allMutated {
                        switch {
                        case strings.Contains(u, "#__POST__"):
                                mutatedPOSTURLs[u] = struct{}{}
                        case strings.Contains(u, "#__JSON__"):
                                mutatedJSONURLs[u] = struct{}{}
                        default:
                                mutatedURLs[u] = struct{}{}
                        }
                }
                if cfg.Verbose {
                        log.Printf("Mutate: level=%s added %d url + %d post + %d json mutation%s (%d → %d, forms=%d json-bodies=%d)",
                                mutateLevelName(mopts.Level),
                                len(mutatedURLs), len(mutatedPOSTURLs), len(mutatedJSONURLs),
                                plural(len(allMutated)),
                                before, len(attackTargets),
                                len(mopts.Forms), len(mopts.JSONBodies))
                }
        }

        // Replace the static startup estimate with a workload-aware one now
        // that Phase 1 has resolved the attack surface. Budget = Phase 1
        // elapsed + Phase 2 projected, clipped to the timeout and the
        // remaining request budget.
        dynUB := dynamicUpperBound(len(attackTargets), len(vulnChecks), cfg.RPS, cfg.MaxRequests, timeout, time.Since(scanStart))
        fmt.Printf("  Est. time %s (refined after discovery: %d endpoint%s × %d check%s)\n\n",
                formatDurationShort(dynUB),
                len(attackTargets), plural(len(attackTargets)),
                len(vulnChecks), plural(len(vulnChecks)))

        phase2, _ := eng.RunPhase(ctx, vulnChecks, attackTargets)
        if len(mutatedURLs) > 0 {
                tagMutationFindings(phase2.Findings, mutatedURLs)
        }
        if len(mutatedPOSTURLs) > 0 {
                tagSourceFindings(phase2.Findings, mutatedPOSTURLs, "source=mutation:post")
        }
        if len(mutatedJSONURLs) > 0 {
                tagSourceFindings(phase2.Findings, mutatedJSONURLs, "source=mutation:json")
        }
        if len(jsMinedURLs) > 0 {
                tagSourceFindings(phase2.Findings, jsMinedURLs, "source=js-mining")
        }
        results.Findings = append(results.Findings, phase2.Findings...)

        // --- PHASE 2.5: ATTACK CHAINING FOLLOW-UP ---
        //
        // High-confidence findings (SSRF, redirect, traversal) often
        // disclose URLs that are themselves scannable. When --chain is
        // set, we feed those URLs back through the vuln-check pipeline
        // up to MaxDepth hops, capped by a request budget proportional
        // to the initial attack surface. Chain-derived findings are
        // tagged with ChainOrigin so reports can show provenance.
        var chainTargetsAdded, chainMaxDepth int
        if cfg.Chain {
                cr := runChainPhase(ctx, cfg, eng, vulnChecks, scopePolicy, phase2.Findings, len(attackTargets))
                results.Findings = append(results.Findings, cr.Findings...)
                chainTargetsAdded = cr.TargetsAdded
                chainMaxDepth = cr.MaxDepth
        }

        if cfg.Searchsploit {
                enriched := checks.SearchSploitEnrich(ctx, results.Findings)
                results.Findings = append(results.Findings, enriched...)
        }

        // --- PHASE 3: CHAIN DISCOVERY ---
        //
        // Runs after all other checks so it sees the complete finding
        // set, including searchsploit enrichment. Emits CH-xxx findings
        // that tie component findings together into attack narratives.
        // Skipped on stealth (which has no phase 2 findings anyway) and
        // when the user explicitly disabled chain discovery.
        if cfg.Profile != "stealth" {
                if chains := checks.DiscoverChains(results.Findings); len(chains) > 0 {
                        if cfg.Verbose {
                                log.Printf("Chain discovery: %d attack chain%s identified", len(chains), plural(len(chains)))
                        }
                        results.Findings = append(results.Findings, chains...)
                }
        }

        // Grace window for late OOB callbacks: DNS lookups and outbound
        // curls from injected payloads often arrive seconds after the
        // triggering request completes. We wait cfg.OOBGrace (default
        // 10s) and then drain whatever landed before building the final
        // report.
        if oobProvider.Enabled() {
                grace := cfg.OOBGrace
                if grace <= 0 {
                        grace = 10 * time.Second
                }
                if cfg.Verbose {
                        log.Printf("OOB: waiting %s for late callbacks", grace)
                }
                waitCtx, waitCancel := context.WithTimeout(context.Background(), grace)
                <-waitCtx.Done()
                waitCancel()
        }
        _ = oobProvider.Close()
        results.Findings = append(results.Findings, oobFindings.drain()...)

        results.Stats = buildScanStats(cfg, client, scanStart,
                len(discovered), len(attackTargets), chainTargetsAdded, chainMaxDepth)
        return saveResultsForConfig(results, cfg)
}

// buildScanStats gathers the per-run telemetry used by the text
// renderer's SCAN SUMMARY section. No side effects — pure snapshot
// of already-collected state at the moment of call.
func buildScanStats(
        cfg config.RuntimeConfig,
        client *httpx.Client,
        scanStart time.Time,
        endpointsPhase1, endpointsPhase2, chainTargets, chainDepth int,
) *types.ScanStats {
        s := &types.ScanStats{
                Profile:         cfg.Profile,
                Duration:        time.Since(scanStart),
                EndpointsPhase1: endpointsPhase1,
                EndpointsPhase2: endpointsPhase2,
                EndpointsChain:  chainTargets,
                ChainTargets:    chainTargets,
                ChainMaxDepth:   chainDepth,
                AuthLabel:       authStatusLabel(cfg),
                Features:        enabledFeaturesList(cfg),
        }
        if client != nil {
                s.Requests = client.Requests()
        }
        return s
}

// authStatusLabel summarises the auth configuration for the summary
// block. "none" when nothing's configured; a comma-joined list of
// active mechanisms otherwise.
func authStatusLabel(cfg config.RuntimeConfig) string {
        var parts []string
        if strings.TrimSpace(cfg.LoginURL) != "" {
                parts = append(parts, "login")
        }
        if strings.TrimSpace(cfg.BearerToken) != "" {
                parts = append(parts, "bearer")
        }
        if strings.TrimSpace(cfg.Cookie) != "" || strings.TrimSpace(cfg.CookieFile) != "" || len(cfg.AuthCookies) > 0 {
                parts = append(parts, "cookie")
        }
        if len(cfg.AuthHeaders) > 0 {
                parts = append(parts, "headers")
        }
        if strings.TrimSpace(cfg.AuthProfile) != "" {
                parts = append(parts, "profile")
        }
        if len(parts) == 0 {
                return "none"
        }
        return strings.Join(parts, "+")
}

// enabledFeaturesList returns the human-facing feature labels to
// include on the Features summary line. Order is deterministic
// (mutate → chain → headless → oob → searchsploit) so the output
// doesn't flap across runs.
func enabledFeaturesList(cfg config.RuntimeConfig) []string {
        var f []string
        if cfg.MutateEnabled() {
                f = append(f, "mutate")
        }
        if cfg.Chain {
                f = append(f, "chain")
        }
        if cfg.Headless {
                f = append(f, "headless")
        }
        if cfg.JSMining {
                f = append(f, "js-mining")
        }
        if cfg.OOB {
                f = append(f, "oob")
        }
        if cfg.Searchsploit {
                f = append(f, "searchsploit")
        }
        return f
}

