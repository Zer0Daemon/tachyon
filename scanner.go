// tachyon/scanner.go
package main

import (
        "context"
        "encoding/csv"
        "encoding/xml"
        "fmt"
        "io"
        "log"
        "net/url"
        "os"
        "sort"
        "strings"
        "sync"
        "time"

        "github.com/Zer0Daemon/tachyon/internal/browser"
        "github.com/Zer0Daemon/tachyon/internal/chain"
        "github.com/Zer0Daemon/tachyon/internal/checks"
        "github.com/Zer0Daemon/tachyon/internal/config"
        "github.com/Zer0Daemon/tachyon/internal/engine"
        "github.com/Zer0Daemon/tachyon/internal/httpx"
        "github.com/Zer0Daemon/tachyon/internal/mutate"
        "github.com/Zer0Daemon/tachyon/internal/oob"
        "github.com/Zer0Daemon/tachyon/internal/report"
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
        mutatedURLs := map[string]struct{}{}
        if cfg.MutateEnabled() {
                mopts := mutate.Options{
                        Level:    mutate.ParseLevel(cfg.MutateLevel),
                        GlobalCap: (len(attackTargets) + 1) / 2,
                }
                if scopePolicy != nil {
                        mopts.ScopeAllowed = scopePolicy.Allowed
                }
                before := len(attackTargets)
                var expanded []engine.Endpoint
                expanded, mutatedURLs = mutate.MutateEndpoints(attackTargets, mopts)
                attackTargets = expanded
                if cfg.Verbose {
                        log.Printf("Mutate: level=%s added %d endpoint%s (%d → %d)",
                                mutateLevelName(mopts.Level),
                                len(mutatedURLs), plural(len(mutatedURLs)),
                                before, len(attackTargets))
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

// oobSink collects OOB-001 findings produced by the collector
// goroutine. Accessing findings is safe from any goroutine as long as
// callers observe the happens-before imposed by Close/wait.
type oobSink struct {
        mu       sync.Mutex
        findings []types.Finding
        done     chan struct{}
}

// drain blocks until the collector goroutine exits, then returns all
// findings it accumulated. Call exactly once, after Close on the
// provider, so the range loop over Interactions() terminates.
func (o *oobSink) drain() []types.Finding {
        <-o.done
        o.mu.Lock()
        defer o.mu.Unlock()
        return o.findings
}

// startOOBCollector launches a goroutine that ranges over the
// provider's Interactions channel and builds an OOB-001 finding for
// every event. Returns a sink the scanner drains after closing the
// provider at end of scan. Safe to call with NoopProvider — the noop
// channel never delivers, the goroutine idles until Close.
func startOOBCollector(ctx context.Context, provider oob.Provider) *oobSink {
        sink := &oobSink{done: make(chan struct{})}
        go func() {
                defer close(sink.done)
                for ev := range provider.Interactions() {
                        f := buildOOBFinding(ev)
                        sink.mu.Lock()
                        sink.findings = append(sink.findings, f)
                        sink.mu.Unlock()
                }
        }()
        return sink
}

// buildOOBFinding converts one provider Interaction into a Finding.
// The correlated Context, if any, carries the (check, URL, param)
// that minted the payload — that's what elevates the callback from
// "something touched our listener" to "this specific probe landed".
func buildOOBFinding(ev oob.Interaction) types.Finding {
        origin := strings.TrimSpace(ev.Context.URL)
        param := strings.TrimSpace(ev.Context.Param)
        checkID := strings.TrimSpace(ev.Context.CheckID)

        desc := fmt.Sprintf("OOB interaction confirmed via %s callback (source=%s)", ev.Protocol, ev.Source)
        if origin != "" {
                desc = fmt.Sprintf("OOB interaction confirmed at %s via %s callback", origin, ev.Protocol)
                if param != "" {
                        desc += fmt.Sprintf(" (param=%s, check=%s)", param, checkID)
                }
        }

        method := ev.Context.Method
        if method == "" {
                method = "GET"
        }

        return types.Finding{
                VulnerabilityID: "OOB-001",
                Severity:        "CRITICAL",
                Description:     desc,
                Remediation:     "Block outbound network egress from the application server to untrusted destinations, validate and sanitise all user input that reaches system calls, template engines, URL fetchers, or SQL drivers, and audit the code path that emitted this callback.",
                Request:         types.ScanRequest{URL: origin, Method: method, InjectedParam: param},
                Verification: types.Verification{
                        Status:     "verified",
                        Confidence: 0.98,
                        Method:     "oob-callback",
                },
                Evidence: []types.Evidence{{
                        Step:   "trigger",
                        Title:  fmt.Sprintf("OOB %s callback", ev.Protocol),
                        URL:    origin,
                        Notes:  fmt.Sprintf("origin_check=%s param=%s protocol=%s source=%s id=%s", checkID, param, ev.Protocol, ev.Source, ev.ID),
                        Snippet: ev.RawEvent,
                }},
        }
}

// saveResultsForConfig dispatches to the correct output mode.
// Dual-output (--output-format / --output-file): text UI to stdout AND
// the requested formatted report silently written to disk.
// Legacy mode (--output / -output): a single destination, to file if
// OutputPath resolves to a real path, otherwise stdout.
func saveResultsForConfig(results types.Results, cfg config.RuntimeConfig) error {
        if strings.TrimSpace(cfg.OutputFormat) != "" || strings.TrimSpace(cfg.OutputFile) != "" {
                return saveDualOutput(results, cfg.OutputFormat, cfg.OutputFile)
        }
        return SaveResults(results, cfg.Output, cfg.OutputPath)
}

// saveDualOutput renders the text UI to stdout and writes the
// formatted report to outputFile. Errors from the file write are
// returned; the stdout render is best-effort.
func saveDualOutput(results types.Results, format, outputFile string) error {
        results = report.BakeResults(results)
        printTextReport(os.Stdout, results)

        if err := os.MkdirAll(dirOf(outputFile), 0o755); err != nil && dirOf(outputFile) != "." {
                return err
        }
        file, err := os.Create(outputFile)
        if err != nil {
                return err
        }
        defer file.Close()
        return writeFormatted(file, results, format)
}

// writeFormatted renders `results` in the chosen format to w.
// Assumes results have already been baked.
func writeFormatted(w io.Writer, results types.Results, format string) error {
        switch format {
        case "json":
                data, err := results.ToJSON()
                if err != nil {
                        return err
                }
                _, err = fmt.Fprintln(w, string(data))
                return err
        case "sarif":
                data, err := report.ToSARIF(results)
                if err != nil {
                        return err
                }
                _, err = fmt.Fprintln(w, string(data))
                return err
        case "html":
                data, err := report.ToHTML(results)
                if err != nil {
                        return err
                }
                _, err = fmt.Fprintln(w, string(data))
                return err
        case "pentest-html", "report-html":
                data, err := report.ToPentestHTML(results)
                if err != nil {
                        return err
                }
                _, err = fmt.Fprintln(w, string(data))
                return err
        case "pentest-md", "pentest-markdown", "report-md":
                data, err := report.ToPentestMarkdown(results)
                if err != nil {
                        return err
                }
                _, err = fmt.Fprintln(w, string(data))
                return err
        case "xml":
                data, err := xml.MarshalIndent(results, "", "  ")
                if err != nil {
                        return err
                }
                _, err = fmt.Fprintf(w, "%s%s\n", xml.Header, string(data))
                return err
        case "csv":
                writer := csv.NewWriter(w)
                writer.Write([]string{"ID", "Severity", "Description"})
                for _, f := range results.Findings {
                        writer.Write([]string{f.VulnerabilityID, f.Severity, f.Description})
                }
                writer.Flush()
                return writer.Error()
        default:
                printTextReport(w, results)
                return nil
        }
}

func SaveResults(results types.Results, format string, outputPath string) error {
        results = report.BakeResults(results)
        w := io.Writer(os.Stdout)
        if strings.TrimSpace(outputPath) != "" && outputPath != "." && !isLikelyFormatToken(outputPath) {
                if err := os.MkdirAll(dirOf(outputPath), 0o755); err != nil && dirOf(outputPath) != "." {
                        return err
                }
                file, err := os.Create(outputPath)
                if err != nil {
                        return err
                }
                defer file.Close()
                w = file
        }
        return writeFormatted(w, results, format)
}

// ---------------------------------------------------------------------------
// Text report — the human-readable output that ships when --output=text
// (the default). Redesigned for clarity and consistency:
//
//   * Single 2-space indent inside sections
//   * Box-drawing separators (no more === rules)
//   * Auto-detected ANSI colour when stdout is a TTY and NO_COLOR is unset
//   * Severity and verification rendered with symbols (● ✓ ? ·) so they
//     remain readable when colour is disabled
//   * Section order: header → summary → actionable findings → discovery
//
// The renderer never uses ANSI when the output is going to a file or pipe.
// ---------------------------------------------------------------------------

// termStyle carries ANSI colour codes. All empty when colour is off,
// so callers can concat them unconditionally.
type termStyle struct {
        bold      string
        dim       string
        reset     string
        critical  string
        high      string
        medium    string
        low       string
        info      string
        verified  string
        suspected string
        accent    string
}

func newTermStyle(w io.Writer) termStyle {
        if !isTTYWriter(w) || os.Getenv("NO_COLOR") != "" {
                return termStyle{}
        }
        return termStyle{
                bold:      "\x1b[1m",
                dim:       "\x1b[2m",
                reset:     "\x1b[0m",
                critical:  "\x1b[1;31m", // bold red
                high:      "\x1b[31m",   // red
                medium:    "\x1b[33m",   // yellow
                low:       "\x1b[36m",   // cyan
                info:      "\x1b[90m",   // bright black
                verified:  "\x1b[32m",   // green
                suspected: "\x1b[33m",   // yellow
                accent:    "\x1b[36m",   // cyan
        }
}

func isTTYWriter(w io.Writer) bool {
        f, ok := w.(*os.File)
        if !ok {
                return false
        }
        st, err := f.Stat()
        if err != nil {
                return false
        }
        return (st.Mode() & os.ModeCharDevice) != 0
}

// severityGlyph returns the two-character glyph plus colour for a severity.
func (s termStyle) severityGlyph(sev string) (symbol, colour, reset string) {
        switch strings.ToUpper(strings.TrimSpace(sev)) {
        case "CRITICAL":
                return "● ", s.critical, s.reset
        case "HIGH":
                return "● ", s.high, s.reset
        case "MEDIUM":
                return "● ", s.medium, s.reset
        case "LOW":
                return "• ", s.low, s.reset
        case "INFO":
                return "· ", s.info, s.reset
        }
        return "· ", s.info, s.reset
}

// verifGlyph returns the verification indicator.
func (s termStyle) verifGlyph(status string) (symbol, colour, reset string) {
        switch strings.ToLower(strings.TrimSpace(status)) {
        case "verified":
                return "✓", s.verified, s.reset
        case "suspected":
                return "?", s.suspected, s.reset
        }
        return "·", s.dim, s.reset
}

func printTextReport(w io.Writer, results types.Results) {
        st := newTermStyle(w)

        total := len(results.Findings)
        sevCounts := map[string]int{
                "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0, "OTHER": 0,
        }
        verifCounts := map[string]int{
                "verified": 0, "suspected": 0, "unverified": 0, "unknown": 0,
        }

        grouped := map[string][]types.Finding{}
        for _, f := range results.Findings {
                sev := strings.ToUpper(strings.TrimSpace(f.Severity))
                if _, ok := sevCounts[sev]; ok {
                        sevCounts[sev]++
                } else {
                        sevCounts["OTHER"]++
                }

                vs := strings.ToLower(strings.TrimSpace(f.Verification.Status))
                switch vs {
                case "verified", "suspected", "unverified":
                        verifCounts[vs]++
                default:
                        verifCounts["unknown"]++
                }

                key := strings.TrimSpace(f.VulnerabilityID)
                if key == "" {
                        key = "UNKNOWN"
                }
                grouped[key] = append(grouped[key], f)
        }

        ids := make([]string, 0, len(grouped))
        discoveryIDs := make([]string, 0, len(grouped))
        for id := range grouped {
                if isDiscoveryFindingID(id) {
                        discoveryIDs = append(discoveryIDs, id)
                } else {
                        ids = append(ids, id)
                }
        }
        sort.Slice(ids, func(i, j int) bool {
                pi := findingPriority(ids[i])
                pj := findingPriority(ids[j])
                return pi < pj || (pi == pj && ids[i] < ids[j])
        })
        sort.Slice(discoveryIDs, func(i, j int) bool { return discoveryIDs[i] < discoveryIDs[j] })

        // ---- Header box ----
        fmt.Fprintln(w)
        fmt.Fprintf(w, "%s╭──── TACHYON SCAN REPORT ─────────────────────────────────────────%s\n", st.bold, st.reset)
        printHeaderField(w, st, "Target", fallback(results.ScanTarget, "unknown"))
        printHeaderField(w, st, "Run date", fallback(results.RunDate, "unknown"))
        printHeaderField(w, st, "Findings", fmt.Sprintf("%d", total))
        fmt.Fprintf(w, "%s╰──────────────────────────────────────────────────────────────────%s\n", st.bold, st.reset)

        // ---- Scan Summary (operational telemetry) ----
        // Populated by the scanner just before save. Skipped on outputs
        // that come from tooling that doesn't populate Stats (e.g. the
        // test harness using printTextReport directly).
        printScanSummary(w, st, results.Stats)

        // ---- Discovered Paths (top of report) ----
        // Surfaces the recursive D-001 → C-001 discovery output up front so
        // operators see the attack surface before scrolling. Pulls URLs
        // from any C-/D-prefixed finding (path discovery, crawl seeds).
        printDiscoveredPaths(w, st, results.Findings)

        // ---- Harvested Emails ----
        // Emails scraped out of crawled pages and JS bundles (C-003).
        // Placed alongside discovered paths so operators see recon output
        // together.
        printHarvestedEmails(w, st, results.Findings)

        // ---- Findings Summary ----
        fmt.Fprintln(w)
        printSectionTitle(w, st, "FINDINGS SUMMARY")
        printSummaryLine(w, st, sevCounts, verifCounts)

        if total == 0 {
                fmt.Fprintln(w)
                printSectionTitle(w, st, "RESULT")
                fmt.Fprintf(w, "  %sNo findings detected.%s\n", st.dim, st.reset)
                fmt.Fprintln(w)
                return
        }

        // ---- Actionable findings, grouped by severity ----
        // Top-level grouping is by severity (CRITICAL → INFO) so the
        // report's reading order matches triage order. Within each
        // severity, findings are still grouped by VulnerabilityID —
        // printFindingGroup handles collapsing multiple same-vuln
        // instances (different params, different URLs) under one
        // card with an "N instances" badge.
        if len(ids) > 0 {
                fmt.Fprintln(w)
                printSectionTitle(w, st, "FINDINGS")
                for _, sev := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"} {
                        groupsInSev := filterGroupsBySeverity(ids, grouped, sev)
                        if len(groupsInSev) == 0 {
                                continue
                        }
                        printSeverityHeading(w, st, sev, len(groupsInSev))
                        for _, id := range groupsInSev {
                                printFindingGroup(w, st, id, grouped[id])
                        }
                }
                // Any finding whose severity didn't match the
                // canonical set (misspelled, non-standard) — show
                // once at the end so it's not silently dropped.
                other := filterGroupsBySeverity(ids, grouped, "")
                if len(other) > 0 {
                        printSeverityHeading(w, st, "OTHER", len(other))
                        for _, id := range other {
                                printFindingGroup(w, st, id, grouped[id])
                        }
                }
        }

        // ---- Discovery/Recon ----
        if len(discoveryIDs) > 0 {
                fmt.Fprintln(w)
                printSectionTitle(w, st, "DISCOVERY & RECON")
                for _, id := range discoveryIDs {
                        printFindingGroup(w, st, id, grouped[id])
                }
        }

        fmt.Fprintln(w)
}

// filterGroupsBySeverity returns the subset of vuln-ID groups whose
// highest-severity finding matches `sev`. Passing "" returns groups
// whose top severity is none of the canonical levels (the "OTHER"
// bucket — rare, but we'd rather surface them than hide them).
func filterGroupsBySeverity(ids []string, grouped map[string][]types.Finding, sev string) []string {
        canonical := map[string]bool{"CRITICAL": true, "HIGH": true, "MEDIUM": true, "LOW": true, "INFO": true}
        var out []string
        for _, id := range ids {
                top := groupTopSeverity(grouped[id])
                if sev == "" {
                        if !canonical[top] {
                                out = append(out, id)
                        }
                        continue
                }
                if top == sev {
                        out = append(out, id)
                }
        }
        return out
}

// groupTopSeverity returns the highest severity found in a group of
// findings. "Highest" is the one with the lowest severityRank, which
// matches the user's intuition (CRITICAL > HIGH > MEDIUM > …).
func groupTopSeverity(items []types.Finding) string {
        if len(items) == 0 {
                return ""
        }
        best := strings.ToUpper(strings.TrimSpace(items[0].Severity))
        bestRank := severityRank(best)
        for _, f := range items[1:] {
                sev := strings.ToUpper(strings.TrimSpace(f.Severity))
                if r := severityRank(sev); r < bestRank {
                        best, bestRank = sev, r
                }
        }
        return best
}

// printSeverityHeading renders the per-severity subsection header
// inside FINDINGS: a coloured glyph + label + the count of distinct
// vuln IDs that live under it.
func printSeverityHeading(w io.Writer, st termStyle, sev string, groupCount int) {
        sym, col, reset := st.severityGlyph(sev)
        fmt.Fprintf(w, "\n  %s%s%s%s  %s%d group%s%s\n",
                col, sym, sev, reset,
                st.dim, groupCount, plural(groupCount), st.reset,
        )
}

// printScanSummary renders the operational SCAN SUMMARY block: what
// the scan ran, how long it took, and how many requests / endpoints
// went through the wire. Silently skipped when Stats is nil so tests
// that construct bare Results still render cleanly.
func printScanSummary(w io.Writer, st termStyle, stats *types.ScanStats) {
        if stats == nil {
                return
        }
        fmt.Fprintln(w)
        printSectionTitle(w, st, "SCAN SUMMARY")

        kv := func(label, value string) {
                fmt.Fprintf(w, "  %s%-14s%s %s\n", st.dim, label, st.reset, value)
        }

        if stats.Profile != "" {
                kv("Profile", stats.Profile)
        }
        if stats.Duration > 0 {
                kv("Duration", formatScanDuration(stats.Duration))
        }
        if stats.Requests > 0 {
                kv("Requests", fmt.Sprintf("%d", stats.Requests))
        }
        scanned := stats.EndpointsPhase1
        if stats.EndpointsPhase2 > 0 {
                scanned = stats.EndpointsPhase1
                kv("Endpoints", fmt.Sprintf("%d discovered · %d scanned", stats.EndpointsPhase1, stats.EndpointsPhase2))
        } else if scanned > 0 {
                kv("Endpoints", fmt.Sprintf("%d discovered", scanned))
        }
        if stats.ChainTargets > 0 {
                kv("Chain", fmt.Sprintf("+%d target%s · depth %d", stats.ChainTargets, plural(stats.ChainTargets), stats.ChainMaxDepth))
        }
        if len(stats.Features) > 0 {
                kv("Features", strings.Join(stats.Features, " · "))
        }
        if stats.AuthLabel != "" {
                kv("Auth", stats.AuthLabel)
        }
}

// formatScanDuration renders durations in the same shape the startup
// block uses ("12s", "3m 15s", "1h 2m"). Whole-second granularity.
func formatScanDuration(d time.Duration) string {
        if d < time.Second {
                return "<1s"
        }
        d = d.Round(time.Second)
        h := d / time.Hour
        d -= h * time.Hour
        m := d / time.Minute
        d -= m * time.Minute
        s := d / time.Second
        switch {
        case h > 0:
                return fmt.Sprintf("%dh %dm", h, m)
        case m > 0:
                return fmt.Sprintf("%dm %ds", m, s)
        default:
                return fmt.Sprintf("%ds", s)
        }
}

func printHeaderField(w io.Writer, st termStyle, label, value string) {
        fmt.Fprintf(w, "%s│%s %s%-10s%s %s\n", st.bold, st.reset, st.dim, label, st.reset, value)
}

func printDiscoveredPaths(w io.Writer, st termStyle, findings []types.Finding) {
        seen := map[string]struct{}{}
        var urls []string
        add := func(u string) {
                u = strings.TrimSpace(u)
                if u == "" {
                        return
                }
                if _, ok := seen[u]; ok {
                        return
                }
                seen[u] = struct{}{}
                urls = append(urls, u)
        }
        for _, f := range findings {
                if !isDiscoveryFindingID(f.VulnerabilityID) {
                        continue
                }
                add(f.Request.URL)
                for _, ev := range f.Evidence {
                        add(ev.URL)
                }
        }
        if len(urls) == 0 {
                return
        }
        sort.Strings(urls)

        fmt.Fprintln(w)
        printSectionTitle(w, st, fmt.Sprintf("DISCOVERED PATHS (%d)", len(urls)))
        for _, u := range urls {
                fmt.Fprintf(w, "  %s↳%s %s\n", st.dim, st.reset, u)
        }
}

func printHarvestedEmails(w io.Writer, st termStyle, findings []types.Finding) {
        seen := map[string]struct{}{}
        var emails []string
        for _, f := range findings {
                if strings.TrimSpace(f.VulnerabilityID) != "C-003" {
                        continue
                }
                for _, ev := range f.Evidence {
                        e := strings.TrimSpace(ev.Title)
                        if e == "" {
                                e = strings.TrimSpace(ev.Snippet)
                        }
                        if e == "" {
                                continue
                        }
                        if _, ok := seen[e]; ok {
                                continue
                        }
                        seen[e] = struct{}{}
                        emails = append(emails, e)
                }
        }
        if len(emails) == 0 {
                return
        }
        sort.Strings(emails)

        fmt.Fprintln(w)
        printSectionTitle(w, st, fmt.Sprintf("HARVESTED EMAILS (%d)", len(emails)))
        for _, e := range emails {
                fmt.Fprintf(w, "  %s✉%s %s\n", st.dim, st.reset, e)
        }
}

func printSectionTitle(w io.Writer, st termStyle, title string) {
        fmt.Fprintf(w, "  %s%s%s\n", st.bold, title, st.reset)
        fmt.Fprintf(w, "  %s%s%s\n", st.dim, strings.Repeat("─", 66), st.reset)
}

func printSummaryLine(w io.Writer, st termStyle, sev, verif map[string]int) {
        fmt.Fprintf(w, "  %sSeverity%s       ", st.dim, st.reset)
        parts := []string{}
        if sev["CRITICAL"] > 0 {
                parts = append(parts, fmt.Sprintf("%s● %d critical%s", st.critical, sev["CRITICAL"], st.reset))
        }
        if sev["HIGH"] > 0 {
                parts = append(parts, fmt.Sprintf("%s● %d high%s", st.high, sev["HIGH"], st.reset))
        }
        if sev["MEDIUM"] > 0 {
                parts = append(parts, fmt.Sprintf("%s● %d medium%s", st.medium, sev["MEDIUM"], st.reset))
        }
        if sev["LOW"] > 0 {
                parts = append(parts, fmt.Sprintf("%s• %d low%s", st.low, sev["LOW"], st.reset))
        }
        if sev["INFO"] > 0 {
                parts = append(parts, fmt.Sprintf("%s· %d info%s", st.info, sev["INFO"], st.reset))
        }
        if len(parts) == 0 {
                parts = append(parts, fmt.Sprintf("%snone%s", st.dim, st.reset))
        }
        fmt.Fprintln(w, strings.Join(parts, "   "))

        fmt.Fprintf(w, "  %sVerification%s   ", st.dim, st.reset)
        vparts := []string{}
        if verif["verified"] > 0 {
                vparts = append(vparts, fmt.Sprintf("%s✓ %d verified%s", st.verified, verif["verified"], st.reset))
        }
        if verif["suspected"] > 0 {
                vparts = append(vparts, fmt.Sprintf("%s? %d suspected%s", st.suspected, verif["suspected"], st.reset))
        }
        if verif["unverified"] > 0 {
                vparts = append(vparts, fmt.Sprintf("%s· %d unverified%s", st.dim, verif["unverified"], st.reset))
        }
        if verif["unknown"] > 0 {
                vparts = append(vparts, fmt.Sprintf("%s· %d unknown%s", st.dim, verif["unknown"], st.reset))
        }
        if len(vparts) == 0 {
                vparts = append(vparts, fmt.Sprintf("%s(no verification data)%s", st.dim, st.reset))
        }
        fmt.Fprintln(w, strings.Join(vparts, "   "))
}

func printFindingGroup(w io.Writer, st termStyle, id string, items []types.Finding) {
        sort.Slice(items, func(i, j int) bool {
                si := severityRank(items[i].Severity)
                sj := severityRank(items[j].Severity)
                if si != sj {
                        return si < sj
                }
                return items[i].Description < items[j].Description
        })

        head := items[0]
        sym, col, reset := st.severityGlyph(head.Severity)
        sev := safeSeverity(head.Severity)
        name := fallback(extractShortName(head.Description), id)

        // Group title: ● CRITICAL  S-001   SQL Injection                  2 instances
        fmt.Fprintf(w, "\n  %s%s%-8s%s  %s%-6s%s  %s  %s%d instance%s%s\n",
                col, sym, sev, reset,
                st.bold, id, st.reset,
                name,
                st.dim, len(items), plural(len(items)), st.reset,
        )

        if strings.TrimSpace(head.Description) != "" && head.Description != name {
                fmt.Fprintf(w, "    %s%s%s\n", st.dim, cleanLine(head.Description), st.reset)
        }
        if strings.TrimSpace(head.Remediation) != "" {
                fmt.Fprintf(w, "    %sFix:%s %s\n", st.dim, st.reset, cleanLine(head.Remediation))
        }

        for idx, f := range items {
                url := fallback(strings.TrimSpace(f.Request.URL), "unknown URL")
                fmt.Fprintf(w, "    %s↳%s %s\n", st.dim, st.reset, url)
                // Provenance line for chain-derived findings. Renders
                // right under the URL so triage can see at a glance
                // that this finding came from a follow-up scan, not
                // the initial attack surface.
                if f.ChainOrigin != nil {
                        co := f.ChainOrigin
                        fmt.Fprintf(w, "      %s↳ source=%s depth=%d parent=%s%s\n",
                                st.dim, co.Source, co.Depth, co.ParentID, st.reset)
                }
                if v := verificationLine(st, f.Verification); v != "" {
                        fmt.Fprintf(w, "      %s\n", v)
                }
                printEvidence(w, st, f.Evidence)

                // Round-5: show the curl PoC on the FIRST instance only
                // (avoid repeating identical reproduction lines). Hidden
                // on chains and findings without a PoC.
                if idx == 0 && f.Repro != nil && f.Repro.Curl != "" {
                        fmt.Fprintf(w, "      %sPoC:%s %s\n", st.accent, st.reset, f.Repro.Curl)
                }
        }

        // Refs shown once per group, after the last instance.
        if len(head.References) > 0 {
                var refStrs []string
                for _, ref := range head.References {
                        if ref.ID != "" {
                                refStrs = append(refStrs, ref.ID)
                        } else if ref.Source != "" {
                                refStrs = append(refStrs, ref.Source)
                        }
                }
                if len(refStrs) > 0 {
                        fmt.Fprintf(w, "    %sRef:%s %s\n", st.dim, st.reset, strings.Join(refStrs, " · "))
                }
        }
}

func verificationLine(st termStyle, v types.Verification) string {
        if strings.TrimSpace(v.Status) == "" && v.Confidence == 0 && strings.TrimSpace(v.Method) == "" {
                return ""
        }
        sym, col, reset := st.verifGlyph(v.Status)
        parts := []string{fmt.Sprintf("%s%s %s%s", col, sym, fallback(v.Status, "unknown"), reset)}
        if v.Confidence > 0 {
                parts = append(parts, fmt.Sprintf("%sconfidence %.2f%s", st.dim, v.Confidence, st.reset))
        }
        if m := strings.TrimSpace(v.Method); m != "" {
                parts = append(parts, fmt.Sprintf("%svia %s%s", st.dim, m, st.reset))
        }
        return strings.Join(parts, " · ")
}

func printEvidence(w io.Writer, st termStyle, evidence []types.Evidence) {
        if len(evidence) == 0 {
                return
        }
        for _, ev := range evidence {
                if ev.StatusCode <= 0 && strings.TrimSpace(ev.URL) == "" &&
                        strings.TrimSpace(ev.Notes) == "" && strings.TrimSpace(ev.Snippet) == "" {
                        continue
                }
                label := evidenceLabel(ev)
                head := fmt.Sprintf("%s└─ %s%s", st.dim, label, st.reset)
                if ev.StatusCode > 0 {
                        head += fmt.Sprintf(" %sHTTP %d%s", st.accent, ev.StatusCode, st.reset)
                }
                fmt.Fprintf(w, "      %s\n", head)
                if strings.TrimSpace(ev.URL) != "" {
                        fmt.Fprintf(w, "         %s%s%s\n", st.dim, strings.TrimSpace(ev.URL), st.reset)
                }
                // Redact sensitive values (cookies, bearer tokens,
                // JWTs, credential-ish key=value pairs) before
                // rendering — evidence blobs are operator-facing,
                // and they routinely get shared in bug reports /
                // screenshots where raw secrets shouldn't leak.
                if strings.TrimSpace(ev.Notes) != "" {
                        fmt.Fprintf(w, "         %s%s%s\n", st.dim, report.RedactSensitive(cleanLine(ev.Notes)), st.reset)
                }
                if strings.TrimSpace(ev.Snippet) != "" && shouldPrintSnippet(ev) {
                        fmt.Fprintf(w, "         %s%s%s\n", st.dim, report.RedactSensitive(cleanLine(ev.Snippet)), st.reset)
                }
        }
}

// extractShortName tries to pull a short, human-friendly name out of
// a long description. Uses the text before the first " at " / " via "
// / " (" if present, otherwise returns the full description.
func extractShortName(desc string) string {
        desc = cleanLine(desc)
        for _, sep := range []string{" at ", " via ", " in ", " (", ":"} {
                if i := strings.Index(desc, sep); i > 0 && i < 50 {
                        return desc[:i]
                }
        }
        if len(desc) > 40 {
                return desc[:40]
        }
        return desc
}

// ---------------------------------------------------------------------------
// Compatibility shims — keep the old helper names so nothing else breaks
// ---------------------------------------------------------------------------

// printRule / printField / printSectionHeader / printIndentedField /
// printFindingSection / verificationSummary are kept for any callers
// that may import them. They delegate to the new renderer's style.

func printRule(w io.Writer, token string) {
        fmt.Fprintln(w, strings.Repeat(token, 66))
}

func printField(w io.Writer, label string, value string) {
        fmt.Fprintf(w, "  %-14s %s\n", label+":", value)
}

func printSectionHeader(w io.Writer, title string) {
        fmt.Fprintln(w, "  "+title)
        fmt.Fprintln(w, "  "+strings.Repeat("─", len(title)))
}

func printIndentedField(w io.Writer, label string, value string, spaces int) {
        pad := strings.Repeat(" ", spaces)
        fmt.Fprintf(w, "%s%-12s %s\n", pad, label+":", value)
}

func printFindingSection(w io.Writer, title string, ids []string, grouped map[string][]types.Finding, emptyMessage string) {
        st := newTermStyle(w)
        printSectionTitle(w, st, title)
        if len(ids) == 0 {
                fmt.Fprintf(w, "  %s%s%s\n", st.dim, emptyMessage, st.reset)
                return
        }
        for _, id := range ids {
                printFindingGroup(w, st, id, grouped[id])
        }
}

func verificationSummary(v types.Verification) string {
        parts := []string{fallback(v.Status, "unknown")}
        if v.Confidence > 0 {
                parts = append(parts, fmt.Sprintf("confidence %.2f", v.Confidence))
        }
        if strings.TrimSpace(v.Method) != "" {
                parts = append(parts, "via "+strings.TrimSpace(v.Method))
        }
        return strings.Join(parts, " | ")
}

func evidenceLabel(ev types.Evidence) string {
        if strings.TrimSpace(ev.Title) != "" {
                return cleanLine(ev.Title)
        }
        if strings.TrimSpace(ev.Step) != "" {
                return capitalize(strings.TrimSpace(ev.Step))
        }
        return "Supporting detail"
}

func cleanLine(s string) string {
        return strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
}

func isDiscoveryFindingID(id string) bool {
        u := strings.ToUpper(strings.TrimSpace(id))
        return strings.HasPrefix(u, "D-") || strings.HasPrefix(u, "C-")
}

// verifyAuthIfConfigured probes the target URL with the client's
// configured credentials before Phase 1 so a broken session shows up
// as a single line at the top of the scan instead of a report full of
// anonymous 302s. No-op when the run has no auth material (no
// --login-url, no cookie, no bearer token, no Authorization header).
// --auth-required upgrades a failed verification from a warning to a
// fatal error — consistent with the rest of the flag's semantics.
func verifyAuthIfConfigured(ctx context.Context, client *httpx.Client, cfg config.RuntimeConfig) error {
        if !authConfigured(cfg) {
                return nil
        }
        status, err := client.VerifyAuth(ctx, cfg.Target)
        if err != nil {
                log.Printf("Auth: verification FAILED - %s", err)
                if cfg.AuthRequired {
                        return fmt.Errorf("auth verification failed: %w", err)
                }
                return nil
        }
        if status.OK {
                log.Printf("Auth: verified - %s on %s", status.Reason, status.URL)
                return nil
        }
        log.Printf("Auth: verification FAILED - %s on %s", status.Reason, status.URL)
        if cfg.AuthRequired {
                return fmt.Errorf("auth verification failed: %s", status.Reason)
        }
        return nil
}

// authConfigured returns true if anything in cfg implies the scan
// expects an authenticated session: a form-login trio, or any
// Cookie/Authorization/Proxy-Authorization in the merged headers.
func authConfigured(cfg config.RuntimeConfig) bool {
        if strings.TrimSpace(cfg.LoginURL) != "" {
                return true
        }
        for _, h := range cfg.AddHeaders {
                i := strings.Index(h, ":")
                if i <= 0 {
                        continue
                }
                switch strings.ToLower(strings.TrimSpace(h[:i])) {
                case "cookie", "authorization", "proxy-authorization":
                        return true
                }
        }
        return false
}

func buildLoginConfig(cfg config.RuntimeConfig) *httpx.LoginConfig {
        if strings.TrimSpace(cfg.LoginURL) == "" {
                return nil
        }
        lc := &httpx.LoginConfig{
                URL:       strings.TrimSpace(cfg.LoginURL),
                Username:  cfg.LoginUser,
                Password:  cfg.LoginPass,
                UserField: cfg.LoginUserField,
                PassField: cfg.LoginPassField,
                CSRF:      cfg.LoginCSRF,
                CSRFField: strings.TrimSpace(cfg.LoginCSRFField),
        }
        switch {
        case strings.TrimSpace(cfg.LoginJSON) != "":
                lc.BodyType = "json"
                lc.BodyTemplate = cfg.LoginJSON
        case strings.TrimSpace(cfg.LoginData) != "":
                lc.BodyType = "form"
                lc.BodyTemplate = cfg.LoginData
        }
        return lc
}

func buildHeaderMap(cfg config.RuntimeConfig) map[string]string {
        h := map[string]string{}
        for _, raw := range cfg.AddHeaders {
                if strings.TrimSpace(raw) == "" {
                        continue
                }
                parts := strings.SplitN(raw, ":", 2)
                if len(parts) != 2 {
                        continue
                }
                k := strings.TrimSpace(parts[0])
                v := strings.TrimSpace(parts[1])
                if k != "" {
                        h[k] = v
                }
        }
        if cfg.VHost != "" {
                h["Host"] = strings.TrimSpace(cfg.VHost)
        }
        return h
}

func isLikelyFormatToken(v string) bool {
        switch strings.ToLower(strings.TrimSpace(v)) {
        case "text", "txt", "json", "xml", "csv", "sarif", "html", "htm", "sql", "sqld":
                return true
        default:
                return false
        }
}

func dirOf(path string) string {
        i := strings.LastIndex(path, "/")
        if i <= 0 {
                return "."
        }
        return path[:i]
}

func severityRank(sev string) int {
        switch strings.ToUpper(strings.TrimSpace(sev)) {
        case "CRITICAL":
                return 1
        case "HIGH":
                return 2
        case "MEDIUM":
                return 3
        case "LOW":
                return 4
        case "INFO":
                return 5
        default:
                return 6
        }
}

func findingPriority(id string) int {
        // Prioritize likely-impacting vulnerabilities over discovery/noise.
        switch {
        case strings.HasPrefix(id, "S-"):
                return 1
        case strings.HasPrefix(id, "X-"):
                return 2
        case strings.HasPrefix(id, "V-"):
                return 3
        case strings.HasPrefix(id, "G-"):
                return 4
        case strings.HasPrefix(id, "H-"):
                return 5
        case strings.HasPrefix(id, "E-"):
                return 6
        case strings.HasPrefix(id, "C-"):
                return 7
        case strings.HasPrefix(id, "D-"):
                return 8
        default:
                return 9
        }
}

func plural(n int) string {
        if n == 1 {
                return ""
        }
        return "s"
}

func truncate(s string, max int) string {
        if max <= 0 || len(s) <= max {
                return s
        }
        return s[:max] + "..."
}

func safeSeverity(s string) string {
        if strings.TrimSpace(s) == "" {
                return "UNKNOWN"
        }
        return strings.ToUpper(strings.TrimSpace(s))
}

func fallback(s, def string) string {
        if strings.TrimSpace(s) == "" {
                return def
        }
        return s
}

func shouldPrintSnippet(ev types.Evidence) bool {
        step := strings.ToLower(strings.TrimSpace(ev.Step))
        title := strings.ToLower(strings.TrimSpace(ev.Title))
        // Prefer the decisive part of a PoC chain.
        if step == "aha" || strings.Contains(title, "aha") {
                return true
        }
        // Print snippet for first-class evidence without explicit chain info.
        return step == "" && title == ""
}

func capitalize(s string) string {
        if s == "" {
                return s
        }
        b := []byte(s)
        if b[0] >= 'a' && b[0] <= 'z' {
                b[0] -= 32
        }
        return string(b)
}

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

// mergeUnique returns dst with every name in extra appended exactly
// once, preserving insertion order. Used to fold JS-mined param names
// into types.GlobalParameters before Phase 2 begins.
func mergeUnique(dst []string, extra []string) []string {
        seen := make(map[string]struct{}, len(dst)+len(extra))
        for _, s := range dst {
                seen[s] = struct{}{}
        }
        for _, s := range extra {
                s = strings.TrimSpace(s)
                if s == "" {
                        continue
                }
                if _, ok := seen[s]; ok {
                        continue
                }
                seen[s] = struct{}{}
                dst = append(dst, s)
        }
        return dst
}

func buildCompatSeedEndpoints(cfg config.RuntimeConfig) []string {
        base := strings.TrimRight(strings.TrimSpace(cfg.Target), "/")
        if base == "" {
                return nil
        }
        var out []string

        // Cgidirs compatibility
        cg := strings.TrimSpace(strings.ToLower(cfg.Cgidirs))
        if cg == "all" {
                dirs := []string{"/cgi-bin/", "/cgi/", "/scripts/"}
                for _, d := range dirs {
                        out = append(out, base+d)
                }
        } else if cg != "" && cg != "none" {
                for _, d := range strings.Fields(cfg.Cgidirs) {
                        if !strings.HasPrefix(d, "/") {
                                d = "/" + d
                        }
                        out = append(out, base+d)
                }
        }

        // Mutate compatibility (coarse support):
        // 2=password-like files, 6=directory guesses from common names.
        m := strings.TrimSpace(cfg.Mutate)
        if strings.Contains(m, "2") {
                for _, p := range []string{"/.htpasswd", "/passwd", "/passwords.txt", "/users.txt"} {
                        out = append(out, base+p)
                }
        }
        if strings.Contains(m, "6") {
                for _, p := range []string{"/admin/", "/backup/", "/old/", "/test/"} {
                        out = append(out, base+p)
                }
        }

        return out
}
