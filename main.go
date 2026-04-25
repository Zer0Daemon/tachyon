// tachyon/main.go
package main

import (
        "context"
        "crypto/rand"
        "encoding/hex"
        "fmt"
        "log"
        "os"
        "strings"
        "time"

        "github.com/Zer0Daemon/tachyon/internal/config"
)

func printBanner() {
        fmt.Println(`
@@@@@@@   @@@@@@    @@@@@@@  @@@  @@@  @@@ @@@   @@@@@@   @@@  @@@  
@@@@@@@  @@@@@@@@  @@@@@@@@  @@@  @@@  @@@ @@@  @@@@@@@@  @@@@ @@@  
  @@!    @@!  @@@  !@@       @@!  @@@  @@! !@@  @@!  @@@  @@!@!@@@  
  !@!    !@!  @!@  !@!       !@!  @!@  !@! @!!  !@!  @!@  !@!!@!@!  
  @!!    @!@!@!@!  !@!       @!@!@!@!   !@!@!   @!@  !@!  @!@ !!@!  
  !!!    !!!@!!!!  !!!       !!!@!!!!    @!!!   !@!  !!!  !@!  !!!  
  !!:    !!:  !!!  :!!       !!:  !!!    !!:    !!:  !!!  !!:  !!!  
  :!:    :!:  !:!  :!:       :!:  !:!    :!:    :!:  !:!  :!:  !:!  
   ::    ::   :::   ::: :::  ::   :::     ::    ::::: ::   ::   ::  
   :      :   : :   :: :: :   :   : :     :      : :  :   ::    :  `)
}

func generateWebToken() string {
        b := make([]byte, 24)
        if _, err := rand.Read(b); err != nil {
                return "tachyon-insecure-fallback-token"
        }
        return hex.EncodeToString(b)
}

func main() {
        log.SetFlags(0)

        // Check for --web mode and related flags before full CLI parsing.
        webMode := false
        webPort := 8080
        webBind := "127.0.0.1" // SAFE DEFAULT: loopback only
        webToken := ""
        webAllowPrivate := false
        webNoAuth := false

        filteredArgs := make([]string, 0, len(os.Args[1:]))
        for i := 0; i < len(os.Args[1:]); i++ {
                arg := os.Args[1:][i]
                switch {
                case arg == "--web":
                        webMode = true
                        continue
                case arg == "--port" && i+1 < len(os.Args[1:]):
                        fmt.Sscan(os.Args[1:][i+1], &webPort)
                        i++
                        continue
                case arg == "--bind" && i+1 < len(os.Args[1:]):
                        webBind = os.Args[1:][i+1]
                        i++
                        continue
                case arg == "--web-token" && i+1 < len(os.Args[1:]):
                        webToken = os.Args[1:][i+1]
                        i++
                        continue
                case arg == "--allow-private":
                        webAllowPrivate = true
                        continue
                case arg == "--web-no-auth":
                        webNoAuth = true
                        continue
                }
                filteredArgs = append(filteredArgs, arg)
        }

        if webMode {
                // Generate a token if not supplied, unless user explicitly disabled auth.
                if webToken == "" && !webNoAuth {
                        webToken = generateWebToken()
                        log.Printf("[INFO] Generated web UI auth token: %s", webToken)
                        log.Printf("[INFO] Send it as 'X-Tachyon-Token' header or '?token=' query param.")
                }
                if webNoAuth {
                        log.Printf("[WARN] --web-no-auth set: web UI is UNAUTHENTICATED. Do not expose publicly.")
                }
                if webBind == "0.0.0.0" || webBind == "::" {
                        log.Printf("[WARN] --bind %s: web UI is reachable on all interfaces.", webBind)
                        log.Printf("[WARN] Ensure firewall rules and authentication are in place.")
                }

                opts := WebServerOptions{
                        Bind:         webBind,
                        Port:         webPort,
                        Token:        webToken,
                        AllowPrivate: webAllowPrivate,
                        NoAuth:       webNoAuth,
                }
                if err := StartWebServer(opts); err != nil {
                        log.Fatalf("Web server error: %v\n", err)
                }
                return
        }

        cfg, err := config.ParseArgs(filteredArgs)
        if err != nil {
                fmt.Printf("Error: %v\n\n", err)
                printHelp()
                os.Exit(1)
        }

        if cfg.ShowHelp {
                printHelp()
                return
        }
        if cfg.ListPlugins {
                printPluginList()
                return
        }
        if cfg.ShowVersion {
                printBanner()
                return
        }

        if cfg.Target == "" {
                fmt.Printf("Error: missing target (use --target or -host/-url)\n\n")
                printHelp()
                os.Exit(1)
        }

        printBanner()

        // Startup summary. Compact block printed before the scan begins;
        // --verbose adds a longer detail line underneath.
        fmt.Printf("\n  Target    %s\n", cfg.Target)
        fmt.Printf("  Profile   %s\n", config.ProfileDescription(cfg.Profile))
        fmt.Printf("  Rate      %s\n", startupRateSummary(cfg))
        if feats := startupFeatureSummary(cfg); feats != "" {
                fmt.Printf("  Features  %s\n", feats)
        }
        fmt.Printf("  Auth      %s\n", startupAuthSummary(cfg))
        fmt.Printf("  Est. time %s\n\n", estimateScanDuration(cfg))

        if cfg.Verbose {
                log.Printf("threads=%d timeout=%s rps=%.1f max-requests=%d output=%s",
                        cfg.Threads, cfg.Timeout, cfg.RPS, cfg.MaxRequests, cfg.Output)
        }

        err = RunScannerWithConfig(context.Background(), cfg)
        if err != nil {
                log.Fatalf("Scan failed: %v\n", err)
        }

        if cfg.Verbose {
                log.Println("Scan completed.")
        }
}

func printHelp() {
        printBanner()
        fmt.Printf(`
Usage:
  tachyon --target <url> [options]
  tachyon --web [--bind <addr>] [--port <n>] [--web-token <tok>]
                                         Start the web UI (default: 127.0.0.1:8080)

Core Options:
  --target <url>           Target URL to scan (required), e.g. http://example.com
  --profile <n>            Scan profile (default: normal). See Profiles below.
  --threads <n>            Max worker concurrency (overrides profile default)
  --timeout <duration>     Total scan timeout, e.g. 30s, 2m, 5m
  --output <format>        Output format (default: text).
                           Formats:
                             text          human-readable terminal output
                             json          machine-readable findings
                             xml / csv     interop formats
                             sarif         code-scanning platforms (GitHub, etc.)
                             html          analyst dashboard
                             pentest-md    client-deliverable Markdown report
                             pentest-html  client-deliverable HTML report (print-ready)
  --output-format <fmt>    Dual-output: keep the terminal UI on stdout AND
                           silently write a formatted report to disk.
                           Supported formats (same set as --output):
                             text          human-readable terminal output
                             json          machine-readable findings
                             xml / csv     interop formats
                             sarif         code-scanning platforms (GitHub, etc.)
                             html          analyst dashboard
                             pentest-md    client-deliverable Markdown report
                             pentest-html  client-deliverable HTML report (print-ready)
                           If omitted, the format is inferred from the
                           --output-file extension (defaults to text).
  --output-file <path>     Destination for the dual-output report. Defaults
                           to ./tachyon-report.<ext> in the current directory;
                           a trailing-slash directory is also accepted.
  --verbose                Enable phase/config lifecycle logging
  --version                Print Tachyon version and exit

Profiles:
  Profiles are opinionated presets for specific use cases. Each one
  sets its own request budget AND its own active-check set.

  -X  stealth       Passive recon only. NO active injection checks.
                    Use for: fragile production, bug-bounty first pass,
                    rate-limited APIs.
                    Defaults: 5 threads · 2 rps · 500 requests · 5m
                    Phase 1:  W-001 + H-000 + V-000 + G-001 + CR-001 + K-001 + J-001
                    Phase 2:  skipped
                    Email:    on (passive regex, no extra requests)
                    Chain:    off   (Phase 2 skipped — nothing to chain)
                    Headless: off

  -P  polite        Active checks, conservative rate. No time-based probes.
                    Use for: authorized assessments on shared staging,
                    agreed-rate engagements.
                    Defaults: 15 threads · 8 rps · 2k requests · 5m
                    Phase 1:  W-001 + H-000 + V-000 + G-001 + CR-001 + K-001 + J-001
                    Phase 2:  S-001 + X-001 + T-001 + R-001 + I-001 + M-001 + B-001 + SS-001
                    Email:    off (minimize PII collection; --email to enable)
                    Chain:    off   (conservative rate; --chain to enable)
                    Headless: off   (browser cost; --headless to enable)

  -N  normal        Balanced everyday scanning (default).
                    Use for: routine sweeps on targets you control.
                    Defaults: 50 threads · 30 rps · 10k requests · 10m
                    Phase 1:  same as polite
                    Phase 2:  same as polite
                    Email:    on
                    Chain:    off   (opt in with --chain)
                    Headless: off   (opt in with --headless)

  -A  aggressive    All checks, high concurrency, searchsploit enabled.
                    Use for: CTFs, internal authorized tests, CI against
                    disposable targets.
                    Defaults: 150 threads · 100 rps · 100k requests · 15m
                    Phase 1:  same as polite
                    Phase 2:  all of normal + S-002 blind SQLi + C-002 cmd injection
                    Email:    on
                    Chain:    on    (+30%% budget, depth 2 follow-up)
                    Headless: on    (chromedp XSS confirmation)

  Legacy -S is accepted as an alias for -X stealth.
  Explicit --threads / --rps / --max-requests / --timeout / --chain /
  --headless override profile defaults — passing --chain=false under
  -A, for example, keeps the aggressive posture but disables chaining.

Performance / Safety Controls:
  --rps <float>            Global request rate limit (requests/sec). 0 disables.
  --max-requests <n>       Hard cap on total requests for this scan. 0 disables.

Crawler:
  Controls how deeply the same-host crawler walks the target before
  handing the discovered URLs to the active vuln checks (SQLi, XSS,
  traversal, etc). Higher levels discover more attack surface but
  burn more of the request budget.

  --crawl1                 Shallow  · depth 1  · up to 10 pages
  --crawl2                 Standard · depth 2  · up to 40 pages   (default)
  --crawl3                 Deep     · depth 4  · up to 200 pages
  --crawl4                 Full     · exhaustive same-host crawl
                           (-A aggressive defaults to --crawl4)
  --crawl-level <n>        Explicit level 1-4, equivalent to --crawlN.

Detection Extensions:
  --templates <paths>      Comma-separated Tachyon Template pack paths
                           (file/dir/glob). See docs/USAGE.md for the
                           YAML schema (id/name/severity/request/matchers).
  --wordlist <paths>       Path corpus for D-001 path discovery (comma-separated
                           file/dir/glob). Hits drive a recursive D-001 -> C-001
                           loop: every 200/3xx becomes an extra crawl seed so
                           the crawler walks the discovered subtree (e.g.
                           /admin/) for further endpoints. Also probes for
                           sensitive files (.git, .env, .DS_Store, web.config).
  --discovery-db <paths>   Alias for --wordlist (kept for back-compat).
  --searchsploit           Enrich findings with local searchsploit (enabled by default)
  --no-searchsploit        Disable searchsploit enrichment for this run
  --mutate <level>         Enable the parameter mutation engine. Generates
                           toggled / numeric / seeded URL variants per
                           attack-surface endpoint so existing checks
                           exercise broader parameter combinations (no new
                           detection logic). Accepted values: on, low,
                           normal, high. Default: off. Capped at +50%% over
                           the attack surface to keep the request budget
                           sane; honors --scope, --rps, --max-requests.
                           Findings originating from mutated endpoints are
                           tagged with "source=mutation" in Verification.
  --mutate-level <level>   Explicit level (low|normal|high) when --mutate
                           is passed as a bare "on" token.
  --headless               Confirm reflected XSS (X-001) in a real headless
                           browser. Reflection-positive candidates are
                           loaded via chromedp and only upgraded to
                           VERIFIED HIGH when JavaScript actually executes
                           (alert(marker), title mutation, or DOM writeback).
                           Reflection without execution is downgraded to
                           LOW. Off by default — requires a local
                           Chrome/Chromium binary and adds per-endpoint
                           browser cost. Max 3 browser runs per endpoint,
                           prioritised by context (script > attribute >
                           text).
  --js-mining              Mine inline <script> blocks and same-origin
                           JS bundles already fetched by the crawler for
                           hidden endpoints (fetch / axios / XHR /
                           string-literal API paths) and parameter names
                           (object-literal keys). Discovered URLs are
                           added to the attack surface and tagged
                           "source=js-mining"; mined parameter names are
                           merged into the global fuzz set so existing
                           checks pick them up. Bounded per page (max 10
                           JS files, max 50 endpoints, 1MB file size) and
                           skips well-known library bundles
                           (react/vue/jquery/vendor/...). Off by default.
  --chain                  Enable attack-chaining follow-up phase. After
                           Phase 2, high-confidence findings (SSRF S-003 /
                           SS-001, open redirect R-001, traversal T-001)
                           are mined for new scan targets (URLs / IPs
                           disclosed in the response body). Targets are
                           scope-filtered, deduplicated, and fed back
                           through the vuln checks up to depth 2. Budget
                           is capped at +30%% of the initial attack
                           surface. Chained findings are tagged with a
                           "chain_origin" field so reports can show
                           provenance. Off by default.
  --email                  Force-enable the crawler's email harvester
                           (regex-scrapes HTML + JS bundles the crawler
                           already fetched; zero extra HTTP cost).
                           Emitted as C-003 findings and listed in a
                           dedicated "HARVESTED EMAILS" section.
  --no-email               Disable the email harvester for this run.
                           Profile defaults: stealth=on, polite=off,
                           normal=on, aggressive=on. Explicit flag wins;
                           --no-email wins over --email if both are set.

Authentication (Global):
  --auth-profile <name|path>  Reusable auth profile (builtin: api,browser-session or json/yaml file)
  --auth-header <k:v>         Add authenticated header (repeatable, high precedence)
  --auth-cookie "<name=value>"  Add a Cookie name=value entry (repeatable).
                              Folded into a single Cookie header and loaded
                              into the jar so subsequent Set-Cookie rotations
                              are honoured. Prefer over --cookie for composing
                              multiple cookies.
  --cookie "<k=v; ...>"       Global Cookie header shortcut
  --cookie-file <path>        Load cookies from Netscape/curl cookie file
  --bearer-token <token>      Sets Authorization: Bearer <token>
  --auth-required             Fail fast when no auth header/cookie is configured

Login (Auto-Auth):
  Tachyon can POST credentials before scanning and transparently
  re-authenticate on session expiry (401 / 403 / redirect-to-login).
  Supports both form-encoded and JSON login endpoints, and auto-adopts
  JWTs returned in the login response (or rotated mid-scan via
  Authorization / Set-Cookie / JSON body) as a Bearer header for
  subsequent requests. Near-expiry tokens trigger a proactive re-login.

  --login-url <url>           URL of the login endpoint (required to enable)
  --login-user <user>         Username / login credential
  --login-pass <pass>         Password / login credential
  --user <user>               Alias for --login-user
  --pass <pass>               Alias for --login-pass
  --login-user-field <name>   Form field name for username (default: username)
  --login-pass-field <name>   Form field name for password (default: password)
  --login-data "<raw-body>"   Raw form-encoded login body. Supports {{user}}
                              and {{pass}} placeholders (URL-encoded). When
                              set, overrides the auto-built user/pass form.
                              Example: --login-data 'email={{user}}&pw={{pass}}'
  --login-json "<raw-json>"   Raw JSON login body. Supports {{user}} and
                              {{pass}} placeholders (JSON-escaped). Sent with
                              Content-Type: application/json. Mutually
                              exclusive with --login-data.
                              Example: --login-json '{"email":"{{user}}","password":"{{pass}}"}'
  --login-csrf                Auto-detect CSRF tokens by performing ONE GET
                              against --login-url before each login POST and
                              harvesting <input type="hidden"> fields. Hidden
                              inputs are merged into the form body (or, in
                              JSON mode, injected only where matching keys
                              exist). Cookies set during the GET are preserved
                              via the shared jar. Default: on. Pass
                              --login-csrf=false to disable. If the GET fails
                              or yields no hidden inputs, login proceeds
                              without a token (no retry loop).
  --login-csrf-field <name>   Override CSRF auto-detect to use a single named
                              hidden input (e.g. authenticity_token). Useful
                              when the form contains many hidden fields and
                              only one is the actual CSRF token.
  --relogin-every <n>         Proactively re-authenticate every N requests.
                              0 = reactive only (re-auth on 401/403/redirect).

Scope:
  --scope <file>              Path to a YAML scope file declaring in_scope /
                              out_of_scope / authenticated_params /
                              auth_required_paths. Omit for no restrictions.

Out-of-Band (OOB) Detection:
  OOB is disabled by default. When enabled, active checks (SQLi, SSTI,
  SSRF, XSS, Cmd Injection) inject a unique callback URL or domain into
  payloads. Any DNS/HTTP interaction that reaches the listener is correlated
  back to the originating check and reported as an OOB-001 finding. A grace
  window waits for late callbacks after the scan finishes.

  Tachyon does not bundle an OOB backend. You must supply a provider (e.g.
  Interactsh / Burp Collaborator) via --oob-domain and inject your own
  oob.Provider implementation if needed.

  --oob                    Enable OOB callback injection (default: off)
  --oob-domain <domain>    Wildcard domain for OOB payloads (e.g. oob.example.net)
  --oob-grace <duration>   Wait after scan for late callbacks (default: 10s)

Network:
  --useragent <string>        Override the default User-Agent header
  --useproxy <url>            Route all requests through an HTTP/HTTPS proxy

Web UI Options:
  --web                    Launch browser-based UI instead of CLI scan
  --bind <addr>            Web UI bind address (default: 127.0.0.1; use 0.0.0.0 only if firewalled)
  --port <n>               Web UI port (default: 8080)
  --web-token <token>      Auth token required for UI (auto-generated if not set)
  --web-no-auth            DANGEROUS: disable web UI auth (localhost dev only)
  --allow-private          Allow scanning RFC1918 / loopback / metadata targets via web UI

Guidance:
  - Scan only systems you are explicitly authorized to test.
  - Start with lower RPS and moderate thread count on fragile targets.
  - The web UI defaults to loopback and requires a token for safety.

Legacy Alias Support (selected options):
  -host / -url            Alias for --target
  -maxtime                Alias for timeout budget
  -Format                 Output format mapper (txt,csv,json,xml,htm,sqld,sql)
  -Add-header             Add request headers (repeatable)
  -followredirects        Enable redirect following
  -nocookies              Disable cookie jar
  -ssl / -nossl           Force/disable SSL scheme behavior
  -ipv4 / -ipv6           Force address family preference
  -port                   Target port override
  -vhost                  Override Host header
  -output                 Output file or format token
  -list-plugins           Print built-in check list
`)
}

// estimateScanDuration returns a rough upper-bound runtime estimate
// for the configured scan. It's the lesser of the request-budget
// window (MaxRequests / RPS) and the hard timeout. Real scans usually
// finish sooner because not every budget slot is spent, but this gives
// operators a ceiling they can plan around.
// startupRateSummary renders the rate-limit block for the pre-scan
// panel: rps, concurrency, and the request budget cap (or
// "unlimited"). No colour — startup is before the renderer runs.
func startupRateSummary(cfg config.RuntimeConfig) string {
        var rps string
        switch {
        case cfg.RPS <= 0:
                rps = "rate unlimited"
        default:
                rps = fmt.Sprintf("%g rps", cfg.RPS)
        }
        budget := "unlimited"
        if cfg.MaxRequests > 0 {
                budget = fmt.Sprintf("budget %d", cfg.MaxRequests)
        }
        return fmt.Sprintf("%s · %d threads · %s", rps, cfg.Threads, budget)
}

// startupFeatureSummary lists optional features that are on for this
// run. Returns "" when none are active so the caller can skip the
// whole line.
func startupFeatureSummary(cfg config.RuntimeConfig) string {
        var parts []string
        if cfg.MutateEnabled() {
                parts = append(parts, "mutate")
        }
        if cfg.Chain {
                parts = append(parts, "chain")
        }
        if cfg.Headless {
                parts = append(parts, "headless")
        }
        if cfg.JSMining {
                parts = append(parts, "js-mining")
        }
        if cfg.OOB {
                parts = append(parts, "oob")
        }
        if cfg.Searchsploit {
                parts = append(parts, "searchsploit")
        }
        return strings.Join(parts, " · ")
}

// startupAuthSummary returns a one-line description of the active
// auth configuration. "none" when nothing is set; otherwise a
// pipe-separated list of mechanisms ("login", "bearer", "cookie",
// "headers", "profile") so the operator knows exactly what's
// attached to each request.
func startupAuthSummary(cfg config.RuntimeConfig) string {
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
                parts = append(parts, "profile:"+cfg.AuthProfile)
        }
        if len(parts) == 0 {
                return "none"
        }
        return "configured (" + strings.Join(parts, ", ") + ")"
}

func estimateScanDuration(cfg config.RuntimeConfig) string {
        timeout := cfg.Timeout
        if timeout <= 0 {
                timeout = 30 * time.Second
        }
        est := timeout
        if cfg.MaxRequests > 0 && cfg.RPS > 0 {
                byBudget := time.Duration(float64(cfg.MaxRequests)/cfg.RPS) * time.Second
                if byBudget > 0 && byBudget < est {
                        est = byBudget
                }
        }
        return formatDurationShort(est) + " (upper bound)"
}

// formatDurationShort renders a duration as "Ns" / "Nm Ms" / "Nh Mm",
// rounded to whole seconds. Kept compact so it fits on one line of
// the startup block.
func formatDurationShort(d time.Duration) string {
        if d < time.Second {
                return "<1s"
        }
        secs := int(d.Round(time.Second).Seconds())
        h := secs / 3600
        m := (secs % 3600) / 60
        s := secs % 60
        switch {
        case h > 0 && m > 0:
                return fmt.Sprintf("%dh %dm", h, m)
        case h > 0:
                return fmt.Sprintf("%dh", h)
        case m > 0 && s > 0:
                return fmt.Sprintf("%dm %ds", m, s)
        case m > 0:
                return fmt.Sprintf("%dm", m)
        default:
                return fmt.Sprintf("%ds", s)
        }
}

func printPluginList() {
        fmt.Println("Built-in checks:")
        fmt.Println("")
        fmt.Println("  Phase 1 — Recon & discovery (all profiles, including stealth):")
        fmt.Println("  W-001        WAF detection")
        fmt.Println("  H-000        Header fingerprint / technology identification")
        fmt.Println("  V-000        Version audit (compares detected versions against vuln DB)")
        fmt.Println("  G-001        Git exposure (.git directory open on web)")
        fmt.Println("  CR-001       CORS misconfiguration")
        fmt.Println("  K-001        Cookie flags (missing HttpOnly / Secure)")
        fmt.Println("  J-001        JWT weaknesses (alg:none, weak secret)")
        fmt.Println("  C-001        Crawl seed extraction (same-host link crawler)")
        fmt.Println("  C-003        Email harvest (regex-scraped from crawled HTML / JS)")
        fmt.Println("  D-001        Path discovery (wordlist fuzzing)")
        fmt.Println("")
        fmt.Println("  Phase 2 — Active vuln checks (polite / normal / aggressive):")
        fmt.Println("  S-001        SQL injection (error-based + differential)")
        fmt.Println("  X-001        XSS / reflection checks")
        fmt.Println("  T-001        Path traversal / LFI")
        fmt.Println("  R-001        Open redirect")
        fmt.Println("  I-001        Server-side template injection (SSTI)")
        fmt.Println("  M-001        HTTP method tampering")
        fmt.Println("  B-001        Backup file exposure (common backup extensions)")
        fmt.Println("  SS-001       SSRF via cloud metadata endpoints")
        fmt.Println("  S-003        SSRF — loopback / localhost / metadata (+ OOB)")
        fmt.Println("  S-002        Blind SQL injection (time-based)        [-A only]")
        fmt.Println("  C-002        OS command injection (time-based)       [-A only]")
        fmt.Println("")
        fmt.Println("  Post-scan:")
        fmt.Println("  E-001        Searchsploit enrichment (polite=off, aggressive=on)")
        fmt.Println("  OOB-001      Out-of-band callback correlation         [--oob only]")
        fmt.Println("  CH-xxx       Attack chain correlation (runs after Phase 2)")
        fmt.Println("")
        fmt.Println("Custom checks:")
        fmt.Println("  Use --templates to load Tachyon Template YAML packs.")
        fmt.Println("  Schema: id, name, severity, request{method,path}, matchers[word|regex|status].")
}
