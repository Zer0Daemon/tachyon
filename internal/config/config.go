package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

type RuntimeConfig struct {
	Target      string
	Profile     string
	Threads     int
	Timeout     time.Duration
	Output      string
	OutputPath  string
	// OutputFormat / OutputFile drive the new dual-output mode.
	// When either is set, the text UI is still rendered to stdout
	// and the requested formatted report is silently written to the file.
	OutputFormat string
	OutputFile   string
	RPS         float64
	MaxRequests int64
	Templates   string
	DiscoveryDB string
	Searchsploit bool

	// EmailHarvest toggles the crawler's regex-based email scraper.
	// Emails are extracted from already-fetched HTML/JS bundles and
	// reported as C-003 findings. Zero extra HTTP cost. Profile
	// defaults live in applyProfileDefaults; --email / --no-email
	// override.
	EmailHarvest bool

	Verbose     bool
	ShowVersion bool
	ShowHelp    bool

	// Network/request parity
	AddHeaders      []string
	AuthHeaders     []string
	Cookie          string
	CookieFile      string
	BearerToken     string
	AuthProfile     string
	AuthRequired    bool
	UserAgent       string
	Proxy           string
	FollowRedirects bool
	NoCookies       bool
	IPv4Only        bool
	IPv6Only        bool
	ForceSSL        bool
	NoSSL           bool
	VHost           string
	HostAuth        string
	ClientKey       string
	ClientCert      string

	// Scanner controls parity
	ConfigFile      string
	Display         string
	Tuning          string
	Plugins         string
	ListPlugins     bool
	Cgidirs         string
	MaxTimeRaw      string
	PauseSeconds    float64
	Platform        string
	Mutate          string
	MutateOptions   string
	// MutateLevel selects mutation breadth when --mutate is on.
	// One of "low", "normal", "high". Empty → "normal".
	MutateLevel string
	NoCheck         bool
	NoInteractive   bool
	NoLookup        bool
	NoSlash         bool
	No404           bool
	Ignore404Codes  string
	Ignore404String string
	Root            string
	Port            int
	UseProxy        string

	// Config overrides
	OptionOverrides []string
	AskMode         string
	Userdbs         string
	SaveDir         string
	DBCheck         bool
	Check6          bool
	Evasion         string

	// Scope file — path to a YAML file that declares in_scope /
	// out_of_scope / authenticated_params / auth_required_paths.
	// Empty means no scope restrictions.
	ScopeFile string

	// Form-based login. When LoginURL is set, the scanner POSTs
	// credentials before the scan and transparently re-auths on
	// session expiry (401 or 3xx-to-login-URL). UserField/PassField
	// default to "username"/"password". ReloginEvery>0 forces a
	// proactive re-login every N requests; 0 means reactive only.
	LoginURL       string
	LoginUser      string
	LoginPass      string
	LoginUserField string
	LoginPassField string
	ReloginEvery   int64

	// LoginData is a raw form-encoded body used as the login POST
	// payload. Placeholders {{user}} / {{pass}} are substituted
	// with URL-encoded credentials before sending. When set, the
	// default `UserField=... & PassField=...` body is skipped.
	LoginData string

	// LoginJSON is a raw JSON body used as the login POST payload.
	// Placeholders {{user}} / {{pass}} are substituted with
	// JSON-escaped credentials. Sent with Content-Type:
	// application/json. Mutually exclusive with LoginData.
	LoginJSON string

	// LoginCSRF toggles the CSRF-aware pre-login fetch. When true
	// (default), the reauthenticator performs ONE GET to LoginURL
	// before each login POST, harvests hidden form inputs, and
	// merges them into the body (form mode) or injects matching
	// keys (json mode). Cookies set by that GET are preserved via
	// the shared jar. Failure / no hidden inputs falls back to the
	// vanilla login. Set to false to skip the pre-fetch entirely.
	LoginCSRF bool

	// LoginCSRFField narrows the CSRF harvest to a single named
	// hidden input — useful when a form contains many hidden fields
	// and only one is the actual token. Empty means "use them all".
	LoginCSRFField string

	// AuthCookies accumulates --auth-cookie entries, each of the form
	// "name=value". At config-finalization time they're concatenated
	// with "; " and appended to the outbound Cookie header so
	// existing cookie-seeding logic in httpx.New loads them into the
	// jar.
	AuthCookies []string

	// CrawlLevel controls how aggressively the same-host crawler
	// walks the target:
	//   0  unset (falls back to profile default — normal=2, -A=4)
	//   1  shallow  (depth=1,  pages=10)
	//   2  standard (depth=2,  pages=40)   — default for normal
	//   3  deep     (depth=4,  pages=200)
	//   4  full     (depth=999, pages=10000) — same-host exhaustive
	// Settable via --crawl1/--crawl2/--crawl3/--crawl4.
	CrawlLevel int

	// OOB (Out-of-Band) interaction detection.
	//   OOB        enables callback injection and correlation.
	//   OOBDomain  wildcard domain a caller-supplied provider owns;
	//              only surfaced to checks/logs for context, the
	//              real minting lives in the oob.Provider.
	//   OOBGrace   how long after Phase 3 to keep polling for late
	//              callbacks before reporting results. Defaults to
	//              10s when unset.
	// Tachyon does not embed any OOB backend. To enable real
	// callbacks, callers must inject an oob.Provider implementation
	// — see internal/oob for the Provider interface.
	OOB        bool
	OOBDomain  string
	OOBGrace   time.Duration

	// Retries is the number of additional attempts the HTTP client
	// makes when an idempotent request hits a transient failure
	// (5xx, 429, connection reset, timeout). 0 disables retry.
	Retries int

	// Headless enables the chromedp-backed XSS confirmation stage
	// in X-001. When off (default), the XSS check relies purely on
	// reflection + context heuristics. When on, reflection-positive
	// candidates are loaded in a real browser and only upgraded to
	// VERIFIED HIGH when JavaScript actually executes.
	Headless bool

	// Chain enables the attack-chaining follow-up pipeline: after
	// Phase 2, high-confidence findings (SSRF, open redirect,
	// traversal) are mined for new scan targets, which are fed back
	// through the vuln checks. Bounded by depth + request budget —
	// see internal/chain for specifics. Off by default because it
	// extends the request budget by up to ~30%.
	Chain bool

	// JSMining enables endpoint + parameter extraction from inline
	// <script> blocks and same-origin JS bundles already fetched by
	// the crawler. Discovered URLs are added to the endpoint set
	// (tagged source=js-mining) and discovered parameter names are
	// merged into types.GlobalParameters so the existing fuzzers
	// pick them up. Off by default — see internal/jsmine.
	JSMining bool

	// RetryDelay is the base delay for exponential backoff between
	// retries; actual wait is `base * 2^attempt ± 25% jitter`.
	RetryDelay time.Duration

	// Politeness — adaptive per-host pacing. These tune how aggressively
	// the scanner backs off when the target shows signs of stress (high
	// latency, 429/5xx, network errors). They never increase total
	// request volume; they only stretch inter-request timing.
	//
	//   PerHostConcurrency  Max simultaneous in-flight requests to a single
	//                       host. 0 = unlimited (concurrency bounded only
	//                       by --threads).
	//   JitterFraction      ±N% randomisation on each inter-request wait,
	//                       in [0, 0.5]. 0.25 means ±25%.
	//   ErrorRateLimit      Failure ratio (sliding window) above which the
	//                       controller bumps pacing even on a successful
	//                       request. 0..1.
	//   BadStreakLimit      Consecutive 429/5xx/network-errors that trigger
	//                       a cooldown. 0 disables streak-based cooldown.
	//   Cooldown            Cooldown duration entered after BadStreakLimit
	//                       hard failures.
	//   LatencySlow         Round-trip threshold above which a response is
	//                       a soft slowdown signal.
	//   MaxIntervalMul      Cap on adaptive growth — interval ≤ base × this.
	PerHostConcurrency int
	JitterFraction     float64
	ErrorRateLimit     float64
	BadStreakLimit     int
	Cooldown           time.Duration
	LatencySlow        time.Duration
	MaxIntervalMul     float64
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, strings.TrimSpace(v))
	return nil
}

func ParseArgs(args []string) (RuntimeConfig, error) {
	cfg := RuntimeConfig{
		Threads:      50,
		Timeout:      30 * time.Second,
		Output:       "text",
		Searchsploit: true,
		FollowRedirects: false,
		Port:         80,
		Plugins:      "ALL",
		AskMode:      "yes",
		Retries:      2,
		RetryDelay:   500 * time.Millisecond,
		LoginCSRF:    true,
	}

	fs := flag.NewFlagSet("tachyon", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var target, host, urlAlias string
	var timeoutRaw, maxtimeRaw string
	var outputRaw, formatRaw string
	var profileRaw string
	var profileAggressive, profileSafe, profileNormal, profilePolite, profileStealth bool
	var noSearchsploit bool
	var emailFlag, noEmailFlag bool
	var addHeaders stringList
	var authHeaders stringList
	var optionOverrides stringList

	// Tachyon primary
	fs.StringVar(&target, "target", "", "")
	fs.StringVar(&profileRaw, "profile", "", "")
	fs.IntVar(&cfg.Threads, "threads", cfg.Threads, "")
	fs.StringVar(&timeoutRaw, "timeout", "30s", "")
	fs.StringVar(&outputRaw, "output", cfg.Output, "")
	fs.StringVar(&cfg.OutputFormat, "output-format", "", "")
	fs.StringVar(&cfg.OutputFile, "output-file", "", "")
	fs.Float64Var(&cfg.RPS, "rps", 0, "")
	fs.Int64Var(&cfg.MaxRequests, "max-requests", 0, "")
	fs.StringVar(&cfg.Templates, "templates", "", "")
	fs.StringVar(&cfg.DiscoveryDB, "discovery-db", "", "")
	fs.StringVar(&cfg.DiscoveryDB, "wordlist", "", "")
	fs.StringVar(&cfg.Cookie, "cookie", "", "")
	fs.StringVar(&cfg.CookieFile, "cookie-file", "", "")
	fs.StringVar(&cfg.BearerToken, "bearer-token", "", "")
	fs.StringVar(&cfg.AuthProfile, "auth-profile", "", "")
	fs.BoolVar(&cfg.AuthRequired, "auth-required", false, "")
	fs.Var(&authHeaders, "auth-header", "")
	fs.BoolVar(&cfg.Searchsploit, "searchsploit", true, "")
	fs.BoolVar(&noSearchsploit, "no-searchsploit", false, "")
	fs.BoolVar(&emailFlag, "email", false, "")
	fs.BoolVar(&noEmailFlag, "no-email", false, "")
	fs.BoolVar(&cfg.Verbose, "verbose", false, "")
	fs.BoolVar(&cfg.ShowVersion, "version", false, "")
	fs.StringVar(&cfg.ScopeFile, "scope", "", "")

	// OOB controls
	var oobGraceRaw string
	fs.BoolVar(&cfg.OOB, "oob", false, "")
	fs.StringVar(&cfg.OOBDomain, "oob-domain", "", "")
	fs.StringVar(&oobGraceRaw, "oob-grace", "10s", "")

	// Form-based login flags. --user / --pass are convenience aliases.
	fs.StringVar(&cfg.LoginURL, "login-url", "", "")
	fs.StringVar(&cfg.LoginUser, "login-user", "", "")
	fs.StringVar(&cfg.LoginUser, "user", "", "")
	fs.StringVar(&cfg.LoginPass, "login-pass", "", "")
	fs.StringVar(&cfg.LoginPass, "pass", "", "")
	fs.StringVar(&cfg.LoginUserField, "login-user-field", "username", "")
	fs.StringVar(&cfg.LoginPassField, "login-pass-field", "password", "")
	fs.Int64Var(&cfg.ReloginEvery, "relogin-every", 0, "")
	fs.StringVar(&cfg.LoginData, "login-data", "", "")
	fs.StringVar(&cfg.LoginJSON, "login-json", "", "")
	fs.BoolVar(&cfg.LoginCSRF, "login-csrf", cfg.LoginCSRF, "")
	fs.StringVar(&cfg.LoginCSRFField, "login-csrf-field", "", "")

	// --auth-cookie is a repeatable convenience flag for seeding the
	// jar with specific "name=value" cookies without hand-crafting a
	// full Cookie header.
	var authCookies stringList
	fs.Var(&authCookies, "auth-cookie", "")

	// Transient-failure retry policy. Default 2 retries (3 attempts
	// total) with 500ms base delay and ±25% jitter; only GET/HEAD/
	// OPTIONS are retried.
	var retryDelayRaw string
	fs.IntVar(&cfg.Retries, "retries", cfg.Retries, "")
	fs.StringVar(&retryDelayRaw, "retry-delay", "", "")

	// --headless enables the chromedp-backed X-001 verifier. Off by
	// default because it requires a local Chrome/Chromium binary and
	// adds per-endpoint browser cost.
	fs.BoolVar(&cfg.Headless, "headless", false, "")

	// --chain enables the attack-chaining follow-up phase. Off by
	// default because it extends the request budget; --chain does
	// not imply --mutate or --headless.
	fs.BoolVar(&cfg.Chain, "chain", false, "")

	// --js-mining enables endpoint + parameter extraction from JS
	// the crawler already fetched. Off by default to keep stealth /
	// polite postures unchanged.
	fs.BoolVar(&cfg.JSMining, "js-mining", false, "")

	// Legacy compatibility aliases/options
	fs.BoolVar(&cfg.ShowHelp, "Help", false, "")
	fs.BoolVar(&cfg.ShowHelp, "help", false, "")
	fs.StringVar(&host, "host", "", "")
	fs.StringVar(&urlAlias, "url", "", "")
	fs.StringVar(&host, "h", "", "")
	fs.StringVar(&cfg.HostAuth, "id", "", "")
	fs.BoolVar(&cfg.IPv4Only, "ipv4", false, "")
	fs.BoolVar(&cfg.IPv6Only, "ipv6", false, "")
	fs.StringVar(&cfg.ClientKey, "key", "", "")
	fs.BoolVar(&cfg.ListPlugins, "list-plugins", false, "")
	fs.StringVar(&maxtimeRaw, "maxtime", "", "")
	fs.StringVar(&cfg.Mutate, "mutate", "", "")
	fs.StringVar(&cfg.MutateOptions, "mutate-options", "", "")
	fs.StringVar(&cfg.MutateLevel, "mutate-level", "", "")
	fs.BoolVar(&cfg.NoCheck, "nocheck", false, "")
	fs.BoolVar(&cfg.NoCookies, "nocookies", false, "")
	fs.BoolVar(&cfg.NoInteractive, "nointeractive", false, "")
	fs.BoolVar(&cfg.NoLookup, "nolookup", false, "")
	fs.BoolVar(&cfg.NoSlash, "noslash", false, "")
	fs.BoolVar(&cfg.NoSSL, "nossl", false, "")
	fs.BoolVar(&cfg.No404, "no404", false, "")
	fs.Var(&optionOverrides, "Option", "")
	fs.Float64Var(&cfg.PauseSeconds, "Pause", 0, "")
	fs.StringVar(&cfg.Platform, "Platform", "all", "")
	fs.StringVar(&cfg.Plugins, "Plugins", cfg.Plugins, "")
	fs.IntVar(&cfg.Port, "port", cfg.Port, "")
	fs.StringVar(&cfg.ClientCert, "RSAcert", "", "")
	fs.StringVar(&cfg.Root, "root", "", "")
	fs.BoolVar(&cfg.ForceSSL, "ssl", false, "")
	fs.StringVar(&cfg.Tuning, "Tuning", "", "")
	fs.StringVar(&cfg.Userdbs, "Userdbs", "", "")
	fs.StringVar(&cfg.UserAgent, "useragent", "", "")
	fs.StringVar(&cfg.UseProxy, "useproxy", "", "")
	fs.BoolVar(&cfg.ShowVersion, "Version", false, "")
	fs.StringVar(&cfg.VHost, "vhost", "", "")
	fs.StringVar(&cfg.Ignore404Codes, "404code", "", "")
	fs.StringVar(&cfg.Ignore404String, "404string", "", "")
	fs.StringVar(&cfg.SaveDir, "Save", "", "")
	fs.BoolVar(&cfg.DBCheck, "dbcheck", false, "")
	fs.BoolVar(&cfg.Check6, "check6", false, "")
	fs.StringVar(&cfg.Evasion, "evasion", "", "")
	fs.StringVar(&cfg.ConfigFile, "config", "", "")
	fs.StringVar(&cfg.Cgidirs, "Cgidirs", "", "")
	fs.StringVar(&cfg.Display, "Display", "", "")
	fs.StringVar(&formatRaw, "Format", "", "")
	fs.BoolVar(&cfg.FollowRedirects, "followredirects", false, "")
	fs.Var(&addHeaders, "Add-header", "")
	fs.StringVar(&cfg.AskMode, "ask", cfg.AskMode, "")
	fs.BoolVar(&profileAggressive, "A", false, "")
	fs.BoolVar(&profileSafe, "S", false, "")
	fs.BoolVar(&profileNormal, "N", false, "")
	fs.BoolVar(&profilePolite, "P", false, "")
	fs.BoolVar(&profileStealth, "X", false, "") // X for steaXth — lowercase -x clashes with curl-style

	// Crawl level selection — mutually exclusive, highest wins.
	var crawl1, crawl2, crawl3, crawl4 bool
	fs.BoolVar(&crawl1, "crawl1", false, "")
	fs.BoolVar(&crawl2, "crawl2", false, "")
	fs.BoolVar(&crawl3, "crawl3", false, "")
	fs.BoolVar(&crawl4, "crawl4", false, "")
	fs.IntVar(&cfg.CrawlLevel, "crawl-level", 0, "")

	// Compatibility shorthand aliases
	fs.StringVar(&host, "host+", "", "")
	fs.StringVar(&urlAlias, "url+", "", "")
	fs.StringVar(&cfg.ConfigFile, "config+", "", "")
	fs.StringVar(&cfg.Cgidirs, "Cgidirs+", "", "")
	fs.StringVar(&cfg.Display, "Display+", "", "")
	fs.StringVar(&formatRaw, "Format+", "", "")
	fs.StringVar(&maxtimeRaw, "maxtime+", "", "")
	fs.StringVar(&cfg.Mutate, "mutate+", "", "")
	fs.StringVar(&cfg.Plugins, "Plugins+", "", "")
	fs.StringVar(&cfg.Root, "root+", "", "")
	fs.StringVar(&cfg.Tuning, "Tuning+", "", "")
	fs.StringVar(&cfg.VHost, "vhost+", "", "")
	fs.StringVar(&cfg.HostAuth, "id+", "", "")

	if err := fs.Parse(args); err != nil {
		return cfg, err
	}

	// Snapshot which flags the caller explicitly passed. Used by
	// applyProfileDefaults to skip its overrides when the user has
	// already made a choice — otherwise we'd silently clobber
	// `--chain=false`-style intent with a profile default.
	explicitlySet := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { explicitlySet[f.Name] = true })

	// Apply precedence: explicit tachyon target > host > url alias.
	cfg.Target = strings.TrimSpace(target)
	if cfg.Target == "" {
		cfg.Target = strings.TrimSpace(host)
	}
	if cfg.Target == "" {
		cfg.Target = strings.TrimSpace(urlAlias)
	}
	if cfg.Target == "" && !cfg.ShowHelp && !cfg.ShowVersion && !cfg.ListPlugins {
		return cfg, errors.New("missing target/host/url")
	}

	// Timeout/maxtime parsing.
	d, err := parseDurationCompat(timeoutRaw)
	if err != nil {
		return cfg, fmt.Errorf("invalid timeout: %w", err)
	}
	cfg.Timeout = d
	if strings.TrimSpace(maxtimeRaw) != "" {
		md, err := parseDurationCompat(maxtimeRaw)
		if err != nil {
			return cfg, fmt.Errorf("invalid maxtime: %w", err)
		}
		cfg.Timeout = md
		cfg.MaxTimeRaw = maxtimeRaw
	}

	// Retry-delay parsing. Leaving the flag unset keeps the
	// struct default (500ms from the cfg initializer).
	if strings.TrimSpace(retryDelayRaw) != "" {
		rd, err := parseDurationCompat(retryDelayRaw)
		if err != nil {
			return cfg, fmt.Errorf("invalid retry-delay: %w", err)
		}
		cfg.RetryDelay = rd
	}
	if cfg.Retries < 0 {
		cfg.Retries = 0
	}

	// OOB grace period parsing.
	if strings.TrimSpace(oobGraceRaw) != "" {
		gd, err := parseDurationCompat(oobGraceRaw)
		if err != nil {
			return cfg, fmt.Errorf("invalid oob-grace: %w", err)
		}
		cfg.OOBGrace = gd
	}
	if cfg.OOBGrace <= 0 {
		cfg.OOBGrace = 10 * time.Second
	}

	// Output format/path mapping.
	cfg.OutputPath = strings.TrimSpace(outputRaw)
	cfg.Output = mapFormat(outputRaw, formatRaw)

	// Dual-output flags: --output-format / --output-file.
	// If either is set, we run in dual-output mode (text UI on stdout +
	// formatted report to disk). Normalize them here so the scanner
	// layer can treat them as fully populated.
	cfg.OutputFormat = strings.TrimSpace(cfg.OutputFormat)
	cfg.OutputFile = strings.TrimSpace(cfg.OutputFile)
	if cfg.OutputFormat != "" || cfg.OutputFile != "" {
		if cfg.OutputFormat == "" {
			// Infer from file extension; fall back to text.
			cfg.OutputFormat = mapOneFormat(extOf(cfg.OutputFile))
		} else {
			cfg.OutputFormat = mapOneFormat(cfg.OutputFormat)
		}
		cfg.OutputFile = resolveOutputFile(cfg.OutputFile, cfg.OutputFormat)
	}

	cfg.OptionOverrides = optionOverrides
	cfg.AddHeaders = addHeaders
	cfg.AuthHeaders = authHeaders
	cfg.Profile = strings.ToLower(strings.TrimSpace(profileRaw))
	// Precedence: aggressive > stealth > polite > safe > normal
	// so the strictest / most explicit wins if multiple are passed.
	switch {
	case profileAggressive:
		cfg.Profile = "aggressive"
	case profileStealth:
		cfg.Profile = "stealth"
	case profilePolite:
		cfg.Profile = "polite"
	case profileSafe:
		// -S is now a legacy alias for stealth.
		cfg.Profile = "stealth"
	case profileNormal:
		cfg.Profile = "normal"
	}
	if cfg.Profile == "" {
		cfg.Profile = "normal"
	}
	// Accept legacy `safe` name silently.
	if cfg.Profile == "safe" {
		cfg.Profile = "stealth"
	}
	if strings.TrimSpace(cfg.UseProxy) != "" && strings.TrimSpace(cfg.Proxy) == "" {
		cfg.Proxy = cfg.UseProxy
	}
	if cfg.PauseSeconds > 0 && cfg.RPS <= 0 {
		cfg.RPS = 1.0 / cfg.PauseSeconds
	}
	if strings.Contains(strings.ToUpper(cfg.Display), "V") {
		cfg.Verbose = true
	}
	if strings.TrimSpace(cfg.SaveDir) != "" && strings.TrimSpace(cfg.OutputPath) == "" {
		// Compatibility: if Save is specified without output path, emit HTML by default.
		cfg.Output = "html"
		cfg.OutputPath = strings.TrimRight(cfg.SaveDir, "/") + "/tachyon-report.html"
	}
	applyProfileDefaults(&cfg, explicitlySet)
	if noSearchsploit {
		cfg.Searchsploit = false
	}
	// Explicit --email / --no-email override the profile default.
	// --no-email wins if both are passed (safer posture).
	if emailFlag {
		cfg.EmailHarvest = true
	}
	if noEmailFlag {
		cfg.EmailHarvest = false
	}

	// Normalize --mutate / --mutate-level. --mutate is a string for
	// legacy-compat, but the new parameter mutation engine only cares
	// whether it's enabled and at what breadth. If --mutate=low|normal|
	// high (or --mutate-level is set) we pull the level out; any other
	// non-empty value means "on, normal breadth".
	cfg.Mutate = strings.ToLower(strings.TrimSpace(cfg.Mutate))
	cfg.MutateLevel = strings.ToLower(strings.TrimSpace(cfg.MutateLevel))
	if cfg.MutateLevel == "" {
		switch cfg.Mutate {
		case "low", "normal", "high":
			cfg.MutateLevel = cfg.Mutate
		}
	}

	// Resolve crawl level. Explicit --crawlN wins over --crawl-level;
	// the highest N wins if multiple short flags are passed. If none
	// are set, leave CrawlLevel=0 so the scanner can apply a
	// profile-aware default (normal=2, aggressive=4).
	switch {
	case crawl4:
		cfg.CrawlLevel = 4
	case crawl3:
		cfg.CrawlLevel = 3
	case crawl2:
		cfg.CrawlLevel = 2
	case crawl1:
		cfg.CrawlLevel = 1
	}
	if cfg.CrawlLevel < 0 || cfg.CrawlLevel > 4 {
		return cfg, fmt.Errorf("invalid --crawl-level %d (expected 0-4)", cfg.CrawlLevel)
	}

	// Global auth profile + auth flag merging.
	prof, err := loadAuthProfile(cfg.AuthProfile)
	if err != nil {
		return cfg, fmt.Errorf("invalid auth profile: %w", err)
	}
	// Re-use the explicit-flag snapshot taken right after Parse.
	seen := explicitlySet

	finalHeaders := make([]string, 0, len(cfg.AddHeaders)+len(prof.Headers)+len(cfg.AuthHeaders)+4)
	finalHeaders = append(finalHeaders, cfg.AddHeaders...)   // lowest precedence (legacy)
	finalHeaders = append(finalHeaders, prof.Headers...)     // profile precedence
	finalHeaders = append(finalHeaders, cfg.AuthHeaders...)  // explicit precedence

	profileCookie := strings.TrimSpace(prof.Cookie)
	if strings.TrimSpace(prof.CookieFile) != "" {
		cFromFile, err := cookieHeaderFromNetscapeFile(prof.CookieFile)
		if err != nil {
			return cfg, fmt.Errorf("invalid auth profile cookie_file: %w", err)
		}
		if strings.TrimSpace(cFromFile) != "" {
			profileCookie = cFromFile
		}
	}
	if strings.TrimSpace(profileCookie) != "" {
		finalHeaders = append(finalHeaders, "Cookie: "+profileCookie)
	}
	if strings.TrimSpace(prof.BearerToken) != "" {
		finalHeaders = append(finalHeaders, "Authorization: Bearer "+strings.TrimSpace(prof.BearerToken))
	}
	if strings.TrimSpace(prof.UserAgent) != "" && !seen["useragent"] {
		cfg.UserAgent = strings.TrimSpace(prof.UserAgent)
	}

	// Explicit cookie / cookie-file / bearer-token always take precedence.
	if strings.TrimSpace(cfg.CookieFile) != "" {
		c, err := cookieHeaderFromNetscapeFile(cfg.CookieFile)
		if err != nil {
			return cfg, fmt.Errorf("invalid --cookie-file: %w", err)
		}
		if strings.TrimSpace(c) != "" {
			cfg.Cookie = c
		}
	}
	if strings.TrimSpace(cfg.Cookie) != "" {
		finalHeaders = append(finalHeaders, "Cookie: "+strings.TrimSpace(cfg.Cookie))
	}
	if strings.TrimSpace(cfg.BearerToken) != "" {
		finalHeaders = append(finalHeaders, "Authorization: Bearer "+strings.TrimSpace(cfg.BearerToken))
	}

	// --auth-cookie entries: normalize each "name=value" fragment
	// and fold them into a single Cookie header. httpx.New already
	// knows how to split a Cookie header into jar entries, so
	// dumping them here keeps the auth-cookie path identical to
	// --cookie once the client is constructed.
	cfg.AuthCookies = authCookies
	if len(cfg.AuthCookies) > 0 {
		var cookies []string
		for _, raw := range cfg.AuthCookies {
			if s := strings.TrimSpace(raw); s != "" {
				cookies = append(cookies, s)
			}
		}
		if len(cookies) > 0 {
			finalHeaders = append(finalHeaders, "Cookie: "+strings.Join(cookies, "; "))
		}
	}

	// Validate merged headers and normalize spacing.
	validated := make([]string, 0, len(finalHeaders))
	for _, raw := range finalHeaders {
		k, v, err := parseHeaderKV(raw)
		if err != nil {
			return cfg, fmt.Errorf("invalid header %s: %w", redactHeaderForError(raw), err)
		}
		validated = append(validated, k+": "+v)
	}
	cfg.AddHeaders = validated
	if cfg.AuthRequired && !hasAuthHeader(cfg.AddHeaders) {
		return cfg, errors.New("auth-required is set, but no authentication headers/cookies were configured")
	}

	// Login flag validation. The classic form-login flow still
	// needs user/pass, but --login-data / --login-json may embed
	// credentials directly, in which case we accept --login-url
	// alone. --login-data and --login-json are mutually exclusive.
	loginURL := strings.TrimSpace(cfg.LoginURL)
	loginUser := strings.TrimSpace(cfg.LoginUser)
	loginPass := strings.TrimSpace(cfg.LoginPass)
	loginData := strings.TrimSpace(cfg.LoginData)
	loginJSON := strings.TrimSpace(cfg.LoginJSON)
	if loginData != "" && loginJSON != "" {
		return cfg, errors.New("--login-data and --login-json are mutually exclusive")
	}
	hasBodyTemplate := loginData != "" || loginJSON != ""
	anyLogin := loginURL != "" || loginUser != "" || loginPass != "" || hasBodyTemplate
	if anyLogin && loginURL == "" {
		return cfg, errors.New("--login-url is required when any other --login-* flag is set")
	}
	if hasBodyTemplate {
		// When a raw template is supplied, user/pass are optional
		// (creds can be embedded). But if either is set, both
		// must be — else the placeholder substitution would be
		// asymmetric.
		if (loginUser != "") != (loginPass != "") {
			return cfg, errors.New("--login-user and --login-pass must be provided together")
		}
	} else if loginURL != "" {
		if loginUser == "" || loginPass == "" {
			return cfg, errors.New("--login-url requires --login-user and --login-pass (or --login-data / --login-json)")
		}
	}
	if cfg.ReloginEvery < 0 {
		return cfg, fmt.Errorf("invalid --relogin-every %d (must be >= 0)", cfg.ReloginEvery)
	}

	// Host normalization.
	cfg.Target = normalizeTarget(cfg.Target, cfg.Port, cfg.ForceSSL, cfg.NoSSL, cfg.Root, cfg.NoSlash)
	return cfg, nil
}

// applyProfileDefaults sets scan-wide defaults based on the active
// profile. Profiles are opinionated presets — each targets a specific
// use case rather than just "faster" or "slower".
//
// stealth    Fragile / rate-limited targets, bug bounty scope.
//            Passive only — NO active injection checks run.
//            Minimal request rate, small request budget.
//
// polite     Standard authorized assessment, shared staging envs.
//            All active checks EXCEPT time-based ones (blind SQLi,
//            cmd injection). Conservative request rate.
//
// normal     Balanced everyday scanning (default).
//            All active checks except aggressive-only ones.
//            Faster than polite but still caps total volume.
//
// aggressive Deep CTF / internal authorized test / CI against a
//            disposable target. Enables searchsploit, time-based
//            blind checks, and high concurrency.
//
// The ProfileDescription() function surfaces these to users via --help.
func applyProfileDefaults(cfg *RuntimeConfig, explicitlySet map[string]bool) {
	// setIfUnset is the canonical way to turn on a bool feature as
	// part of a profile default: only act when the caller didn't
	// pass the flag themselves. Keeps `--chain=false` / `--headless=false`
	// respectful of the user's intent even under the aggressive profile.
	setIfUnset := func(name string, target *bool, value bool) {
		if explicitlySet[name] {
			return
		}
		*target = value
	}

	// Politeness defaults — applied after the per-profile switch
	// only when the field is still zero, so explicit user overrides
	// (e.g. --jitter / --per-host-concurrency, when added) win.
	politenessFor := func(perHostConc int, jitter float64, errRate float64, streak int, cd time.Duration, latency time.Duration, maxMul float64) {
		if cfg.PerHostConcurrency == 0 {
			cfg.PerHostConcurrency = perHostConc
		}
		if cfg.JitterFraction == 0 {
			cfg.JitterFraction = jitter
		}
		if cfg.ErrorRateLimit == 0 {
			cfg.ErrorRateLimit = errRate
		}
		if cfg.BadStreakLimit == 0 {
			cfg.BadStreakLimit = streak
		}
		if cfg.Cooldown == 0 {
			cfg.Cooldown = cd
		}
		if cfg.LatencySlow == 0 {
			cfg.LatencySlow = latency
		}
		if cfg.MaxIntervalMul == 0 {
			cfg.MaxIntervalMul = maxMul
		}
	}

	switch cfg.Profile {
	case "stealth":
		if cfg.Threads == 50 {
			cfg.Threads = 5
		}
		if cfg.RPS == 0 {
			cfg.RPS = 2
		}
		if cfg.MaxRequests == 0 {
			cfg.MaxRequests = 500
		}
		if cfg.Timeout == 30*time.Second {
			cfg.Timeout = 5 * time.Minute
		}
		cfg.FollowRedirects = false
		cfg.Searchsploit = false
		// Stealth is passive recon only; email harvest is a free
		// regex pass over bytes already on the wire, so it's on.
		cfg.EmailHarvest = true
		// Stealth skips Phase 2 entirely, so chaining and headless
		// XSS verification have nothing to operate on — force off.
		setIfUnset("chain", &cfg.Chain, false)
		setIfUnset("headless", &cfg.Headless, false)
		// Maximum politeness: serialised per host, heavy jitter, react
		// fast to any sign the target is unhappy.
		politenessFor(1, 0.40, 0.15, 2, 30*time.Second, 5*time.Second, 32)
	case "polite":
		if cfg.Threads == 50 {
			cfg.Threads = 15
		}
		if cfg.RPS == 0 {
			cfg.RPS = 8
		}
		if cfg.MaxRequests == 0 {
			cfg.MaxRequests = 2000
		}
		if cfg.Timeout == 30*time.Second {
			cfg.Timeout = 5 * time.Minute
		}
		cfg.FollowRedirects = true
		cfg.Searchsploit = false
		// Polite minimizes data side-effects; emails off by default
		// to reduce PII collection on shared-staging engagements.
		cfg.EmailHarvest = false
		// Polite is a conservative-rate posture; chaining extends
		// the request budget and headless adds a real browser cost,
		// so keep both off.
		setIfUnset("chain", &cfg.Chain, false)
		setIfUnset("headless", &cfg.Headless, false)
		// Conservative concurrency cap (2 in-flight per host) and a
		// long-ish cooldown — the engagement target is shared infra.
		politenessFor(2, 0.30, 0.20, 3, 15*time.Second, 4*time.Second, 24)
	case "normal", "balanced":
		if cfg.Threads == 50 {
			cfg.Threads = 50
		}
		if cfg.RPS == 0 {
			cfg.RPS = 30
		}
		if cfg.MaxRequests == 0 {
			cfg.MaxRequests = 10000
		}
		if cfg.Timeout == 30*time.Second {
			cfg.Timeout = 10 * time.Minute
		}
		cfg.FollowRedirects = true
		cfg.EmailHarvest = true
		setIfUnset("chain", &cfg.Chain, false)
		setIfUnset("headless", &cfg.Headless, false)
		// Default balanced posture: 8 in-flight per host, ±25% jitter,
		// ~5s cooldown after 3 hard failures.
		politenessFor(8, 0.25, 0.30, 3, 5*time.Second, 3*time.Second, 16)
	case "aggressive":
		if cfg.Threads == 50 {
			cfg.Threads = 150
		}
		if cfg.RPS == 0 {
			cfg.RPS = 100
		}
		if cfg.MaxRequests == 0 {
			cfg.MaxRequests = 100000
		}
		if cfg.Timeout == 30*time.Second {
			cfg.Timeout = 15 * time.Minute
		}
		cfg.FollowRedirects = true
		cfg.Searchsploit = true
		cfg.EmailHarvest = true
		// Aggressive is for disposable / authorized targets where
		// thoroughness beats cost. Turn on chained follow-up scans
		// and headless-browser XSS verification by default; explicit
		// user flags still win.
		setIfUnset("chain", &cfg.Chain, true)
		setIfUnset("headless", &cfg.Headless, true)
		// Even on disposable targets we still respect 429/5xx — the
		// scanner is allowed to push hard, but adapt fast when the
		// target signals stress so we don't waste budget on errors.
		politenessFor(32, 0.15, 0.40, 5, 3*time.Second, 2*time.Second, 12)
	// ---- legacy name: `safe` now aliases to stealth ----
	case "safe":
		cfg.Profile = "stealth"
		applyProfileDefaults(cfg, explicitlySet) // re-dispatch
		return
	default:
		// Unknown profile falls back to normal.
		cfg.Profile = "normal"
		applyProfileDefaults(cfg, explicitlySet) // re-dispatch
		return
	}
}

// MutateEnabled reports whether the parameter mutation engine should
// run. Any non-empty --mutate value other than the explicit disable
// tokens ("off", "0", "false", "no") counts as enabled.
func (c RuntimeConfig) MutateEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(c.Mutate))
	switch v {
	case "", "off", "0", "false", "no", "disable", "disabled":
		return false
	}
	return true
}

// ProfileDescription returns a one-line human-readable summary of
// a profile. Used by the banner and --help output.
func ProfileDescription(profile string) string {
	switch profile {
	case "stealth":
		return "stealth — passive only, minimal rate, fragile-target safe"
	case "polite":
		return "polite — active checks, conservative rate, no time-based probes"
	case "normal":
		return "normal — balanced default, all non-aggressive checks"
	case "aggressive":
		return "aggressive — all checks including time-based, high concurrency"
	case "safe":
		return "safe (legacy alias for stealth)"
	default:
		return profile
	}
}

func parseDurationCompat(raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, errors.New("empty duration")
	}
	// Legacy-style numeric timeout means seconds.
	if isDigits(raw) {
		sec, err := strconv.Atoi(raw)
		if err != nil {
			return 0, err
		}
		return time.Duration(sec) * time.Second, nil
	}
	return time.ParseDuration(raw)
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

func mapFormat(outputRaw, formatRaw string) string {
	if strings.TrimSpace(formatRaw) != "" {
		return mapOneFormat(formatRaw)
	}
	out := strings.TrimSpace(outputRaw)
	if out == "" {
		return "text"
	}
	// If output looks like a path, infer from extension.
	if strings.Contains(out, ".") && !strings.Contains(out, " ") && !strings.ContainsAny(out, ",") {
		parts := strings.Split(out, ".")
		ext := parts[len(parts)-1]
		return mapOneFormat(ext)
	}
	return mapOneFormat(out)
}

// extOf returns the lowercase extension (no leading dot) of a path, or "".
func extOf(path string) string {
	path = strings.TrimSpace(path)
	i := strings.LastIndex(path, ".")
	if i < 0 || i == len(path)-1 {
		return ""
	}
	// Don't treat "." in a directory component as an extension.
	if j := strings.LastIndexAny(path, "/\\"); j > i {
		return ""
	}
	return strings.ToLower(path[i+1:])
}

// resolveOutputFile normalizes the --output-file argument. Empty, ".",
// or a trailing-slash directory gets expanded to "<dir>/tachyon-report.<ext>".
func resolveOutputFile(path, format string) string {
	ext := formatExt(format)
	p := strings.TrimSpace(path)
	if p == "" || p == "." {
		return "./tachyon-report." + ext
	}
	if strings.HasSuffix(p, "/") || strings.HasSuffix(p, "\\") {
		return strings.TrimRight(p, "/\\") + "/tachyon-report." + ext
	}
	return p
}

// formatExt returns the filename extension associated with a format token.
func formatExt(format string) string {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json":
		return "json"
	case "xml":
		return "xml"
	case "csv":
		return "csv"
	case "sarif":
		return "sarif"
	case "html":
		return "html"
	case "pentest-html", "report-html":
		return "html"
	case "pentest-md", "pentest-markdown", "report-md":
		return "md"
	default:
		return "txt"
	}
}

func mapOneFormat(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "txt", "text":
		return "text"
	case "htm", "html":
		return "html"
	case "json":
		return "json"
	case "xml":
		return "xml"
	case "csv":
		return "csv"
	case "sql", "sqld":
		return "json"
	case "sarif":
		return "sarif"
	case "md", "markdown", "pentest-md", "pentest-markdown", "report-md":
		return "pentest-md"
	case "pentest-html", "report-html":
		return "pentest-html"
	default:
		return "text"
	}
}

func normalizeTarget(target string, port int, forceSSL, noSSL bool, root string, noSlash bool) string {
	t := strings.TrimSpace(target)
	if t == "" {
		return t
	}
	if !strings.Contains(t, "://") {
		scheme := "http"
		if forceSSL && !noSSL {
			scheme = "https"
		}
		t = scheme + "://" + t
	}
	if root != "" {
		root = "/" + strings.TrimPrefix(root, "/")
		t = strings.TrimRight(t, "/") + root
	}
	if noSlash {
		t = strings.TrimSuffix(t, "/")
	}
	// Port handling
	if port > 0 && !strings.Contains(strings.Split(strings.TrimPrefix(t, "http://"), "/")[0], ":") {
		pfx := "http://"
		if strings.HasPrefix(t, "https://") {
			pfx = "https://"
			t = strings.TrimPrefix(t, "https://")
		} else {
			t = strings.TrimPrefix(t, "http://")
		}
		hostPath := strings.SplitN(t, "/", 2)
		host := hostPath[0] + ":" + strconv.Itoa(port)
		if len(hostPath) == 2 {
			return pfx + host + "/" + hostPath[1]
		}
		return pfx + host
	}
	return t
}

