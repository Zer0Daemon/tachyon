# Tachyon — Complete Usage Reference

Tachyon is a high-performance, modular web security scanner. It runs both as a **CLI tool** for scripted or one-shot assessments and as a **Web UI** for interactive scanning sessions. This document covers every flag and option available, with detailed descriptions, use cases, and example commands.

> **Legal notice:** Only scan systems you are explicitly authorized to test. Unauthorized scanning is illegal.

---

## Table of Contents

1. [Quick Start](#quick-start)
2. [Core Options](#core-options)
3. [Scan Profiles](#scan-profiles)
4. [Performance and Safety Controls](#performance-and-safety-controls)
5. [Crawler](#crawler)
6. [Detection Extensions](#detection-extensions)
7. [Authentication — Global Headers](#authentication--global-headers)
8. [Form-Based Login (Auto-Auth)](#form-based-login-auto-auth)
9. [Scope Control](#scope-control)
10. [Network Options](#network-options)
11. [Out-of-Band (OOB) Detection](#out-of-band-oob-detection)
12. [Web UI](#web-ui)
13. [Built-in Check Reference](#built-in-check-reference)
14. [Output Formats](#output-formats)
15. [Legacy Aliases](#legacy-aliases)
16. [Real-World Scenario Examples](#real-world-scenario-examples)

> **Note:** Run `tachyon --list-plugins` at any time to print the current list of built-in check IDs and descriptions.

---

## Quick Start

```bash
# Simplest scan — uses normal profile, text output
tachyon --target https://example.com

# Launch the browser-based Web UI
tachyon --web --bind 0.0.0.0 --port 8080 --web-no-auth

# Quiet recon only (no active checks)
tachyon --target https://example.com -X

# Full aggressive scan, save HTML report
tachyon --target https://example.com -A --output pentest-html --output-file report.html
```

---

## Core Options

These flags are used in nearly every scan. They define the target, what to do with results, and how verbose to be.

---

### `--target <url>`

**What it does:** Sets the URL to scan. This is the only required flag in CLI mode. Tachyon will normalize the URL (add scheme if missing, apply port/SSL flags, etc.).

**Use case:** Any scan — this is the starting point.

```bash
tachyon --target https://shop.example.com
tachyon --target http://192.168.1.10:8080
tachyon --target https://api.example.com/v2
```

---

### `--profile <name>`

**What it does:** Selects a named scan profile. Profiles are opinionated presets that control thread count, request rate, request budget, timeout, and which checks are enabled. See [Scan Profiles](#scan-profiles) for the full breakdown.

**Values:** `stealth`, `polite`, `normal` (default), `aggressive`

**Use case:** Quickly set the right behavior for your context without manually tuning every parameter.

```bash
tachyon --target https://example.com --profile stealth
tachyon --target https://example.com --profile aggressive
```

---

### `--threads <n>`

**What it does:** Sets the number of concurrent worker goroutines. Overrides the profile default. Higher values scan faster but put more load on the target and increase the chance of triggering rate limiting or WAF bans.

**Use case:** Fine-tune concurrency when the profile default is too fast or too slow for your target.

```bash
# Slow it down — only 5 workers
tachyon --target https://example.com --threads 5

# Speed it up beyond the normal profile default
tachyon --target https://example.com --threads 80
```

---

### `--timeout <duration>`

**What it does:** Sets the hard wall-clock timeout for the entire scan. Accepts Go duration strings: `30s`, `2m`, `10m`, `1h`. When the timeout expires, Tachyon stops all workers and emits results collected so far.

**Use case:** CI pipelines where the scan must finish within a time budget; fragile targets where you want to limit blast radius.

```bash
tachyon --target https://example.com --timeout 5m
tachyon --target https://example.com --timeout 1h30m
```

---

### `--output <format>`

**What it does:** Sets the output format for the scan results. When set to a file-based format, results are written to `./tachyon-report.<ext>` by default. When set to `text`, results stream to your terminal.

**Values:**

| Format | Description |
|---|---|
| `text` | Human-readable terminal output (default) |
| `json` | Machine-readable findings (one JSON object) |
| `xml` | Interop format for legacy tooling |
| `csv` | Spreadsheet-compatible findings export |
| `sarif` | SARIF 2.1 — integrates with GitHub Code Scanning, VS Code, etc. |
| `html` | Interactive analyst dashboard (self-contained HTML file) |
| `pentest-md` | Professional Markdown report for client delivery |
| `pentest-html` | Print-ready HTML report for client delivery |

**Use case:** Generate deliverables directly from the scan without post-processing.

```bash
# Stream findings to terminal (default)
tachyon --target https://example.com --output text

# Write JSON for automated parsing
tachyon --target https://example.com --output json

# Create a client-ready PDF-printable report
tachyon --target https://example.com --output pentest-html

# Push to GitHub Code Scanning
tachyon --target https://example.com --output sarif
```

---

### `--output-format <fmt>` and `--output-file <path>`

**What it does:** Dual-output mode. The terminal UI keeps streaming as normal **and** a formatted report is silently written to a file at the same time. `--output-format` sets the report format; `--output-file` sets where to write it. If you omit `--output-file`, it defaults to `./tachyon-report.<ext>`. If you omit `--output-format`, the format is inferred from the file extension (falling back to `text`).

**Supported formats (same set as `--output`):**

| Format | Description |
|---|---|
| `text` | Human-readable terminal output |
| `json` | Machine-readable findings (one JSON object) |
| `xml` | Interop format for legacy tooling |
| `csv` | Spreadsheet-compatible findings export |
| `sarif` | SARIF 2.1 — GitHub Code Scanning, VS Code, Azure DevOps |
| `html` | Interactive analyst dashboard (self-contained HTML) |
| `pentest-md` | Client-deliverable Markdown report |
| `pentest-html` | Client-deliverable, print-ready HTML report |

**Use case:** You want real-time visibility in your terminal during a long scan AND a saved report at the end — without running the scan twice.

```bash
# Watch progress live, write a JSON report at the same time
tachyon --target https://example.com --output-format json --output-file /tmp/results.json

# Infer format from extension
tachyon --target https://example.com --output-file ./reports/scan.sarif

# Write to a directory (file is auto-named)
tachyon --target https://example.com --output-format html --output-file ./reports/
```

---

### `--verbose`

**What it does:** Enables detailed phase and lifecycle logging — shows which checks are running, configuration values, phase transitions, and timing info. Useful for debugging scan behavior.

**Use case:** Troubleshooting, understanding why a finding was or wasn't produced, confirming your flags are being applied.

```bash
tachyon --target https://example.com --verbose
```

---

### `--version`

**What it does:** Prints the Tachyon version banner and exits.

```bash
tachyon --version
```

---

### `--list-plugins`

**What it does:** Prints all built-in check IDs with a short description and exits. Useful for confirming which checks are available and what each ID maps to.

```bash
tachyon --list-plugins
```

---

## Scan Profiles

Profiles are the fastest way to configure Tachyon for a specific situation. Each profile sets a complete combination of concurrency, rate limiting, request budget, timeout, and enabled checks. You can still override any individual setting after selecting a profile.

---

### `-X` / `--profile stealth`

**Defaults:** 5 threads · 2 req/s · 500 requests max · 5 minute timeout

**Phase 1 checks (all profiles including stealth):** W-001 (WAF detection), H-000 (header fingerprint / tech ID), V-000 (version audit), G-001 (git exposure), CR-001 (CORS misconfiguration), K-001 (cookie flags), J-001 (JWT weaknesses), C-001 (crawl seed extraction), C-003 (email harvest), D-001 (path discovery)

**Phase 2 checks:** None — NO active injection checks.

**Email harvester:** On by default (passive regex over already-fetched HTML/JS — zero extra requests).

**What it does:** Absolute minimum footprint scan. Tachyon will passively examine headers and version signals without sending any payloads or probes that could appear in logs as an attack. Redirects are NOT followed to avoid expanding scope.

**Use case:**
- Bug bounty programs where active scanning is out of scope
- Fragile production systems where you cannot risk a crash
- Rate-limited APIs or WAF-protected endpoints
- Initial recon before deciding whether to escalate

```bash
tachyon --target https://example.com -X

# Stealth scan with verbose logging to confirm no active checks run
tachyon --target https://example.com -X --verbose

# Stealth scan, save results to JSON for later analysis
tachyon --target https://example.com -X --output json --output-file recon.json
```

---

### `-P` / `--profile polite`

**Defaults:** 15 threads · 8 req/s · 2,000 requests max · 5 minute timeout

**Phase 1 checks:** Same as stealth — W-001, H-000, V-000, G-001, CR-001, K-001, J-001, C-001, C-003, D-001

**Phase 2 checks (active):** S-001 (SQLi error/differential), X-001 (XSS / reflection), T-001 (path traversal / LFI), R-001 (open redirect), I-001 (SSTI), M-001 (HTTP method tampering), B-001 (backup file exposure), SS-001 (SSRF cloud metadata). No time-based probes.

**Email harvester:** Off by default. Use `--email` to enable.

**What it does:** Active scanning at a conservative rate. All the most common vulnerability classes are tested, but time-based blind checks (blind SQLi, OS command injection) are excluded to avoid long delays on shared infrastructure.

**Use case:**
- Authorized assessments on shared staging environments with agreed rate limits
- Pre-production systems that other teams are also using
- Engagements with explicit rate constraints in the rules of engagement

```bash
tachyon --target https://staging.example.com -P

# Polite scan with a specific auth header
tachyon --target https://staging.example.com -P --auth-header "Authorization: Bearer <token>"

# Polite scan with custom rate limit lower than profile default
tachyon --target https://staging.example.com -P --rps 4
```

---

### `-N` / `--profile normal` (default)

**Defaults:** 50 threads · 30 req/s · 10,000 requests max · 10 minute timeout

**Phase 1 checks:** Same as stealth — W-001, H-000, V-000, G-001, CR-001, K-001, J-001, C-001, C-003, D-001

**Phase 2 checks (active):** Same as polite — S-001, X-001, T-001, R-001, I-001, M-001, B-001, SS-001. No time-based probes.

**Email harvester:** On by default. Use `--no-email` to disable.

**What it does:** The balanced everyday profile — enough concurrency and rate to get through a typical web application quickly without triggering most WAFs. This is the default when no profile flag is passed.

**Use case:**
- Routine security sweeps on systems you own or are authorized to test
- Developer-owned staging or dev environments
- Most penetration testing engagements without special constraints

```bash
# Default — profile normal is implied
tachyon --target https://example.com

# Explicit
tachyon --target https://example.com -N

# Normal profile, output a client report
tachyon --target https://example.com -N --output pentest-md --output-file report.md
```

---

### `-A` / `--profile aggressive`

**Defaults:** 150 threads · 100 req/s · 100,000 requests max · 15 minute timeout

**Phase 1 checks:** Same as stealth — W-001, H-000, V-000, G-001, CR-001, K-001, J-001, C-001, C-003, D-001

**Phase 2 checks (active):** Everything in normal PLUS S-002 (blind time-based SQLi) and C-002 (OS command injection). Time-based probes are enabled.

**Post-scan:** E-001 (Searchsploit enrichment) enabled automatically. CH-xxx (attack chain correlation) runs after Phase 2. Crawl depth defaults to level 4 (full exhaustive crawl).

**Email harvester:** On by default. Use `--no-email` to disable.

**What it does:** Maximum coverage scan. Blind time-based checks are included, which means Tachyon will deliberately introduce latency in responses to infer injection. This is noisy, resource-intensive, and will almost certainly appear in the target's logs and WAF alerts.

**Use case:**
- CTF challenges
- Isolated internal test environments
- CI/CD pipelines running against disposable container targets
- Authorized internal penetration tests with full approval

```bash
tachyon --target https://testlab.example.com -A

# Aggressive + save full pentest report
tachyon --target https://testlab.example.com -A --output pentest-html --output-file full-report.html

# Aggressive with extended timeout for a large application
tachyon --target https://testlab.example.com -A --timeout 30m
```

---

## Performance and Safety Controls

These flags let you fine-tune resource usage independently of the chosen profile.

---

### `--rps <float>`

**What it does:** Sets a global rate limit in requests per second. `0` disables the limit entirely. This is a soft cap — Tachyon will not exceed this rate across all workers combined.

**Use case:** Staying under an agreed rate limit, avoiding WAF throttling, or being a good citizen on shared infrastructure.

```bash
# Limit to 5 requests per second
tachyon --target https://example.com --rps 5

# Combine with aggressive profile but cap the rate
tachyon --target https://example.com -A --rps 20
```

---

### `--max-requests <n>`

**What it does:** Sets a hard ceiling on the total number of HTTP requests Tachyon may make in a single scan. Once reached, all workers are stopped and results are emitted. `0` disables the cap.

**Use case:** Protecting your budget in pay-per-request API testing environments; capping blast radius when exploring a new target; enforcing an agreed total request ceiling in an engagement contract.

```bash
# Never send more than 200 requests
tachyon --target https://example.com --max-requests 200

# Large aggressive scan, but cap at 50,000 requests
tachyon --target https://example.com -A --max-requests 50000
```

---

## Crawler

The crawler discovers URLs, endpoints, and parameters on the target before the active checks begin. A deeper crawl finds more attack surface but consumes more of your request budget.

---

### `--crawl1` — Shallow

**Depth:** 1 link deep · up to 10 pages

**Use case:** Very fast scans, smoke tests, or when you already know the specific endpoint you want to test.

```bash
tachyon --target https://example.com --crawl1
```

---

### `--crawl2` — Standard (default)

**Depth:** 2 links deep · up to 40 pages

**Use case:** Default for `normal` profile. Enough for most small-to-medium applications.

```bash
tachyon --target https://example.com --crawl2
```

---

### `--crawl3` — Deep

**Depth:** 4 links deep · up to 200 pages

**Use case:** Larger applications, SPAs with nested routing, or when you want broader endpoint coverage.

```bash
tachyon --target https://example.com --crawl3
```

---

### `--crawl4` — Full (exhaustive)

**Depth:** Unlimited depth · up to 10,000 pages (same-host only)

**What it does:** Crawls the entire same-host surface exhaustively. This is the default for the aggressive (`-A`) profile. Can take significant time on large applications.

**Use case:** Full coverage penetration tests, CTF applications, or CI scans against a well-bounded test application.

```bash
tachyon --target https://example.com --crawl4

# Or use the numeric form
tachyon --target https://example.com --crawl-level 4
```

---

### `--crawl-level <n>`

**What it does:** Numeric alias for `--crawlN`. Accepts `1`, `2`, `3`, or `4`.

```bash
tachyon --target https://example.com --crawl-level 3
```

---

## Detection Extensions

These flags extend what Tachyon looks for beyond its built-in checks.

---

### `--templates <paths>`

**What it does:** Loads additional Tachyon Template YAML packs. Accepts a comma-separated list of file paths, directory paths, or glob patterns.

**Use case:** Organization-specific checks (custom admin panels, proprietary frameworks), checks for recently disclosed CVEs not yet in Tachyon's core, or client-specific vulnerability patterns.

**Schema:** Each template has `id`, `name`, `severity`, a `request` block (`method`, `path`, optional `headers`), and a list of `matchers` of type `status`, `word`, or `regex`. Combine matchers with `matchers_condition: and|or` (default `or`). No DSL, no nested conditions, no payload fuzzing — keep checks readable.

```yaml
# my-checks.yaml
templates:
  - id: APP-ADMIN-PANEL
    name: Exposed admin panel
    severity: HIGH
    request:
      method: GET
      path: /admin/
    matchers_condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        part: body
        words: ["Admin Console", "Sign in"]
```

```bash
# Load a single custom template file
tachyon --target https://example.com --templates ./my-checks.yaml

# Load an entire directory of template packs
tachyon --target https://example.com --templates ./templates/custom/

# Multiple sources
tachyon --target https://example.com --templates ./corp-checks.yaml,./cve-2024/
```

---

### `--wordlist <paths>` (and `--discovery-db <paths>`)

**What it does:** Supplements the built-in path discovery wordlist with additional path corpus files. Accepts comma-separated file paths, directory paths, or glob patterns. Plain wordlists (one path per line) and Nikto-style DB lines are both supported. `--discovery-db` is the legacy name for the same flag — use whichever you prefer.

This wordlist drives the **recursive discovery loop**:

1. **D-001 fuzzes the wordlist first.** The combined wordlist (built-in `GlobalPaths` + everything you load via `--wordlist`) is requested against the seed.
2. **200/3xx hits are fed back into the C-001 crawler.** Every newly discovered path (e.g. `/admin/`, `/backup/`, `/api/`) becomes an additional crawl seed.
3. **The crawler explores each new subtree.** Pages, forms, JS endpoints, and API routes that were not reachable from the homepage are now in scope.

The built-in wordlist also seeds sensitive-file probes (`.git/HEAD`, `.git/config`, `.env`, `.env.local`, `.DS_Store`, `.svn/entries`, `web.config`, `wp-config.php.bak`, `server-status`, etc.), so D-001 doubles as a forced-browse plus sensitive-file probe.

The full list of discovered paths is printed at the **top of the text report**, before the SUMMARY block, so you can see the attack surface up front.

**Use case:** Custom admin path lists, framework-specific hidden directories, organization-specific path knowledge, or pulling in standard wordlists like SecLists.

```bash
# Single wordlist (recursive D-001 -> C-001 loop kicks in automatically)
tachyon --target https://example.com --wordlist ./wordlist/wordlist.txt

# Multiple wordlists / a directory of wordlists / globs
tachyon --target https://example.com --wordlist ./wordlists/common.txt,./wordlists/api-endpoints.txt
tachyon --target https://example.com --wordlist ./wordlists/
tachyon --target https://example.com --wordlist './seclists/Discovery/Web-Content/*.txt'

# Legacy alias — same behaviour
tachyon --target https://example.com --discovery-db ./wordlists/admin-paths.txt
```

---

### `--email` / `--no-email`

**What it does:** Controls the C-003 email harvester check. When enabled, Tachyon runs a regex pass over every HTML page and JavaScript file the crawler has already fetched, extracting any email addresses it finds. Because this check reuses already-downloaded content it carries **zero extra HTTP cost**.

Harvested addresses are printed in a dedicated `HARVESTED EMAILS` section at the end of the text report and included in all structured output formats (JSON, XML, CSV, SARIF, HTML, pentest-md, pentest-html).

`--no-email` wins when both flags are passed.

**Profile defaults:**

| Profile | Default |
|---|---|
| `stealth` (`-X`) | **On** |
| `polite` (`-P`) | Off |
| `normal` (`-N`) | **On** |
| `aggressive` (`-A`) | **On** |

```bash
# Explicitly enable on a polite scan
tachyon --target https://example.com -P --email

# Disable on a normal scan (e.g., to keep report clean for delivery)
tachyon --target https://example.com --no-email
```

---

### `--searchsploit` / `--no-searchsploit`

**What it does:** `--searchsploit` (enabled by default in `aggressive` profile) enriches findings by querying your local Searchsploit/ExploitDB database and appending known exploit references to matching findings. `--no-searchsploit` disables this.

**Use case:** Enable in aggressive scans to get exploit DB references automatically. Disable when Searchsploit is not installed or when you want faster scans without the enrichment step.

```bash
# Force searchsploit enrichment even in normal profile
tachyon --target https://example.com --searchsploit

# Disable in aggressive profile (where it's on by default)
tachyon --target https://example.com -A --no-searchsploit
```

---

## Authentication — Global Headers

These flags tell Tachyon how to authenticate with the target for every request it sends. This is the primary way to scan authenticated areas of an application.

---

### `--auth-profile <name|path>`

**What it does:** Loads a reusable authentication profile from a built-in name or a JSON/YAML file. Built-in profiles are `api` (API key via header) and `browser-session` (session cookie). A custom file can specify headers, cookies, bearer tokens, and a User-Agent.

**Use case:** Shared auth config across multiple scans; storing credentials outside the shell history.

```bash
# Use built-in API profile
tachyon --target https://api.example.com --auth-profile api

# Load a custom YAML auth profile
tachyon --target https://example.com --auth-profile ./profiles/admin-user.yaml
```

**Example YAML auth profile:**
```yaml
headers:
  - "X-API-Key: abc123"
  - "X-Tenant-ID: corp"
cookie: "session=eyJhbGci..."
bearer_token: ""
user_agent: "Mozilla/5.0 (compatible; Tachyon)"
```

---

### `--auth-header <k:v>`

**What it does:** Adds a single request header to every HTTP request. Can be repeated multiple times to add several headers. This takes the highest precedence of all header sources.

**Use case:** API keys, custom authentication headers, session tokens.

```bash
tachyon --target https://api.example.com \
  --auth-header "X-API-Key: my-secret-key"

# Multiple headers
tachyon --target https://api.example.com \
  --auth-header "X-API-Key: my-secret-key" \
  --auth-header "X-Tenant-ID: acme-corp"
```

---

### `--cookie "<k=v; ...>"`

**What it does:** Sets the `Cookie` header for every request. Useful for session-authenticated applications where you have captured a valid session cookie.

**Use case:** Scanning behind a login — grab your cookie from the browser DevTools and pass it here.

```bash
tachyon --target https://example.com \
  --cookie "session=abc123; csrf_token=xyz789"
```

---

### `--cookie-file <path>`

**What it does:** Loads cookies from a Netscape-format or curl-format cookie file (e.g., exported from a browser or captured with curl). Tachyon parses the file and sends the applicable cookies with each request.

**Use case:** When you have a saved cookie jar from a browser session or from curl `--cookie-jar`.

```bash
# Export cookies from curl and use them
curl -c cookies.txt -b cookies.txt https://example.com/login -d "user=admin&pass=secret"
tachyon --target https://example.com --cookie-file cookies.txt
```

---

### `--bearer-token <token>`

**What it does:** Sets an `Authorization: Bearer <token>` header on every request. Shorthand for `--auth-header "Authorization: Bearer <token>"`.

**Use case:** OAuth2 / JWT authenticated APIs.

```bash
tachyon --target https://api.example.com \
  --bearer-token "eyJhbGciOiJSUzI1NiIsInR5..."
```

---

### `--auth-required`

**What it does:** Causes Tachyon to abort immediately at startup if no authentication is configured (no headers, cookies, bearer token, or auth profile). A safety check to prevent accidentally scanning unauthenticated.

**Use case:** CI pipelines or automation where a missing auth config should be treated as an error, not silently produce unauthenticated scan results.

```bash
tachyon --target https://example.com \
  --bearer-token "$API_TOKEN" \
  --auth-required
```

---

## Form-Based Login (Auto-Auth)

Tachyon can log into a web application on your behalf by POSTing credentials to a login endpoint, then carry the resulting session cookies through the entire scan. It also monitors for session expiry (401 responses or redirects back to the login URL) and re-authenticates automatically.

---

### `--login-url <url>`

**What it does:** The URL of the login form endpoint that accepts a POST with credentials. **Required to activate auto-auth.** Must be used together with `--login-user` and `--login-pass`.

```bash
tachyon --target https://example.com \
  --login-url https://example.com/auth/login \
  --login-user admin \
  --login-pass secret123
```

---

### `--login-user <user>` / `--user <user>`

**What it does:** The username or login credential to POST to the login endpoint. `--user` is a shorthand alias.

---

### `--login-pass <pass>` / `--pass <pass>`

**What it does:** The password or login credential to POST to the login endpoint. `--pass` is a shorthand alias.

---

### `--login-user-field <name>`

**What it does:** The name of the HTML form field that the application expects the username in. Defaults to `username`. Change this when the application uses a different field name (e.g., `email`, `login`, `user_id`).

```bash
tachyon --target https://example.com \
  --login-url https://example.com/login \
  --login-user admin@corp.com \
  --login-pass secret \
  --login-user-field email
```

---

### `--login-pass-field <name>`

**What it does:** The name of the HTML form field for the password. Defaults to `password`. Change when the application uses a different field name (e.g., `passwd`, `pwd`, `pass`).

```bash
tachyon --target https://example.com \
  --login-url https://example.com/login \
  --login-user admin \
  --login-pass secret \
  --login-pass-field passwd
```

---

### `--login-csrf` / `--login-csrf-field <name>`

**What it does:** Adds CSRF-aware login. When enabled (default), Tachyon performs **one** GET against `--login-url` before each login POST, parses the response HTML for `<input type="hidden" name=… value=…>`, and merges those fields into the login body. Cookies set during that GET are kept via the shared cookie jar, so server-side `SESSION ↔ csrf_token` bindings survive into the POST.

- **Form mode:** every hidden input is sent back (forms commonly require all of them).
- **JSON mode:** only hidden inputs whose name matches an existing key in your `--login-json` template are injected — surplus DOM-only fields are ignored.
- **Override:** `--login-csrf-field <name>` narrows the harvest to a single named hidden input. Use this when the form has many hidden fields and only one is the actual CSRF token.
- **Fallback:** if the GET fails or the page exposes no hidden inputs, login proceeds without a token. There is no retry loop, and the pre-fetch happens at most once per auth cycle.
- **Disable:** pass `--login-csrf=false` to skip the pre-fetch entirely.

```bash
# Auto-detect (default): grabs csrf_token, form_id, etc.
tachyon --target https://example.com \
  --login-url https://example.com/login \
  --login-user admin --login-pass secret

# Pin the token field name (Rails style)
tachyon --target https://example.com \
  --login-url https://example.com/users/sign_in \
  --login-user admin --login-pass secret \
  --login-csrf-field authenticity_token

# Disable for APIs that don't issue CSRF tokens
tachyon --target https://api.example.com \
  --login-url https://api.example.com/auth/token \
  --login-user admin --login-pass secret \
  --login-csrf=false
```

---

### `--relogin-every <n>`

**What it does:** Forces a proactive re-authentication every N requests, regardless of whether the session has expired. Default is `0` (reactive — only re-auth on 401 or redirect to login URL). Setting this to a low number (e.g., `50`) is useful when the application has very short session TTLs.

**Use case:** Applications with aggressive session expiry, or when reactive re-auth is causing missed findings due to unauthenticated responses.

```bash
# Re-auth every 100 requests
tachyon --target https://example.com \
  --login-url https://example.com/login \
  --login-user admin \
  --login-pass secret \
  --relogin-every 100
```

**Complete form-auth example:**

```bash
tachyon --target https://app.example.com \
  --login-url https://app.example.com/auth/signin \
  --login-user "testuser@example.com" \
  --login-pass "TestP@ssw0rd!" \
  --login-user-field email \
  --login-pass-field password \
  --relogin-every 200 \
  --profile normal \
  --output pentest-md \
  --output-file report.md
```

---

## Scope Control

### `--scope <file>`

**What it does:** Loads a YAML scope definition that restricts which URLs, parameters, and paths Tachyon will interact with. The scope file can declare:
- `in_scope` — list of URL patterns that are allowed
- `out_of_scope` — list of URL patterns to skip entirely
- `authenticated_params` — parameters that carry session/auth data (Tachyon will not fuzz these)
- `auth_required_paths` — paths that require authentication to be present

**Use case:** Bug bounty programs with a defined scope; engagements where certain endpoints are explicitly off-limits; preventing Tachyon from crawling into linked third-party domains.

**Example scope file (`scope.yaml`):**
```yaml
in_scope:
  - "https://app.example.com/*"
  - "https://api.example.com/v2/*"

out_of_scope:
  - "https://app.example.com/admin/billing/*"
  - "https://cdn.example.com/*"

authenticated_params:
  - "session"
  - "csrf_token"
  - "_token"

auth_required_paths:
  - "/dashboard"
  - "/settings"
  - "/api/private"
```

```bash
tachyon --target https://app.example.com --scope ./scope.yaml
```

---

## Network Options

### `--useragent <string>`

**What it does:** Overrides the default `User-Agent` header sent with every request. Useful for blending in with normal browser traffic, complying with the target's crawl policies, or mimicking a specific client.

**Use case:** Bypassing simple UA-based bot detection; matching the expected client for an API; simulating a specific browser for session compatibility.

```bash
# Mimic Chrome on Windows
tachyon --target https://example.com \
  --useragent "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36"

# Use a custom bot identity
tachyon --target https://example.com --useragent "SecurityAudit/1.0"
```

---

### `--useproxy <url>`

**What it does:** Routes all of Tachyon's HTTP requests through an HTTP or HTTPS proxy. Useful for intercepting traffic in Burp Suite, routing through a corporate proxy, or operating through a VPN/Tor exit.

**Use case:** Inspecting Tachyon's requests in Burp Suite for debugging; routing through an anonymizing proxy; testing from a specific network egress point.

```bash
# Route through Burp Suite
tachyon --target https://example.com --useproxy http://127.0.0.1:8080

# Route through an upstream corporate proxy
tachyon --target https://internal.example.com --useproxy http://proxy.corp.example.com:3128

# Route through SOCKS (if supported by your proxy setup)
tachyon --target https://example.com --useproxy socks5://127.0.0.1:1080
```

---

## Out-of-Band (OOB) Detection

OOB detection is **disabled by default**. It requires you to supply an external interaction listener (e.g. [Interactsh](https://github.com/projectdiscovery/interactsh) or Burp Collaborator). Tachyon provides the correlation engine — not the listener.

When enabled, active checks mint unique callback URLs per probe and inject them into payloads (DNS lookups, HTTP pings, etc.). Any interaction that reaches your listener is matched back to the originating check and parameter and reported as **OOB-001**.

---

### `--oob`

**What it does:** Enables OOB injection across all active checks that support it (SQLi, SSRF, SSTI, command injection, etc.). Requires `--oob-domain` to also be set.

```bash
tachyon --target https://example.com --oob --oob-domain your.interactsh.server
```

---

### `--oob-domain <host>`

**What it does:** Sets the OOB callback domain. Each probe gets a unique subdomain under this host (e.g. `abc123xyz.your.interactsh.server`). Your listener must handle DNS and HTTP callbacks for this domain.

```bash
tachyon --target https://example.com \
  --oob \
  --oob-domain your.interactsh.server
```

---

### `--oob-grace <duration>`

**What it does:** How long Tachyon waits after all active checks finish before closing the OOB listener — to allow late-arriving DNS/HTTP callbacks to come in. Accepts Go duration strings. Default is `10s`.

**Use case:** Increase this for targets with slow DNS resolution or when using a high-latency OOB listener.

```bash
tachyon --target https://example.com \
  --oob \
  --oob-domain your.interactsh.server \
  --oob-grace 30s
```

**Full OOB example:**

```bash
tachyon --target https://example.com \
  -A \
  --oob \
  --oob-domain your.interactsh.server \
  --oob-grace 20s \
  --output pentest-html \
  --output-file report.html
```

---

## Web UI

Tachyon includes a built-in browser-based interface for managing and monitoring scans without using the command line.

---

### `--web`

**What it does:** Starts Tachyon in Web UI mode instead of running a CLI scan. The web server will serve the UI and expose `/api/scan` endpoints for creating and managing scan jobs.

```bash
tachyon --web
```

---

### `--bind <addr>`

**What it does:** Sets the network interface the Web UI listens on. Default is `127.0.0.1` (loopback only — not reachable from other machines). Set to `0.0.0.0` to listen on all interfaces (required for Docker, VMs, or Replit environments).

**Use case:** Exposing the UI to a team on the same network; running inside a container or VM.

```bash
# Localhost only (default, safest)
tachyon --web --bind 127.0.0.1

# All interfaces (use with a token or firewall)
tachyon --web --bind 0.0.0.0
```

---

### `--port <n>`

**What it does:** Sets the TCP port the Web UI listens on. Default is `8080`.

```bash
tachyon --web --port 9090
```

---

### `--web-token <token>`

**What it does:** Sets a static authentication token required to access the Web UI. Clients must send the token in the `X-Tachyon-Token` header or as a `?token=` query parameter. If omitted and `--web-no-auth` is not set, a random token is generated and printed to the console at startup.

**Use case:** Sharing the Web UI with a team; securing the UI on a shared host.

```bash
tachyon --web --bind 0.0.0.0 --port 8080 --web-token "my-secret-team-token"
```

---

### `--web-no-auth`

**What it does:** Disables all authentication on the Web UI. Any client that can reach the port gets full access.

**Use case:** Local development only. Never expose this configuration publicly.

```bash
tachyon --web --bind 127.0.0.1 --port 8080 --web-no-auth
```

---

### `--allow-private`

**What it does:** Allows the Web UI to submit scans targeting RFC1918 private IP ranges, loopback addresses, and link-local addresses. By default, the Web UI blocks these to prevent SSRF abuse. Cloud metadata endpoints (e.g., `169.254.169.254`) are always blocked regardless of this flag.

**Use case:** Using the Web UI to scan internal lab infrastructure, Docker networks, or localhost test servers.

```bash
tachyon --web --bind 0.0.0.0 --port 8080 --web-no-auth --allow-private
```

---

## Built-in Check Reference

Run `tachyon --list-plugins` to see the full list. Checks are organized by phase.

### Phase 1 — Recon & Discovery (all profiles, including stealth)

| ID | Name | Description |
|---|---|---|
| W-001 | WAF Detection | Fingerprints WAF presence and vendor (Cloudflare, Akamai, ModSecurity, etc.) by probing known WAF response signatures. Results inform payload selection in Phase 2. |
| H-000 | Header Fingerprint | Analyzes HTTP response headers for server version disclosure, missing security headers (HSTS, X-Frame-Options, CSP, X-Content-Type-Options, etc.), and technology identification. |
| V-000 | Version Audit | Compares detected software versions (web server, frameworks, libraries, CMS) against a known-vulnerable version database. Flags outdated software. |
| G-001 | Git Exposure | Checks whether `.git/` is publicly accessible, allowing source code and commit history to be downloaded. |
| CR-001 | CORS Misconfiguration | Tests CORS policy for permissive `Access-Control-Allow-Origin` responses that could allow cross-origin data theft. |
| K-001 | Cookie Flags | Inspects `Set-Cookie` headers for missing `HttpOnly` and `Secure` flags on session and sensitive cookies. |
| J-001 | JWT Weaknesses | Tests JWTs found in headers and cookies for `alg:none` acceptance, weak HMAC secrets, and unsigned token acceptance. |
| C-001 | Crawl Seed Extraction | Extracts links, form actions, JS-referenced endpoints, and API paths from the target to feed into active checks. Receives every D-001 hit as an additional seed so it walks discovered subtrees (e.g. `/admin/`) that aren't linked from the homepage. Not a vulnerability check itself — it builds the attack surface. |
| C-003 | Email Harvest | Regex-scans already-fetched HTML pages and JavaScript files for email addresses. Zero extra HTTP cost — runs over content the crawler collected. Controlled by `--email` / `--no-email`. |
| D-001 | Path Discovery | Brute-forces common paths, sensitive files, and VCS metadata (`.git/HEAD`, `.env`, `.DS_Store`, `web.config`, etc.) against the target using the built-in wordlist plus any `--wordlist` / `--discovery-db` additions. Hits are recursively fed back into C-001. |

### Phase 2 — Active Vuln Checks (polite / normal / aggressive)

| ID | Name | Description |
|---|---|---|
| S-001 | SQL Injection | Tests discovered parameters for SQL injection using error-based and differential (boolean) techniques. Covers GET/POST parameters and common injection points. |
| X-001 | XSS / Reflection | Tests parameters for reflected cross-site scripting and general reflection. Includes common payload bypass variations. |
| T-001 | Path Traversal / LFI | Tests for directory traversal vulnerabilities that could allow reading files outside the web root (e.g., `../../../../etc/passwd`). |
| R-001 | Open Redirect | Tests redirect parameters for open redirect vulnerabilities that could be abused for phishing. |
| I-001 | SSTI | Tests parameters for Server-Side Template Injection by injecting template syntax for common engines (Jinja2, Twig, FreeMarker, etc.). |
| M-001 | HTTP Method Tampering | Probes endpoints with non-standard HTTP methods (TRACE, PUT, DELETE, PATCH) to detect methods that are accepted but should be blocked. |
| B-001 | Backup File Exposure | Requests common backup file extensions (`.bak`, `.old`, `.swp`, `.orig`, `~`, etc.) for every discovered path to detect accidentally exposed backups. |
| SS-001 | SSRF Cloud Metadata | Tests URL-accepting parameters for SSRF by injecting cloud metadata endpoint URLs (AWS `169.254.169.254`, GCP, Azure) to detect server-side request forgery. |
| S-002 | Blind SQL Injection | Time-based blind SQLi probes. Introduces deliberate delays to infer injection without visible errors. **Aggressive profile only (`-A`).** |
| C-002 | OS Command Injection | Time-based OS command injection probes using shell metacharacters and delay payloads. **Aggressive profile only (`-A`).** |

### Post-Scan

| ID | Name | Description |
|---|---|---|
| E-001 | Searchsploit Enrichment | Cross-references identified software/versions against the local ExploitDB/Searchsploit database and appends known exploit references to findings. Off for stealth/polite, on by default for aggressive. |
| OOB-001 | OOB Callback Correlation | Correlates out-of-band DNS/HTTP callbacks back to the originating check and parameter. Requires `--oob` and an external listener. **Disabled by default.** |
| CH-xxx | Attack Chain Correlation | Runs after Phase 2 completes and identifies multi-step exploit chains from individual findings (e.g. SSRF → metadata disclosure → credential theft). |

---

## Output Formats

| Format | File Extension | Best For |
|---|---|---|
| `text` | — (stdout) | Real-time terminal review |
| `json` | `.json` | Automation, SIEM ingestion, custom tooling |
| `xml` | `.xml` | Legacy toolchain interop |
| `csv` | `.csv` | Spreadsheet triage, ticket creation |
| `sarif` | `.sarif` | GitHub Code Scanning, VS Code, Azure DevOps |
| `html` | `.html` | Analyst interactive dashboard |
| `pentest-md` | `.md` | Client deliverable — Markdown |
| `pentest-html` | `.html` | Client deliverable — print-ready HTML/PDF |

---

## Legacy Aliases

These flags maintain compatibility with older Tachyon versions and Nikto-style usage. They map directly to their modern equivalents.

| Legacy Flag | Modern Equivalent |
|---|---|
| `-host` / `-url` | `--target` |
| `-maxtime` | `--timeout` |
| `-Format` | `--output` |
| `-Add-header` | `--auth-header` |
| `-followredirects` | (enables redirect following) |
| `-nocookies` | (disables cookie jar) |
| `-ssl` / `-nossl` | (force/disable HTTPS) |
| `-ipv4` / `-ipv6` | (force address family) |
| `-port` | (target port override) |
| `-vhost` | (override Host header) |
| `-output` | `--output` / `--output-file` |
| `-list-plugins` | `--list-plugins` |
| `-S` | `-X` (stealth profile) |

---

## Real-World Scenario Examples

### Scenario 1: Bug Bounty Recon (passive only, no active checks)

```bash
tachyon --target https://target.bugbounty.com \
  -X \
  --output json \
  --output-file recon-$(date +%Y%m%d).json \
  --verbose
```

### Scenario 2: Authorized API Security Assessment

```bash
tachyon --target https://api.example.com/v2 \
  --profile polite \
  --bearer-token "$API_TOKEN" \
  --auth-required \
  --rps 5 \
  --output pentest-md \
  --output-file api-assessment.md
```

### Scenario 3: Authenticated Web App Full Scan with Form Login

```bash
tachyon --target https://app.example.com \
  --login-url https://app.example.com/login \
  --login-user "auditor@example.com" \
  --login-pass "AuditP@ss!" \
  --login-user-field email \
  --relogin-every 150 \
  --profile normal \
  --crawl3 \
  --output-format pentest-html \
  --output-file pentest-report.html
```

### Scenario 4: CI/CD Pipeline Scan (fast, fails on findings)

```bash
tachyon --target https://staging.myapp.io \
  --profile polite \
  --bearer-token "$STAGING_TOKEN" \
  --auth-required \
  --timeout 5m \
  --max-requests 1000 \
  --output sarif \
  --output-file results.sarif
# Exit code reflects whether findings were produced
```

### Scenario 5: Internal Lab — Full Aggressive Scan Through Burp Suite

```bash
tachyon --target http://192.168.100.50:8080 \
  -A \
  --useproxy http://127.0.0.1:8080 \
  --useragent "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36" \
  --output pentest-html \
  --output-file lab-report.html \
  --verbose
```

### Scenario 6: Scoped Bug Bounty Scan with Custom Templates

```bash
tachyon --target https://example.com \
  -N \
  --scope ./bounty-scope.yaml \
  --templates ./cve-2024-checks/ \
  --wordlist ./wordlists/api-routes.txt \
  --no-searchsploit \
  --output json \
  --output-file findings.json
```

### Scenario 7: Aggressive Scan with OOB Detection

```bash
# Start an Interactsh server or use the hosted service, then:
tachyon --target https://example.com \
  -A \
  --oob \
  --oob-domain your.interactsh.server \
  --oob-grace 30s \
  --output pentest-html \
  --output-file report.html
```

---

### Scenario 8: Web UI for Team-Shared Scanning

```bash
# Start the Web UI accessible to your local team
tachyon --web \
  --bind 0.0.0.0 \
  --port 8080 \
  --web-token "team-shared-secret-2024" \
  --allow-private
```

Then open `http://<your-ip>:8080` in a browser. Send the token in the `X-Tachyon-Token` header or append `?token=team-shared-secret-2024` to the URL.
