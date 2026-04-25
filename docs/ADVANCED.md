# Tachyon Advanced Operations Guide

This document describes scanner behavior, tuning strategy, output handling, and extension points.

Legacy option compatibility mappings are documented in `docs/COMPATIBILITY.md`.

## Scanner Architecture

Tachyon runs a phased pipeline:

1. **Recon/Discovery**
   - header fingerprinting
   - version audit rules
   - crawl/seed extraction (including SPA/API endpoint discovery)
   - path discovery
   - `.git` exposure checks
2. **Active attack checks**
   - SQL injection
   - XSS
3. **Exploit enrichment (default)**
   - local `searchsploit` lookup against relevant findings

Findings are processed through a bake layer before output (normalization, deduplication, merge, sort).

## Verification and Evidence Model

Each finding can include:

- `verification.status`: `unverified`, `suspected`, `verified`
- `verification.confidence`: numeric confidence value
- `verification.method`: verification strategy
- `evidence[]`: supporting artifacts (`step`, `title`, `url`, `status_code`, `notes`, `snippet`)

For XSS, evidence is emitted as a PoC chain:

1. Base case (normal response)
2. Trigger case (payload response)
3. Aha moment (reflected payload context)

## Scope Filtering

Tachyon separates discovery scope and active attack scope:

- static assets can still be discovered/fingerprinted
- active SQLi/XSS checks are filtered to attack-surface endpoints
- static file paths (e.g. `.js`, `.css`, images, fonts) are skipped by default for injection checks unless query-driven behavior indicates dynamic handling

## Discovery Corpus Expansion

To expand endpoint knowledge beyond built-in `GlobalPaths`, load external corpora:

```bash
./tachyon --target https://app.example.com --discovery-db "./wordlists/common.txt,./db_tests,./custom/*.txt"
```

Accepted source formats:

- plain wordlists (`admin`, `/login`, `backup.zip`)
- Nikto-style DB record lines (path segments are extracted automatically)
- file/dir/glob inputs (comma-separated)

Operational guidance:

- keep discovery corpora scoped to web paths to reduce noisy probes
- run high-volume corpora with bounded `--rps`, `--max-requests`, and `--timeout`
- version-control your corpora for repeatable retests

## Performance Controls

Use these flags together for predictable scans:

- `--threads`: worker concurrency
- `--rps`: global request throttle
- `--max-requests`: hard request cap
- `--timeout`: full scan deadline

### Scan Profiles

Tachyon supports grouped scan behavior presets:

- `--profile normal` (or `-N`): baseline defaults
- `--profile safe` (or `-S`): conservative scan for fragile/production systems
- `--profile aggressive` (or `-A`): high-throughput sweep, enables `searchsploit`

Examples:

```bash
./tachyon --target https://app.example.com -S
./tachyon --target https://app.example.com -A
```

### Recommended baseline profiles

**Lab / local target**

```bash
./tachyon --target http://localhost:3000 --threads 60 --rps 120 --max-requests 40000 --timeout 90s
```

**Production-sensitive target**

```bash
./tachyon --target https://app.example.com --threads 20 --rps 10 --max-requests 3000 --timeout 3m
```

**Fast triage pass**

```bash
./tachyon --target https://app.example.com --threads 25 --rps 20 --max-requests 1500 --timeout 60s
```

## Output Strategy

- `text`: analyst triage in terminal
- `json`: machine consumption
- `sarif`: pipeline/code-scanning ingestion
- `html`: shareable evidence report
- `xml` / `csv`: legacy interoperability

Examples:

```bash
./tachyon --target https://app.example.com --output html > report.html
./tachyon --target https://app.example.com --output sarif > findings.sarif
```

## Tachyon Templates

Load template packs with:

```bash
./tachyon --target https://app.example.com --templates "./templates/*.yaml,./custom"
```

Tachyon Templates are deliberately minimal: one request per template,
matchers limited to `status` / `word` / `regex`, no DSL, no payload
fuzzing. Template traffic reuses the scanner's HTTP client, so auth,
retries, and rate limits are applied the same as for built-in checks.

### Template schema

```yaml
templates:
  - id: T-EXAMPLE
    name: Example template
    severity: MEDIUM
    description: Detects a known response pattern
    remediation: Apply vendor patch
    request:
      method: GET
      path: /
      headers:
        X-Custom: probe
    matchers_condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        part: body
        words: ["vulnerable-marker"]
```

Supported matcher types:

- `status`
- `word` (`body` or `header`)
- `regex` (`body` or `header`)

A single-file template may either wrap one spec under `template:` or
write the fields (`id`, `name`, `request`, `matchers`, ...) at the top
level. Paths are resolved against the scan target.

## Exploit-DB Enrichment

`searchsploit` enrichment is enabled by default.

Disable when needed:

```bash
./tachyon --target https://app.example.com --no-searchsploit
```

Setup helper:

```bash
chmod +x scripts/setup-searchsploit.sh
./scripts/setup-searchsploit.sh
```

Reference: [Exploit Database](https://www.exploit-db.com/)

## Authenticated Scanning Playbook

Real-world targets are often behind login/session controls. Use global auth options:

- `--cookie` for session cookie injection
- `--cookie-file` for Netscape/curl cookie-jar imports
- `--bearer-token` for API auth
- `--auth-header` for custom auth headers
- `--auth-profile` for reusable auth presets (`api`, `browser-session`, or file path)
- `--auth-required` to fail fast when auth is missing/misconfigured

### DVWA session example

```bash
./tachyon --target http://127.0.0.1:8080/index.php -A \
  --cookie "PHPSESSID=your_session; security=low"
```

### JWT API example

```bash
./tachyon --target https://api.example.com -A \
  --bearer-token "YOUR_TOKEN" \
  --auth-header "Accept: application/json"
```

### Cookie file example

```bash
./tachyon --target https://app.example.com \
  --cookie-file ./cookies.txt \
  --auth-required
```

### Troubleshooting

- If findings drop to zero suddenly, refresh session and update cookie/token.
- Confirm auth actually unlocks attack surface (compare endpoint count with/without auth).
- For CSRF/login workflows, capture post-login session cookies from browser devtools.
- Keep secrets out of shell history when possible (use env vars or files).

## Operator Workflow

1. Run bounded recon with verbose logging.
2. Rerun with tuned scope/budgets and optional Tachyon Templates.
3. Export HTML/SARIF evidence.
4. Validate high-impact findings manually.
5. Retest after remediation with same run profile for comparability.

## Release Readiness Checklist

Before production use or release packaging:

1. `go test ./...`
2. `go vet ./...`
3. `go build ./...`
4. `./tachyon --help` (verify flags/examples)
5. smoke scan on authorized test targets with conservative limits

CI release gate is included in `.github/workflows/ci.yml` and enforces:

- formatting check (`gofmt`)
- static analysis (`go vet ./...`)
- full test suite (`go test ./...`)
- binary build (`go build -o tachyon .`)
- benchmark harness smoke run on a local HTTP fixture

## Focused Benchmark Harness

Use the built-in harness to score scanner readiness against known targets.

Example:

```bash
python scripts/benchmark-harness.py \
  --target http://localhost:3000 \
  --profiles safe,normal,aggressive \
  --expect-ids X-001,S-001,G-001 \
  --min-findings 3 \
  --build
```

Config-file mode (multi-target suite):

```bash
python scripts/benchmark-harness.py \
  --config scripts/benchmark-config.example.json \
  --build
```

Authenticated benchmark runs (real-world style):

```bash
python scripts/benchmark-harness.py \
  --target http://127.0.0.1:8080/index.php \
  --profiles aggressive \
  --cookie "PHPSESSID=your_session; security=low" \
  --header "User-Agent: Tachyon-Benchmark"
```

What it does:

- runs a profile matrix and captures runtime per profile
- checks expected IDs are detected (`--expect-ids`)
- checks forbidden IDs are absent (`--forbid-ids`)
- enforces minimum findings / max runtime budgets
- writes per-profile JSON artifacts under `reports/benchmark/`
- supports multi-case suites via `--config`
- supports authenticated scans via `--header` and `--cookie`

Exit behavior:

- exit `0`: all profile score checks passed
- exit `1`: one or more profile checks failed

Config format:

- `defaults` (optional): shared fields (`profiles`, `expect_ids`, `forbid_ids`, `min_findings`, `max_seconds`)
- `cases` (required): list of benchmark cases
- each case: `name`, `target`, plus any scoring fields overriding defaults
- auth fields supported in defaults/cases: `headers` (comma-separated), `cookie`

## Safety and Authorization

- Scan only assets you are explicitly authorized to test.
- Coordinate high-throughput scans with system owners.
- Start conservative on unknown environments.

