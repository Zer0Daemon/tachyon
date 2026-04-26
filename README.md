<div align="center">

# Tachyon

**A modern, fast, and modular web vulnerability scanner.**

[![Made with Go](https://img.shields.io/badge/made%20with-Go-00ADD8?logo=go)](https://golang.org)
[![Go Version](https://img.shields.io/badge/go-1.22%2B-00ADD8?logo=go)](https://golang.org)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-00ADD8?logo=gnu)](LICENSE)

</div>

Tachyon is a high-performance web vulnerability scanner written in Go. It combines passive recon, an active vulnerability engine, attack-chain correlation, a YAML template system, and a built-in web dashboard — usable from the CLI for automation, or from the browser for hands-on assessment.

It is designed for **authorized security testing**: bug bounty research, internal security teams, and pentest engagements where you have explicit permission to scan the target.

---

## Highlights

- **20+ built-in checks** — SQLi, XSS, SSRF, SSTI, command injection, path traversal, open redirect, JWT, CORS, cookie flags, security headers, backup file exposure, git exposure, and more
- **Four scan profiles** — `stealth` (passive only), `polite` (conservative active), `normal` (balanced default), `aggressive` (full coverage including blind/time-based checks)
- **Attack chaining** — correlates findings into multi-step exploit chains (e.g. *SSRF + cloud metadata*, *git exposure + injection*)
- **Browser-verified XSS** — optional headless-Chrome verifier confirms reflected XSS by observing real JavaScript execution, eliminating the body-grep false-positives common to other scanners
- **Out-of-band detection** — pluggable OOB callbacks for blind vulnerabilities (Interactsh, Burp Collaborator, or self-hosted)
- **Custom YAML templates** — minimal one-request schema with status / word / regex matchers
- **Authentication** — bearer tokens, cookies, custom headers, reusable auth profiles, and form-based auto-login (CSRF-aware, session-preserving)
- **Web dashboard** — preset-driven scan launcher, live progress, severity-coloured history, and rich per-finding reports
- **Multiple report formats** — text, JSON, XML, CSV, SARIF, HTML, and client-ready Pentest Markdown / HTML
- **Polite by default** — adaptive per-host rate limiting, retry-aware (RFC 7231 `Retry-After`), and a strict scope engine

---

## Install

### From source

```bash
git clone https://github.com/Zer0Daemon/tachyon.git
cd tachyon
go build -o tachyon .
```

Requires **Go 1.22+**. The resulting `tachyon` binary is a single static executable.

### Optional: Searchsploit enrichment

Tachyon can enrich version-based findings with public exploit references via [`searchsploit`](https://www.exploit-db.com/searchsploit). If installed and on your `PATH`, it is used automatically; otherwise it is silently skipped.

```bash
./scripts/setup-searchsploit.sh    # convenience installer
```

See [`docs/INSTALL.md`](docs/INSTALL.md) for platform-specific notes.

---

## Quick start

```bash
# Balanced scan with text output
./tachyon --target https://example.com

# Passive recon only (safe for production)
./tachyon --target https://example.com -X

# Full scan, save a client-ready Markdown report
./tachyon --target https://example.com -A --output pentest-md > report.md

# Launch the browser dashboard
./tachyon --web
```

---

## Web dashboard

Tachyon ships with a built-in web UI for teams and analysts who prefer a browser over the CLI.

```bash
# Localhost only (default — safest)
./tachyon --web --bind 127.0.0.1 --port 8080

# Disable auth on localhost only (dev convenience)
./tachyon --web --web-no-auth

# Team-shared with a token
./tachyon --web --bind 0.0.0.0 --port 8080 --web-token "your-secret-token"
```

Open `http://localhost:8080`. Authenticate by passing the token as either:

- HTTP header: `X-Tachyon-Token: <token>`, or
- query string: `?token=<token>`

The dashboard provides:

- **Preset launcher** — *Quick*, *Standard*, *Deep Pentest*, and *Authenticated App* presets that pre-configure sane defaults; an *Advanced options* panel exposes every CLI flag
- **Live overview** — KPIs, severity distribution, and recent scan history with per-row severity bars
- **Detail view** — per-finding cards with severity + category pills (`HIGH · SQLI`), filter chips, full-text search, CVSS scoring, copy-pasteable PoCs, evidence, and reference links
- **Bundled file pickers** — wordlists, templates, scopes, and auth profiles auto-populate from the project tree

> **SSRF guard:** the web UI blocks loopback and RFC 1918 targets by default. Pass `--allow-private` to scan internal hosts (only do this on networks you control).

---

## Scan profiles

| Profile | Flag | Threads | RPS | Requests | Timeout | Checks |
|---|---|---|---|---|---|---|
| Stealth | `-X` | 5 | 2 | 500 | 5m | Passive recon only |
| Polite | `-P` | 15 | 8 | 2 000 | 5m | All except time-based |
| Normal | `-N` | 50 | 30 | 10 000 | 10m | Full active (default) |
| Aggressive | `-A` | 150 | 100 | 100 000 | 15m | Adds blind / time-based |

Each profile sets its own defaults; override any of them with `--threads`, `--rps`, `--max-requests`, `--timeout`, etc.

---

## Detection coverage

### Recon and discovery

| ID | Check |
|---|---|
| `W-001` | WAF detection and vendor fingerprinting |
| `H-001` | Security header analysis |
| `K-001` | Cookie flag review (HttpOnly / Secure / SameSite) |
| `CR-001` | CORS misconfiguration |
| `J-001` | JWT weaknesses (`alg:none`, weak secrets) |
| `G-001` | Git repository exposure |
| `D-001` | Path discovery (wordlist-driven, recursive) |
| `C-001` | Crawl seed extraction |
| `C-003` | Email harvesting (regex, opt-in) |
| `C-004` | JavaScript endpoint and parameter mining |

### Active vulnerability checks

| ID | Check |
|---|---|
| `S-001` | SQL injection (error-based + differential) |
| `S-002` | Blind SQL injection (time-based, aggressive only) |
| `S-003` | Server-Side Request Forgery |
| `SS-001` | SSRF — cloud metadata variants (AWS / GCP / Azure) |
| `X-001` | Reflected / DOM XSS (browser-verified) |
| `X-010` | Reflected input in JSON responses |
| `T-001` | Path traversal / LFI |
| `R-001` | Open redirect |
| `I-001` | Server-side template injection |
| `C-002` | OS command injection (time-based, aggressive only) |
| `M-001` | HTTP method tampering (`TRACE` / `PUT` / `DELETE`) |
| `B-001` | Backup file exposure (`.bak` / `.old` / `.swp`) |

### Post-scan correlation

| ID | Check |
|---|---|
| `E-001` | Searchsploit enrichment of version findings |
| `OOB-001` | Out-of-band callback correlation |
| `CH-001`–`CH-006` | Multi-step attack chains |

Run `./tachyon --list-plugins` for the full list including any custom YAML templates.

---

## Output formats

| Format | Use case |
|---|---|
| `text` | Terminal output (default) |
| `json` | Automation, SIEM ingest |
| `xml`, `csv` | Legacy interoperability |
| `sarif` | GitHub Code Scanning, VS Code |
| `html` | In-browser analyst dashboard |
| `pentest-md` | Client-ready Markdown report |
| `pentest-html` | Print-ready HTML (export as PDF) |

```bash
# Stream to terminal
./tachyon --target https://example.com --output json

# Save to a file (with live terminal output too)
./tachyon --target https://example.com --output-format sarif --output-file scan.sarif
```

Pentest reports include an executive summary, severity breakdown, per-finding sections (description, impact, reproduction, evidence, remediation), CVSS scoring, and reference links (CWE / OWASP / vendor advisories).

---

## Authentication

```bash
# Bearer token
./tachyon --target https://api.example.com --bearer-token "eyJhbGciOi..."

# Session cookie
./tachyon --target https://example.com --cookie "session=abc; csrf=xyz"

# Cookie file (Netscape / curl format)
./tachyon --target https://example.com --cookie-file cookies.txt

# Arbitrary headers
./tachyon --target https://api.example.com \
  --auth-header "X-API-Key: secret" \
  --auth-header "X-Tenant-ID: corp"

# Reusable YAML profile
./tachyon --target https://example.com --auth-profile ./auth-profiles/example.yaml
```

### Form-based auto-login

Tachyon can perform a CSRF-aware login and re-authenticate when sessions expire:

```bash
./tachyon --target https://example.com \
  --login-url https://example.com/login \
  --login-user admin \
  --login-pass secret123
```

Before each login `POST`, Tachyon fetches the login page once, harvests `<input type="hidden">` values, and merges them into the body. Cookies set during the `GET` are preserved so server-side session ↔ token bindings carry over. Override field names with `--login-user-field`, `--login-pass-field`, `--login-csrf-field`; force-disable CSRF detection for token-only APIs with `--login-csrf=false`.

---

## Out-of-band (OOB) detection

OOB checks catch blind vulnerabilities that produce no visible response by injecting unique callback URLs and watching for interactions on an external listener.

```bash
./tachyon --target https://example.com \
  --oob \
  --oob-domain your.interactsh.server \
  --oob-grace 20s
```

Tachyon does not bundle an OOB backend — supply your own (Interactsh, Burp Collaborator, a self-hosted DNS server, etc.). Late callbacks are correlated within `--oob-grace` after scan completion.

---

## Custom YAML templates

Tachyon's template format is deliberately small — one request, a handful of matchers, no DSL. Templates share the scanner's HTTP client, so authentication, retries, and rate limits apply automatically.

```yaml
id: CVE-2024-12345
name: Example app version disclosure
severity: MEDIUM
request:
  method: GET
  path: /version
matchers_condition: and
matchers:
  - type: status
    status: [200]
  - type: regex
    part: body
    regex:
      - '"version"\s*:\s*"1\.(0|1)\.'
```

**Fields:** `id`, `name`, `severity`, `description`, `remediation`, `request{method, path, headers}`, `matchers`, `matchers_condition`.
**Matchers:** `status`, `word`, `regex`. **Part:** `body` (default) or `header`. **Condition:** `and` or `or` (default `or`).

Load templates with `--templates`:

```bash
./tachyon --target https://example.com --templates ./templates/cve-2024/
./tachyon --target https://example.com --templates "./corp.yaml,./vendor-checks/"
```

See [`docs/usage.html#templates`](docs/usage.html#templates) for the full schema reference and [`templates/examples/`](templates/examples) for runnable samples.

---

## Scope control

Constrain a scan to a list of allowed hosts and paths via a YAML scope file:

```bash
./tachyon --target https://example.com --scope ./examples/scope-example.yaml
```

Out-of-scope requests are dropped before they're issued — useful for pentest engagements where you must stay inside an agreed perimeter.

---

## Documentation

- [`docs/INSTALL.md`](docs/INSTALL.md) — installation details and platform notes
- [`docs/USAGE.md`](docs/USAGE.md) — full CLI reference
- [`docs/usage.html`](docs/usage.html) — browseable HTML reference (templates, matchers, examples)
- [`docs/ADVANCED.md`](docs/ADVANCED.md) — chaining, OOB, scope engine, custom checks
- [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md) — platform and Go version matrix

---

## Development

```bash
# Run the full test suite
go test ./...

# Static analysis
go vet ./...

# Format check
gofmt -l .

# Build
go build -o tachyon .
```

Project layout:

```
.
├── main.go                  # CLI entry
├── scanner.go               # Scan orchestration
├── webserver.go             # Web UI + REST API
├── internal/
│   ├── browser/             # Headless-Chrome XSS verifier
│   ├── chain/               # Attack-chain correlation
│   ├── checks/              # Vulnerability checks (one per ID family)
│   ├── config/              # CLI parsing and profile defaults
│   ├── engine/              # Endpoint discovery and dispatch
│   ├── exploitdb/           # Searchsploit / Exploit-DB integration
│   ├── httpx/               # HTTP client, retry, politeness, login, JWT
│   ├── jsmine/              # JS endpoint and parameter mining
│   ├── mutate/              # Parameter mutation
│   ├── oob/                 # Out-of-band callback providers
│   ├── report/              # Output renderers (text, JSON, SARIF, pentest)
│   └── scope/               # Scope evaluation
├── types/                   # Shared finding / request / evidence types
├── templates/examples/      # Sample YAML templates
├── auth-profiles/           # Reusable auth profile YAMLs
├── examples/                # Sample scope files
├── wordlist/                # Bundled discovery wordlists
└── testserver/              # Intentionally vulnerable local target for testing
```

---

## Contributing

Contributions are welcome. Please:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/your-feature`)
3. Add tests for new behaviour
4. Run `go test ./...` and `go vet ./...`
5. Open a pull request

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for details.

---

## Disclaimer

Tachyon is a security testing tool. **Only scan systems you are explicitly authorized to test.** Unauthorized scanning is illegal in most jurisdictions and may result in civil or criminal liability. The authors accept no responsibility for misuse.

Read [`DISCLAIMER.md`](DISCLAIMER.md) before use.

---

## License

Tachyon is released under the [GNU General Public License v3.0](LICENSE).
