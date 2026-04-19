# Tachyon Installation and Quick Start

For architecture, tuning, and advanced workflows, see `docs/ADVANCED.md`.
For legacy option compatibility mapping, see `docs/COMPATIBILITY.md`.

## Requirements

- Go 1.22+
- Git
- Linux/macOS/WSL2 shell environment

## 1) Clone the repository

```bash
git clone https://github.com/yourusername/tachyon.git
cd tachyon
```

## 2) Install dependencies

```bash
go mod tidy
```

## 3) Build

```bash
go build -o tachyon .
```

## 4) Run a scan

```bash
./tachyon --target https://example.com --threads 50 --output text --verbose
```

## Wrapper script (install/build/run)

Use the wrapper when you want one command for dependency checks, build, and execution:

```bash
chmod +x scripts/run-tachyon.sh
./scripts/run-tachyon.sh --target https://example.com --verbose
```

Optional wrapper flags:

- `--setup-searchsploit`: installs `searchsploit` helper prerequisites
- `--no-build`: runs existing binary without rebuilding

## Exploit-DB enrichment (`searchsploit`, enabled by default)

Install helper:

```bash
chmod +x scripts/setup-searchsploit.sh
./scripts/setup-searchsploit.sh
```

Run with default enrichment:

```bash
./tachyon --target https://example.com --output html > report.html
```

Disable for a single run:

```bash
./tachyon --target https://example.com --no-searchsploit
```

## Common command patterns

Generate JSON:

```bash
./tachyon --target https://example.com --output json > findings.json
```

Generate SARIF:

```bash
./tachyon --target https://example.com --output sarif > findings.sarif
```

Generate HTML report:

```bash
./tachyon --target https://example.com --output html > report.html
```

Load YAML signatures/templates:

```bash
./tachyon --target https://example.com --signatures "./signatures/*.yaml"
```

Load external discovery corpus (plain wordlist or Nikto-style DB lines):

```bash
./tachyon --target https://example.com --discovery-db "./wordlists/common.txt,./db_tests"
```

Authenticated scan (session cookie):

```bash
./tachyon --target http://127.0.0.1:8080/index.php -A \
  --cookie "PHPSESSID=your_session; security=low" \
  --output json > dvwa-auth-scan.json
```

Authenticated scan (Bearer token):

```bash
./tachyon --target https://api.example.com -A \
  --bearer-token "YOUR_JWT_OR_API_TOKEN" \
  --auth-header "Accept: application/json"
```

## CLI reference

Use built-in help for full, current flags and examples:

```bash
./tachyon -h
```

## Operational notes

- Scan only systems you are explicitly authorized to test.
- For production systems, start with conservative values for `--rps`, `--threads`, and `--max-requests`.
- Tachyon writes results to stdout by default; `--output` can be a format token or output path.
- Use `go test ./...` and `go vet ./...` before packaging releases.