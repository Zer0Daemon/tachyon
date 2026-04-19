# Nuclei Template Compatibility

Tachyon's template engine accepts a subset of
[nuclei-templates](https://github.com/projectdiscovery/nuclei-templates).
This document records exactly what works, what doesn't, and why.

Run `scripts/nuclei-compat-report.py /path/to/nuclei-templates` to
get a pass/fail report for the latest version of that repository.

## TL;DR

- **Works**: all `http` requests with `status`, `word`, `regex`,
  `binary`, `dsl` matchers using `and`/`or` conditions, negative
  matchers, `part: body|header|all`, `matchers-condition`,
  `case-insensitive`, regex and JSON extractors, simple variables.
- **Doesn't work yet**: `network`, `dns`, `ssl`, `code`, `javascript`,
  `headless`, `file` protocols; `self-contained`, `unsafe`, out-of-band
  (OAST/Interactsh) callbacks; DSL expressions that need parentheses
  or bitwise operators; JSON extractors beyond flat dotted paths.
- **Expected load rate** on the current community repo (`main` branch):
  roughly **60–70% of `http/` templates load and run without error**.
  Most gaps are OAST dependencies.

## Supported protocols

| Protocol | Status |
|----------|--------|
| `http` | ✅ supported (GET/POST/PUT/DELETE + custom headers/body) |
| `raw` http request | ⚠️ partial (parsed as `http` with headers extracted) |
| `network` | ❌ not supported |
| `dns` | ❌ not supported |
| `ssl` | ❌ not supported |
| `code` | ❌ not supported (intentional — executes arbitrary code) |
| `javascript` | ❌ not supported |
| `headless` | ❌ not supported (no Chromium driver in Tachyon) |
| `file` | ❌ not supported |

## Supported matchers

| `type` | Status | Notes |
|--------|--------|-------|
| `status` | ✅ | any of the listed codes |
| `word` | ✅ | `condition: and\|or`, `case-insensitive: true`, `part: body\|header\|all` |
| `regex` | ✅ | same `condition` / `part` support; use Go's `regexp/syntax` (RE2) |
| `binary` | ✅ | hex patterns; matches raw bytes against the selected part |
| `dsl` | ✅ | restricted expression language, see below |
| `size` | ❌ | use `dsl: "len(body) == N"` instead |
| `xpath` | ❌ | planned |

### Negative matchers

`negative: true` on any matcher inverts its result. Supported.

### Matcher conditions

`matchers-condition: and|or` at the request level is honoured. Individual
matchers can also use `condition: and|or` to join multiple patterns within
the same matcher.

## Supported `part:` values

| Value | Status |
|-------|--------|
| `body` | ✅ (default) |
| `header` | ✅ |
| `all` | ✅ (pseudo-status-line + headers + body) |
| `response` | ✅ (alias for `all`) |
| `request` | ⚠️ stub — always matches nothing (not retained) |
| `interactsh_protocol` / `interactsh_request` / `interactsh_response` | ❌ |

## DSL support

The following functions and identifiers are available inside
`type: dsl` matchers and extractors:

**Identifiers**: `status_code`, `body`, `header`, `content_length`,
`true`, `false`.

**Functions**: `len(s)`, `contains(hay, needle)`, `regex(pattern, hay)`,
`lower(s)`, `upper(s)`, `startswith(hay, prefix)`, `endswith(hay, suffix)`.

**Operators**: `==`, `!=`, `>`, `>=`, `<`, `<=`, `&&`, `||`.

**Limitations**:
- No parentheses for precedence grouping (only for function calls).
- No bitwise or arithmetic operators.
- No unary `!` (use `== false` or invert with `negative: true`).
- Template variables (`{{variable}}`) are interpolated BEFORE the DSL
  evaluator runs, so variable references work.

**Examples that work**:
```yaml
- type: dsl
  dsl:
    - 'status_code == 200 && contains(body, "admin")'
    - 'len(body) > 1024'
    - 'regex("(?i)powered by wordpress", body)'
```

**Examples that do NOT work**:
```yaml
- type: dsl
  dsl:
    - '(status_code >= 200 && status_code < 300) || status_code == 302'   # parens
    - '!contains(body, "error")'                                           # unary !
    - 'status_code * 2 == 400'                                             # arithmetic
```

Rewrite the second case with `negative: true`; rewrite the first as
two separate `||`-joined clauses.

## Supported extractors

| `type` | Status | Notes |
|--------|--------|-------|
| `regex` | ✅ | `group:` supported |
| `kval` | ✅ | header name lookup (case-insensitive) |
| `json` | ⚠️ partial | flat dotted paths like `data.token`; no `[*]` or filters |
| `xpath` | ❌ | planned |
| `dsl` | ✅ | returns string result |

Extracted values become template variables for subsequent requests.

## Request features

| Feature | Status |
|---------|--------|
| `method` + `path` | ✅ |
| `headers` | ✅ |
| `body` with arbitrary content-type | ✅ |
| `attack: batteringram \| pitchfork \| clusterbomb` | ✅ |
| `payloads` block | ✅ |
| Multi-step request chains | ✅ |
| `stop-at-first-match` | ✅ (default for single-step) |
| `cookie-reuse` | ✅ (httpx jar handles it per-scan) |
| `redirects` / `max-redirects` | ⚠️ honours global `--follow-redirects`, not per-request |
| `unsafe` raw sockets | ❌ |
| `pipeline` | ❌ |
| `race` | ❌ |

## Info block

| Field | Status |
|-------|--------|
| `name`, `description`, `severity`, `remediation` | ✅ |
| `author`, `tags`, `reference` | ✅ |
| `classification.cve-id`, `cvss-score` | ✅ (flat `cve-id` / `cvss-score`) |
| `metadata.*` | ✅ (preserved, not semantically interpreted) |

## Known gotchas

1. **No Interactsh**. Any template that relies on out-of-band DNS or
   HTTP callbacks to confirm a vulnerability will load but not fire.
   Tachyon has no OAST listener. This affects blind SSRF, blind XXE,
   and most log4shell templates.

2. **Regex engine is RE2, not PCRE**. Some nuclei templates use
   lookarounds (`(?=...)`, `(?!...)`). Those templates fail to
   compile in Tachyon. The harness script flags this explicitly.

3. **`workflows/` folder is not supported.** Workflows orchestrate
   multiple templates; Tachyon runs individual templates and lets
   the scan engine compose results.

4. **Templates that assume a live backend** (e.g. ones that POST
   credentials to `admin/login.php` and expect a specific response
   cookie) run but will return false negatives on targets where
   that path doesn't exist. This is per-design — not a compat bug.

## Roadmap

Prioritised by community-template coverage impact:

1. **OAST listener** — unlocks ~15% of failing templates.
2. **Parenthesised DSL** — unlocks ~5%.
3. **xpath matcher/extractor** — niche, <1%.
4. **Network protocol** — TCP probes for service banners.
5. **Headless mode** — DOM-based templates.

Contributions welcome; see `CONTRIBUTING.md`.
