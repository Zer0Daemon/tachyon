# Legacy Option Compatibility Reference

This document describes Tachyon support for legacy scanner-style CLI options.

## Compatibility Goal

- Keep Tachyon-native flags primary.
- Accept legacy aliases where practical.
- Normalize all inputs into one runtime configuration model.

## Option Mapping

| Legacy option | Tachyon behavior |
| --- | --- |
| `-host`, `-url` | Alias for `--target` |
| `-maxtime` | Mapped to scan timeout budget |
| `-timeout` | Request/scan timeout input |
| `-Format` | Mapped to output format (`txt,csv,json,xml,htm,sql,sqld`) |
| `-output` | Output file path or format token |
| `-Add-header` | Additional request headers |
| `-useragent` | Override default user-agent |
| `-followredirects` | Enable redirect following |
| `-useproxy` | Proxy URL |
| `-nocookies` | Disable cookie jar |
| `-ipv4`, `-ipv6` | Force address family preference |
| `-ssl`, `-nossl` | SSL scheme normalization controls |
| `-vhost` | Host header override |
| `-Plugins` | Built-in/plugin selection |
| `-list-plugins` | Print check/plugin list and exit |
| `-Tuning` | Coarse check tuning controls |
| `-Cgidirs` | Additional CGI seed targets |
| `-mutate`, `-mutate-options` | Compatibility seed expansions |
| `-Pause` | Mapped to request pacing (RPS fallback) |
| `-Save` | Default report save path behavior |
| `-Display` | Verbosity-related controls (subset) |
| `-config`, `-Option` | Parsed and retained in runtime config |
| `-Version`, `-Help` | Version/help output |

## Notes on Semantic Differences

- Tachyon keeps a phased engine and evidence model; some legacy options are interpreted at a coarse-grained compatibility level.
- `sql`/`sqld` output tokens map to JSON output in this compatibility layer.
- `-Display` and `-mutate` are implemented as operational hints and seed controls, not one-to-one internal emulation.
- Unsupported niche semantics are ignored safely instead of failing scans.

## Example Commands

Legacy-style invocation:

```bash
./tachyon -host https://example.com -Format htm -output report.html -followredirects -Plugins ALL -Tuning 39
```

Equivalent Tachyon-native invocation:

```bash
./tachyon --target https://example.com --output html > report.html
```

