package report

// summary.go
//
// Human-readable narrative summaries for findings. The output is laid
// out like a pentest report: three short labelled sections that an
// operator can read top-to-bottom without parsing scanner jargon.
//
//   Summary — what the scanner saw (vuln class, parameter, signal type)
//   Impact  — what the bug means for the application
//   Fix     — concrete remediation guidance
//
// This file does NOT change detection logic. It only renders existing
// Finding fields (VulnerabilityID, Request.InjectedParam, Verification,
// Evidence) into prose.

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/Zer0Daemon/tachyon/types"
)

// SummarySections is the structured form of BuildSummary, exposed for
// renderers (HTML) that want to surface each section as its own block.
type SummarySections struct {
	Summary string
	Impact  string
	Fix     string
}

// BuildSummary returns the three-section narrative as a single plain
// text block, formatted with "Summary:" / "Impact:" / "Fix:" headers.
// Suitable for terminal and Markdown reports.
func BuildSummary(f types.Finding) string {
	s := BuildSummarySections(f)
	var b strings.Builder
	if s.Summary != "" {
		b.WriteString("Summary: ")
		b.WriteString(s.Summary)
	}
	if s.Impact != "" {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString("Impact: ")
		b.WriteString(s.Impact)
	}
	if s.Fix != "" {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString("Fix: ")
		b.WriteString(s.Fix)
	}
	return b.String()
}

// BuildSummarySections returns the three narrative sections as
// separate strings so HTML renderers can format each block.
func BuildSummarySections(f types.Finding) SummarySections {
	id := strings.ToUpper(strings.TrimSpace(f.VulnerabilityID))

	param := summaryParam(f)
	signal := summarySignal(f)
	ctx := summaryContext(f)
	loc := summaryLocation(f)

	switch id {
	case "S-001":
		return summarySQLi(loc, param, signal)
	case "S-002":
		return summaryBlindSQLi(loc, param, signal)
	case "S-003":
		return summarySSRF(loc, param, signal)
	case "SS-001":
		return summarySSRFMetadata(loc, param, signal)
	case "X-001":
		return summaryXSS(loc, param, ctx, signal)
	case "X-010":
		return summaryDOMXSS(loc, param)
	case "T-001":
		return summaryTraversal(loc, param, signal)
	case "C-002":
		return summaryCmdInjection(loc, param, signal)
	case "I-001":
		return summarySSTI(loc, param, signal)
	case "R-001":
		return summaryOpenRedirect(loc, param)
	case "G-001":
		return summaryGitExposure(loc)
	case "B-001":
		return summaryBackupFile(loc)
	case "H-001":
		return summarySecurityHeaders(loc, signal)
	case "K-001":
		return summaryCookieFlags(loc, signal)
	case "CR-001":
		return summaryCORS(loc, signal)
	case "M-001":
		return summaryMethodTamper(loc, signal)
	case "J-001":
		return summaryJWT(loc, signal)
	case "W-001":
		return summaryWAF(loc)
	case "E-001":
		return summaryExploitMatch(loc, signal)
	case "D-001":
		return summaryDiscovery(f, loc)
	case "C-001":
		return summaryCrawl(loc)
	case "C-003":
		return summaryEmailHarvest(loc)
	}

	return summaryGeneric(f, id, loc, param, signal, ctx)
}

// ---------------------------------------------------------------------------
// Per-vulnerability summary builders
// ---------------------------------------------------------------------------

func summarySQLi(loc, param, signal string) SummarySections {
	via := signalPhrase(signal,
		"error-signature", "database error messages reflected in the response",
		"boolean", "boolean differential responses",
		"time-based", "time-based delay (the database executed an injected SLEEP)",
		"union", "UNION-based data extraction",
	)
	if via == "" {
		via = "an SQL-injection signal"
	}
	return SummarySections{
		Summary: fmt.Sprintf(
			"SQL injection at %s. The %s parameter is interpolated into a database query without parameterisation. Confirmed via %s.",
			loc, paramOrThe(param, "vulnerable"), via),
		Impact: "An attacker can read or modify arbitrary database content (user records, credentials, PII), bypass authentication, and on permissive database accounts may pivot to remote code execution via stored procedures or UDF loading.",
		Fix:    fmt.Sprintf("Replace string concatenation with parameterised queries / prepared statements for the %s parameter. Apply allow-list validation on the input and run the database under a least-privileged account.", paramOrThe(param, "affected")),
	}
}

func summaryBlindSQLi(loc, param, signal string) SummarySections {
	via := signalPhrase(signal,
		"time-based", "a time-based payload (response delay tracked the injected SLEEP)",
		"boolean", "boolean-differential responses (true vs. false branch produced distinct outputs)",
	)
	if via == "" {
		via = "an inferential SQL-injection signal"
	}
	return SummarySections{
		Summary: fmt.Sprintf(
			"Blind SQL injection at %s. The %s parameter feeds a query whose execution is observable only through side-channels. Confirmed via %s.",
			loc, paramOrThe(param, "injected"), via),
		Impact: "Even without a visible error, an attacker can extract the database byte-by-byte, escalate privileges, and tamper with stored data. Blind SQLi is exploitable end-to-end with public tooling (sqlmap).",
		Fix:    fmt.Sprintf("Use parameterised queries for the %s parameter. Reject unexpected input characters at the application layer and ensure the database account cannot run arbitrary SQL beyond what the feature requires.", paramOrThe(param, "affected")),
	}
}

func summarySSRF(loc, param, signal string) SummarySections {
	channel := "outbound HTTP request to attacker-controlled host"
	switch {
	case strings.Contains(signal, "blind"), strings.Contains(signal, "oob"), strings.Contains(signal, "out-of-band"):
		channel = "blind out-of-band callback (the server reached the canary host)"
	case strings.Contains(signal, "metadata"):
		channel = "fetch of cloud metadata / loopback-restricted target"
	case strings.Contains(signal, "connect-error"), strings.Contains(signal, "matched_fragment"):
		channel = "connect-error echo from the backend fetch"
	}
	return SummarySections{
		Summary: fmt.Sprintf(
			"Server-side request forgery at %s. The %s parameter is fetched server-side without restriction, demonstrated by a %s.",
			loc, paramOrThe(param, "URL"), channel),
		Impact: "An attacker can reach internal services that were never meant to be exposed: cloud-metadata endpoints (IAM credential theft on AWS/GCP/Azure), internal admin panels, databases listening on localhost, and other RFC1918 infrastructure. Pairs with metadata-endpoint reads to escalate to credential exfiltration.",
		Fix:    fmt.Sprintf("Validate the %s parameter against an allow-list of permitted hosts/protocols. Block requests to RFC1918, link-local, and metadata IPs (169.254.169.254, fd00::/8 etc.) AFTER DNS resolution. Disable HTTP redirects on the server-side fetcher.", paramOrThe(param, "URL")),
	}
}

func summarySSRFMetadata(loc, param, signal string) SummarySections {
	provider := strings.TrimPrefix(signal, "metadata:")
	if provider == "" || provider == "metadata" {
		provider = "a cloud provider"
	}
	return SummarySections{
		Summary: fmt.Sprintf(
			"Cloud-metadata SSRF at %s. The %s parameter forwards requests to %s metadata endpoints, which returned identifying fields (instance role, IAM credentials).",
			loc, paramOrThe(param, "URL"), provider),
		Impact: "Metadata responses typically include short-lived IAM credentials. With those, an attacker can call cloud APIs as the host instance — read S3 buckets, list IAM users, escalate to other services that trust the role.",
		Fix:    fmt.Sprintf("Restrict %s to an allow-list of public hostnames. On AWS, enforce IMDSv2 (session-token required) so SSRF cannot reach metadata via simple GET. Block 169.254.169.254 / fd00:ec2::254 at the egress proxy.", paramOrThe(param, "the URL parameter")),
	}
}

func summaryXSS(loc, param, ctx, signal string) SummarySections {
	kind := "Reflected XSS"
	if strings.HasPrefix(signal, "stored") {
		kind = "Stored XSS"
	} else if strings.HasPrefix(signal, "dom") {
		kind = "DOM-based XSS"
	}
	contextLine := xssContextDescription(ctx)
	return SummarySections{
		Summary: fmt.Sprintf(
			"%s at %s. The %s parameter is reflected into the response %s, allowing an attacker-supplied payload to execute as part of the page.",
			kind, loc, paramOrThe(param, "input"), contextLine),
		Impact: "An attacker who can lure a user to a crafted URL (or get their content stored, for stored XSS) executes JavaScript in the victim's session. That means session hijacking, CSRF-token theft, account takeover, and malware delivery — all under the application's origin.",
		Fix:    fmt.Sprintf("Output-encode the %s parameter using context-appropriate escaping (HTML-entity encoding for body, attribute encoding for attribute values, JS-string encoding for script blocks). Add a strict Content-Security-Policy that blocks inline scripts.", paramOrThe(param, "vulnerable")),
	}
}

func summaryDOMXSS(loc, param string) SummarySections {
	return SummarySections{
		Summary: fmt.Sprintf(
			"DOM-based XSS at %s. The %s value is read by client-side JavaScript and written into the DOM via a sink (innerHTML, document.write, eval) without sanitisation.",
			loc, paramOrThe(param, "URL fragment / parameter")),
		Impact: "Like reflected XSS but more evasive — the payload never appears in the server response, so WAFs and server-side filters cannot see it. An attacker who controls the source (URL, postMessage, location.hash) achieves script execution in the victim's browser.",
		Fix:    "Avoid passing untrusted input into dangerous sinks. Use textContent / setAttribute over innerHTML / document.write. Where dynamic HTML is unavoidable, use a sanitiser library (DOMPurify) and a strict CSP that disallows 'unsafe-inline' / 'unsafe-eval'.",
	}
}

func summaryTraversal(loc, param, signal string) SummarySections {
	via := "a known-file fingerprint in the response"
	if strings.Contains(signal, "fingerprint") {
		via = "a fingerprint match against a sensitive system file"
	}
	return SummarySections{
		Summary: fmt.Sprintf(
			"Path traversal at %s. The %s parameter is concatenated into a filesystem path without canonicalisation, demonstrated by %s.",
			loc, paramOrThe(param, "file"), via),
		Impact: "An attacker can read any file the web-server process can read: /etc/passwd, configuration with database credentials, application source, .env, private keys. On write-capable endpoints this becomes RCE via uploads to executable paths.",
		Fix:    fmt.Sprintf("Resolve the %s parameter against a whitelist of safe basenames, or canonicalise the joined path and verify it stays under the intended directory (filepath.Rel followed by a prefix check). Reject input containing '..' or NUL bytes outright.", paramOrThe(param, "filename")),
	}
}

func summaryCmdInjection(loc, param, signal string) SummarySections {
	via := signalPhrase(signal,
		"time-based", "time-based delay (the OS executed sleep)",
		"oob", "out-of-band callback (the host reached the canary)",
		"reflected", "reflected output of an injected command",
	)
	if via == "" {
		via = "an OS-command injection signal"
	}
	return SummarySections{
		Summary: fmt.Sprintf(
			"OS command injection at %s. The %s parameter is passed to a shell without escaping, confirmed by %s.",
			loc, paramOrThe(param, "input"), via),
		Impact: "Direct remote code execution under the web-server account: read/modify any file, install persistence, pivot into the internal network, exfiltrate data. The most severe class of bug a web app can have.",
		Fix:    "Do not pass user input to a shell. Replace shell-out calls with library functions (e.g. os/exec with a fixed argv, no shell=True). If a shell is unavoidable, run the input through a strict allow-list and quote the value with shellescape.",
	}
}

func summarySSTI(loc, param, signal string) SummarySections {
	via := "a template-engine evaluation marker (e.g. {{7*7}} returning 49)"
	if strings.Contains(signal, "engine") {
		via = "engine-specific arithmetic that the template parser evaluated server-side"
	}
	return SummarySections{
		Summary: fmt.Sprintf(
			"Server-side template injection at %s. The %s parameter is rendered as a template expression rather than literal text, demonstrated by %s.",
			loc, paramOrThe(param, "input"), via),
		Impact: "Most template engines (Jinja2, Twig, Velocity, Freemarker) expose enough of the runtime that SSTI escalates to remote code execution. Even sandboxed engines often leak server-side data, environment variables, and internal HTTP services.",
		Fix:    "Never render user input as a template. Pass user data as VARIABLES into a precompiled template, never as the template body itself. Where dynamic templates are required, use a sandboxed engine and disable access to filesystem, process, and class loaders.",
	}
}

func summaryOpenRedirect(loc, param string) SummarySections {
	return SummarySections{
		Summary: fmt.Sprintf(
			"Open redirect at %s. The %s parameter controls a Location header / client-side redirect to an arbitrary external host.",
			loc, paramOrThe(param, "URL")),
		Impact: "Phishing pivot — attackers send links that look like a trusted host but bounce victims to a credential-harvesting page. Frequently chained with OAuth flows to leak access tokens via the redirect_uri.",
		Fix:    fmt.Sprintf("Validate the %s parameter against an allow-list of permitted destinations. For relative-only redirects, reject URLs that contain a scheme (http:, https:, javascript:) or '//'. Display an interstitial 'leaving site' page when redirecting off-domain.", paramOrThe(param, "redirect")),
	}
}

func summaryGitExposure(loc string) SummarySections {
	return SummarySections{
		Summary: fmt.Sprintf("Exposed Git metadata at %s. The .git directory is being served by the web-server, allowing arbitrary repository contents to be retrieved over HTTP.", loc),
		Impact:  "An attacker can reconstruct the entire source tree (including deleted files) using tools like git-dumper. That typically reveals credentials committed by mistake, internal endpoint maps, business logic, and intellectual property.",
		Fix:     "Block /.git, /.svn, /.hg etc. at the web-server / reverse-proxy level. Deploy from a build artefact rather than checking out the repo into the document root. Audit existing .git history with truffleHog / gitleaks for committed secrets.",
	}
}

func summaryBackupFile(loc string) SummarySections {
	return SummarySections{
		Summary: fmt.Sprintf("Backup or temporary file accessible at %s. Files such as `.bak`, `.old`, `.swp`, or editor save-files are being served by the web-server.", loc),
		Impact:  "Backup files frequently contain prior versions of configuration with hardcoded credentials, API keys, or commented-out logic that has since been patched. They are a common source of low-effort credential leaks.",
		Fix:     "Configure the web-server to deny common backup-file extensions (.bak, .old, .swp, ~). Move database dumps and configuration backups out of the document root entirely.",
	}
}

func summarySecurityHeaders(loc, signal string) SummarySections {
	missing := strings.TrimSpace(signal)
	headers := "security headers"
	if missing != "" {
		headers = missing
	}
	return SummarySections{
		Summary: fmt.Sprintf("Missing or weak %s on responses from %s. The application does not advertise the defensive HTTP headers a modern browser uses to harden the page.", headers, loc),
		Impact:  "Without Content-Security-Policy, X-Content-Type-Options, Strict-Transport-Security, etc., an XSS or MITM that would otherwise be contained becomes immediately exploitable. These headers are defence-in-depth — their absence raises the impact of every other client-side bug.",
		Fix:     "Set Strict-Transport-Security with a long max-age, a strict Content-Security-Policy, X-Content-Type-Options: nosniff, X-Frame-Options: DENY (or frame-ancestors), and Referrer-Policy: strict-origin-when-cross-origin. Configure them at the reverse proxy so every response carries them.",
	}
}

func summaryCookieFlags(loc, signal string) SummarySections {
	flags := strings.TrimSpace(signal)
	if flags == "" {
		flags = "Secure / HttpOnly / SameSite"
	}
	return SummarySections{
		Summary: fmt.Sprintf("Insecure cookie flags at %s. Cookies are set without %s, weakening the session-token protection model.", loc, flags),
		Impact:  "A missing HttpOnly flag exposes the session cookie to JavaScript, so any XSS becomes session theft. Missing Secure leaks the cookie over plaintext HTTP. Missing or Lax SameSite leaves the application open to CSRF on state-changing endpoints.",
		Fix:     "Set Secure, HttpOnly, and SameSite=Lax (or Strict where the UX allows) on every cookie carrying authentication state. For cross-site OAuth flows use SameSite=None; Secure.",
	}
}

func summaryCORS(loc, signal string) SummarySections {
	mode := strings.TrimSpace(signal)
	if mode == "" {
		mode = "permissive cross-origin policy"
	}
	return SummarySections{
		Summary: fmt.Sprintf("Misconfigured CORS at %s — the response advertises %s. The Access-Control-Allow-Origin / Access-Control-Allow-Credentials combination lets attacker-controlled origins read authenticated responses.", loc, mode),
		Impact:  "An attacker hosting JavaScript on any origin can, when a logged-in victim visits, issue cross-origin requests to this endpoint and read the response — extracting CSRF tokens, account data, or whatever the API exposes to the user.",
		Fix:     "Pin Access-Control-Allow-Origin to a specific allow-list of trusted origins. Never combine `Access-Control-Allow-Credentials: true` with a wildcard or reflected Origin. Reject CORS preflights for endpoints that aren't designed for cross-origin use.",
	}
}

func summaryMethodTamper(loc, signal string) SummarySections {
	method := strings.TrimSpace(signal)
	if method == "" {
		method = "an unexpected HTTP method"
	}
	return SummarySections{
		Summary: fmt.Sprintf("HTTP method tampering at %s — the endpoint accepts %s where only the canonical method should be permitted.", loc, method),
		Impact:  "Method confusion frequently bypasses access-control: a check that filters POST may be silently skipped on PUT or PATCH. This pattern has produced authentication bypasses (PUT-creates-user) and read-only-to-write escalations.",
		Fix:     "Whitelist the allowed methods per route at the framework / router layer; respond 405 Method Not Allowed otherwise. Ensure any auth/CSRF middleware runs for every method, not just POST.",
	}
}

func summaryJWT(loc, signal string) SummarySections {
	mode := strings.TrimSpace(signal)
	if mode == "" {
		mode = "a JWT validation weakness"
	}
	return SummarySections{
		Summary: fmt.Sprintf("JWT weakness at %s — the application accepts tokens with %s. Forgeable or replayable tokens break the entire authentication model.", loc, mode),
		Impact:  "Any of these (alg=none, weak HMAC secrets, missing signature verification, kid-confusion) lets an attacker mint a token for any user — typically full authentication bypass and account takeover at admin level.",
		Fix:     "Pin the accepted algorithm at validation time (don't trust the JWT header). Require signature verification, reject `alg: none`. Use long, random HMAC secrets or rotate to RS256/ES256. Validate `iss`, `aud`, and `exp` on every request.",
	}
}

func summaryWAF(loc string) SummarySections {
	return SummarySections{
		Summary: fmt.Sprintf("WAF / protective layer fingerprinted at %s. The scanner identified a recognisable web application firewall via response signatures or headers.", loc),
		Impact:  "Informational. WAFs add defence-in-depth but are not a substitute for fixing underlying bugs — most can be bypassed with novel payload encodings, request smuggling, or origin-direct connections.",
		Fix:     "Treat the WAF as a speedbump, not a fix. Verify the underlying application is hardened, the origin is not reachable directly (split-horizon DNS / mTLS to the WAF), and log/alert on WAF rule hits so you see attacker behaviour.",
	}
}

func summaryExploitMatch(loc, signal string) SummarySections {
	what := strings.TrimSpace(signal)
	if what == "" {
		what = "a published exploit"
	}
	return SummarySections{
		Summary: fmt.Sprintf("Public exploit match at %s. The fingerprinted version of the running software has %s on file in Exploit-DB / NVD.", loc, what),
		Impact:  "Off-the-shelf exploitation: any reasonably skilled attacker can run the public PoC against this host with minimal modification. Time-to-exploitation drops to minutes.",
		Fix:     "Patch the affected software to the vendor-fixed version. Where patching is blocked, apply vendor-recommended mitigations (disable affected features, restrict network access). Subscribe to vendor security advisories so future CVEs surface before they're scanned for.",
	}
}

func summaryDiscovery(f types.Finding, loc string) SummarySections {
	category := ""
	for _, ev := range f.Evidence {
		if v := extractNoteValue(ev.Notes, "category"); v != "" {
			category = v
			break
		}
	}
	switch category {
	case "sensitive-file":
		return SummarySections{
			Summary: fmt.Sprintf("Sensitive file exposed at %s. A file that typically contains secrets (.env, config, credential dump) is reachable without authentication.", loc),
			Impact:  "Direct credential / configuration leak: API keys, database passwords, private keys, and infrastructure topology are commonly committed to these files. Often single-shot path to full compromise.",
			Fix:     "Remove the file from the document root entirely. Configure the web-server to 404 these paths. Audit version control for further committed secrets and rotate any credentials that may have leaked.",
		}
	case "admin-interface":
		return SummarySections{
			Summary: fmt.Sprintf("Administrative interface exposed at %s. A management surface (admin panel, debug console, actuator endpoint) is reachable from the public internet.", loc),
			Impact:  "Admin interfaces are high-value targets — default credentials, weak auth, or a single auth-bypass bug here translates into full application compromise. Many production breaches start with an exposed Spring actuator or default-password admin panel.",
			Fix:     "Restrict admin interfaces to internal networks (VPN / IP allow-list / mTLS). Where public exposure is required, enforce strong auth (MFA), audit-log every action, and rate-limit the login endpoint.",
		}
	}
	return SummarySections{
		Summary: fmt.Sprintf("Path discovery hit at %s. Tachyon's content-discovery pass found a path that responded outside the expected 404 baseline.", loc),
		Impact:  "Information disclosure on its own. The value depends on what the path is — stand-alone discovery hits feed manual review for hidden functionality and forgotten endpoints.",
		Fix:     "Audit the discovered path: if it's intentional, ensure it carries the same auth / security headers as the rest of the app. If it's leftover (staging code, old admin), remove it from production.",
	}
}

func summaryCrawl(loc string) SummarySections {
	return SummarySections{
		Summary: fmt.Sprintf("Endpoint discovered via crawl at %s. The crawler followed links / JS references and reached this URL during attack-surface enumeration.", loc),
		Impact:  "Informational. Crawl results map the application's surface; they are inputs to the active vulnerability checks rather than vulnerabilities themselves.",
		Fix:     "No direct fix required. Use the crawl output as a coverage check — verify each endpoint enforces the auth / authorisation it should.",
	}
}

func summaryEmailHarvest(loc string) SummarySections {
	return SummarySections{
		Summary: fmt.Sprintf("Email addresses harvested from %s. The crawler scraped one or more email addresses from page content or JavaScript bundles.", loc),
		Impact:  "Phishing-target enumeration: scraped employee addresses feed credential-stuffing, business-email-compromise, and targeted phishing. Personal data exposure may also be a privacy / GDPR concern.",
		Fix:     "Move contact addresses behind a contact form rather than mailto:. If addresses must be public, use generic role addresses (security@, support@) instead of named-individual ones.",
	}
}

// summaryGeneric is the fallback used when the vuln ID is not in the
// per-class catalogue. Composes a generic narrative from the available
// fields so the section structure is preserved even for plugin / custom
// findings.
func summaryGeneric(f types.Finding, id, loc, param, signal, ctx string) SummarySections {
	desc := strings.TrimSpace(firstLine(f.Description))
	if desc == "" {
		desc = "a security-relevant condition"
	}
	bits := []string{}
	if param != "" {
		bits = append(bits, "parameter "+param)
	}
	if signal != "" {
		bits = append(bits, "signal "+signal)
	}
	if ctx != "" {
		bits = append(bits, "context "+ctx)
	}
	detail := ""
	if len(bits) > 0 {
		detail = " (" + strings.Join(bits, ", ") + ")"
	}

	summary := fmt.Sprintf("%s detected at %s — %s%s.", id, loc, lowerFirst(desc), detail)

	impact := "Refer to the finding's Impact field and external references for the consequences specific to this check."
	if f.Impact != nil && f.Impact.Summary != "" {
		impact = f.Impact.Summary
	}

	fix := "Review the affected code path and apply the standard remediation for this vulnerability class."
	if r := strings.TrimSpace(f.Remediation); r != "" {
		fix = r
	}

	return SummarySections{
		Summary: summary,
		Impact:  impact,
		Fix:     fix,
	}
}

// ---------------------------------------------------------------------------
// Field extractors
// ---------------------------------------------------------------------------

// summaryParam returns the injected parameter name, or "" if the
// finding has no parameter component (e.g. discovery hits).
func summaryParam(f types.Finding) string {
	if v := strings.TrimSpace(f.Request.InjectedParam); v != "" {
		return v
	}
	for _, ev := range f.Evidence {
		if v := extractNoteValue(ev.Notes, "param"); v != "" {
			return v
		}
	}
	return ""
}

// summarySignal extracts a short label describing how the vulnerability
// was confirmed. Falls back to verification.method when no specific
// signal is recorded in evidence notes.
func summarySignal(f types.Finding) string {
	for _, ev := range f.Evidence {
		notes := strings.ToLower(ev.Notes)
		switch {
		case strings.Contains(notes, "time-based"), strings.Contains(notes, "sleep"), strings.Contains(notes, "pg_sleep"):
			return "time-based"
		case strings.Contains(notes, "boolean"):
			return "boolean"
		case strings.Contains(notes, "union"):
			return "union"
		case strings.Contains(notes, "error-signature"), strings.Contains(notes, "error_signature"), strings.Contains(notes, "matched_error"):
			return "error-signature"
		case strings.Contains(notes, "metadata"):
			return "metadata"
		case strings.Contains(notes, "fingerprint"), strings.Contains(notes, "matched_fingerprint"):
			return "fingerprint"
		case strings.Contains(notes, "headless"):
			return "headless-execution"
		case strings.Contains(notes, "oob"), strings.Contains(notes, "out-of-band"), strings.Contains(notes, "callback"):
			return "oob"
		case strings.Contains(notes, "connect-error"), strings.Contains(notes, "matched_fragment"):
			return "connect-error"
		case strings.Contains(notes, "reflected"):
			return "reflected"
		}
		if v := extractNoteValue(ev.Notes, "signal"); v != "" {
			return strings.ToLower(v)
		}
		if v := extractNoteValue(ev.Notes, "provider"); v != "" {
			return "metadata:" + strings.ToLower(v)
		}
		if v := extractNoteValue(ev.Notes, "missing"); v != "" {
			return v
		}
		if v := extractNoteValue(ev.Notes, "engine"); v != "" {
			return strings.ToLower(v)
		}
		if v := extractNoteValue(ev.Notes, "method"); v != "" {
			return strings.ToUpper(v)
		}
	}
	if v := strings.TrimSpace(f.Verification.Method); v != "" {
		return strings.ToLower(v)
	}
	return ""
}

// summaryContext returns the HTML / structural context recorded for a
// finding (e.g. "script", "attribute", "text") — empty when not set.
func summaryContext(f types.Finding) string {
	for _, ev := range f.Evidence {
		if v := extractNoteValue(ev.Notes, "context"); v != "" {
			return strings.ToLower(v)
		}
	}
	desc := strings.ToLower(f.Description)
	if i := strings.Index(desc, "context:"); i >= 0 {
		rest := strings.TrimSpace(desc[i+len("context:"):])
		end := strings.IndexAny(rest, ",) ")
		if end > 0 {
			return strings.TrimSpace(rest[:end])
		}
		return rest
	}
	return ""
}

// summaryLocation returns a short, human-friendly representation of
// the URL — host + path, no query string. Falls back to "the target"
// when the URL is empty.
func summaryLocation(f types.Finding) string {
	raw := strings.TrimSpace(f.Request.URL)
	if raw == "" {
		return "the target"
	}
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Host == "" {
		return raw
	}
	path := u.Path
	if path == "" {
		path = "/"
	}
	return u.Host + path
}

// ---------------------------------------------------------------------------
// Tiny phrase helpers
// ---------------------------------------------------------------------------

// signalPhrase looks signal up in the (key, phrase) pair list and
// returns the matching phrase, or "" if none of the keys are a prefix
// of the signal. The pair list is variadic so each call site reads
// like a small dispatch table.
func signalPhrase(signal string, pairs ...string) string {
	signal = strings.ToLower(signal)
	for i := 0; i+1 < len(pairs); i += 2 {
		if strings.Contains(signal, pairs[i]) {
			return pairs[i+1]
		}
	}
	return ""
}

// paramOrThe renders a parameter name as "`name`" when present, or
// returns the fallback phrase ("vulnerable", "input", etc.) wrapped
// to read as a noun phrase.
func paramOrThe(param, fallbackWord string) string {
	if param != "" {
		return "`" + param + "`"
	}
	return "the " + fallbackWord
}

func xssContextDescription(ctx string) string {
	switch ctx {
	case "script":
		return "inside a `<script>` block"
	case "attribute", "attribute-quoted", "attribute-unquoted":
		return "into an HTML attribute value"
	case "url-attribute":
		return "into a URL-bearing attribute (href / src)"
	case "comment":
		return "inside an HTML comment"
	case "text":
		return "as HTML body text"
	case "":
		return "in the response body"
	}
	return "in a `" + ctx + "` HTML context"
}

// mergeImpact combines the parameter-aware narrative impact (from
// BuildSummarySections) with the curated reference-pack impact
// attached to the finding. Returns the narrative first, followed by
// the curated text when it adds something distinct. Either may be
// empty; if both are empty, returns "".
func mergeImpact(narrative string, impact *types.Impact) string {
	curated := ""
	if impact != nil {
		curated = strings.TrimSpace(impact.Summary)
	}
	narrative = strings.TrimSpace(narrative)
	switch {
	case narrative == "" && curated == "":
		return ""
	case narrative == "":
		return curated
	case curated == "":
		return narrative
	case strings.Contains(narrative, curated), strings.Contains(curated, narrative):
		return narrative
	default:
		return narrative + " " + curated
	}
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	if s[0] >= 'A' && s[0] <= 'Z' {
		return string(s[0]+32) + s[1:]
	}
	return s
}
