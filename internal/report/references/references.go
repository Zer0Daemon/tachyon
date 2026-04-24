// Package references provides static per-check-ID mappings to
// external references (CWE, OWASP Top 10, CVSS base, PortSwigger
// Academy links, vendor advisories) and an impact summary template
// that report renderers consult when baking a finding.
//
// The data is compiled in rather than read from disk, to keep the
// binary hermetic. Adding a new entry is a one-liner in refsByID
// below.
package references

import "github.com/Zer0Daemon/tachyon/types"

// Info is the full reference + impact template for one check ID.
type Info struct {
	// Impact narrative — generic per-class text. The renderer may
	// further customise this with per-finding context (URL, param).
	Impact string
	// Base CVSS v3 score for the generic case. Per-instance
	// calibration may adjust severity; this is the starting point.
	CVSSBase float64
	// External references in recommended display order.
	References []types.Reference
	// Remediation — structured remediation advice, overrides the
	// one-liner the check itself produced if present.
	Remediation string
}

// Lookup returns the Info for a check ID, falling back to a
// generic entry when the ID is unknown. Never returns nil.
func Lookup(id string) Info {
	if info, ok := refsByID[id]; ok {
		return info
	}
	// Fallback: prefix match on the family letter, in case the
	// caller passes something like "S-002" when we only have
	// data for "S-001".
	if len(id) >= 3 {
		if info, ok := refsByID[id[:3]+"0"]; ok {
			return info
		}
	}
	return Info{}
}

// refsByID — hand-curated map for every check that produces findings.
// Sources:
//   - CWE: Common Weakness Enumeration IDs from mitre.org
//   - OWASP Top 10 2021 categories
//   - PortSwigger Web Security Academy (free, excellent, universally cited)
//   - CVSS 3.1 base scores reflect the unauthenticated-remote case
var refsByID = map[string]Info{
	// =======================================================================
	// Injection family
	// =======================================================================
	"S-001": {
		Impact: "SQL injection allows an attacker to read, modify, or destroy the " +
			"application's database. Depending on the database user's privileges, " +
			"this can lead to full data exfiltration (user records, credentials, " +
			"PII), authentication bypass, or remote code execution via database " +
			"features like xp_cmdshell or UDF loading.",
		CVSSBase:    9.8,
		Remediation: "Use parameterised queries (prepared statements) or a well-audited ORM. Never concatenate user input into SQL strings. Apply least-privilege to the database user the app connects as. Consider a web-application firewall as defence in depth, not primary control.",
		References: []types.Reference{
			{Source: "cwe", ID: "CWE-89", URL: "https://cwe.mitre.org/data/definitions/89.html", Title: "Improper Neutralization of Special Elements used in an SQL Command"},
			{Source: "owasp", ID: "A03:2021", URL: "https://owasp.org/Top10/A03_2021-Injection/", Title: "OWASP Top 10 — Injection"},
			{Source: "portswigger", URL: "https://portswigger.net/web-security/sql-injection", Title: "PortSwigger Academy — SQL injection"},
		},
	},
	"S-002": {
		Impact: "Blind SQL injection confirmed via response-time differential. The " +
			"same impact as error-based SQLi applies — data exfiltration, auth " +
			"bypass, potential RCE — but exploitation is slower and requires " +
			"boolean or timing oracles to extract data byte by byte.",
		CVSSBase:    9.8,
		Remediation: "Same as S-001: parameterised queries, least privilege, WAF as defence in depth. Blind SQLi is not less severe than error-based; it's just harder for attackers to exploit, and therefore often missed until post-breach review.",
		References: []types.Reference{
			{Source: "cwe", ID: "CWE-89", URL: "https://cwe.mitre.org/data/definitions/89.html", Title: "SQL Injection"},
			{Source: "portswigger", URL: "https://portswigger.net/web-security/sql-injection/blind", Title: "PortSwigger Academy — Blind SQL injection"},
		},
	},
	"S-003": {
		Impact: "Server-Side Request Forgery. The server-side URL fetcher accepts " +
			"attacker-supplied destinations and reaches loopback or link-local " +
			"addresses. Impact is environment-specific: on cloud instances it " +
			"typically escalates to credential theft via the metadata service " +
			"(169.254.169.254); in datacenters it reaches internal admin UIs, " +
			"databases, and management APIs that trust the intranet perimeter. " +
			"Frequently used as a pivot from a low-privilege external vector " +
			"to a high-impact internal one.",
		CVSSBase: 8.6,
		Remediation: "Validate fetch destinations against an allow-list of approved hosts. " +
			"Reject loopback (127.0.0.0/8, ::1), link-local (169.254.0.0/16), and " +
			"private ranges (RFC1918, fc00::/7) at the application layer. Run " +
			"fetchers inside a network namespace or VPC with no route to internal " +
			"services. Disable redirect-following, or re-validate the final URL " +
			"after every redirect. On AWS, require IMDSv2 (session-token bound).",
		References: []types.Reference{
			{Source: "cwe", ID: "CWE-918", URL: "https://cwe.mitre.org/data/definitions/918.html", Title: "Server-Side Request Forgery (SSRF)"},
			{Source: "owasp", ID: "A10:2021", URL: "https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/", Title: "OWASP Top 10 — SSRF"},
			{Source: "portswigger", URL: "https://portswigger.net/web-security/ssrf", Title: "PortSwigger Academy — SSRF"},
		},
	},
	"X-001": {
		Impact: "Reflected XSS lets an attacker execute arbitrary JavaScript in the " +
			"victim's browser in the target origin's security context. Impact " +
			"varies with the victim's privileges: steal session cookies, perform " +
			"authenticated actions, deface the page, pivot to internal-network " +
			"attacks via the victim's browser.",
		CVSSBase:    6.1,
		Remediation: "Output-encode every piece of untrusted data according to the context it's rendered in (HTML body, attribute, URL, JavaScript string, CSS). Use a framework that does this automatically. Add a restrictive Content-Security-Policy as defence in depth.",
		References: []types.Reference{
			{Source: "cwe", ID: "CWE-79", URL: "https://cwe.mitre.org/data/definitions/79.html", Title: "Improper Neutralization of Input During Web Page Generation"},
			{Source: "owasp", ID: "A03:2021", URL: "https://owasp.org/Top10/A03_2021-Injection/", Title: "OWASP Top 10 — Injection"},
			{Source: "portswigger", URL: "https://portswigger.net/web-security/cross-site-scripting", Title: "PortSwigger Academy — XSS"},
		},
	},
	"T-001": {
		Impact: "Path traversal confirmed via retrieval of a known system file. An " +
			"attacker can read any file the web server process has access to — " +
			"including application source code, configuration files containing " +
			"database credentials, private keys, cloud IAM tokens, and system " +
			"user information. Often a full-compromise primitive even without " +
			"write access.",
		CVSSBase:    8.6,
		Remediation: "Reject any path parameter containing '..' or absolute paths. Prefer an allow-list of file identifiers (IDs mapped to filenames server-side) over raw paths. If raw paths are required, canonicalise with filepath.Clean and verify the result begins with an approved base directory.",
		References: []types.Reference{
			{Source: "cwe", ID: "CWE-22", URL: "https://cwe.mitre.org/data/definitions/22.html", Title: "Improper Limitation of a Pathname to a Restricted Directory"},
			{Source: "owasp", ID: "A01:2021", URL: "https://owasp.org/Top10/A01_2021-Broken_Access_Control/", Title: "OWASP Top 10 — Broken Access Control"},
			{Source: "portswigger", URL: "https://portswigger.net/web-security/file-path-traversal", Title: "PortSwigger Academy — File path traversal"},
		},
	},
	"R-001": {
		Impact: "Open redirect allows an attacker to craft a URL on the trusted " +
			"domain that redirects the victim to a malicious site. Primarily a " +
			"phishing enabler — the URL a user sees (and trusts) matches the " +
			"real application, but the landing page is attacker-controlled. " +
			"Can also chain with OAuth flows to steal tokens.",
		CVSSBase:    6.1,
		Remediation: "Validate redirect targets against an allow-list of approved destinations. Reject absolute URLs and scheme-relative ('//host') inputs. If off-domain redirects are legitimate, show an interstitial warning page for the user to confirm.",
		References: []types.Reference{
			{Source: "cwe", ID: "CWE-601", URL: "https://cwe.mitre.org/data/definitions/601.html", Title: "URL Redirection to Untrusted Site"},
			{Source: "portswigger", URL: "https://portswigger.net/kb/issues/00500100_open-redirection-reflected", Title: "PortSwigger Knowledge Base — Open redirection"},
		},
	},
	"I-001": {
		Impact: "Server-side template injection allows arbitrary expression " +
			"evaluation in the template engine's sandbox — and, depending on " +
			"the engine, full remote code execution. Engines like Jinja2, " +
			"FreeMarker, and Velocity have documented sandbox escapes. Even " +
			"without RCE, SSTI allows read of server-side variables, secrets, " +
			"and environment.",
		CVSSBase:    9.8,
		Remediation: "Treat template source as code. Never pass user input into the template string itself — pass it as context data. If dynamic template rendering from user input is required, use a sandboxed engine and whitelist the allowed operations explicitly.",
		References: []types.Reference{
			{Source: "cwe", ID: "CWE-1336", URL: "https://cwe.mitre.org/data/definitions/1336.html", Title: "Improper Neutralization of Special Elements Used in a Template Engine"},
			{Source: "portswigger", URL: "https://portswigger.net/web-security/server-side-template-injection", Title: "PortSwigger Academy — SSTI"},
		},
	},
	"C-002": {
		Impact: "OS command injection confirmed via shell-sleep timing differential. " +
			"Full remote code execution in the web-server process's security " +
			"context. Attackers typically use the initial primitive to establish " +
			"a reverse shell and pivot from there.",
		CVSSBase:    9.8,
		Remediation: "Never pass user input to a shell. Use language-native APIs with argument arrays (exec, subprocess with shell=False). If shell execution is truly required, validate input against an extremely strict allow-list. Run the web process as a low-privilege user.",
		References: []types.Reference{
			{Source: "cwe", ID: "CWE-78", URL: "https://cwe.mitre.org/data/definitions/78.html", Title: "OS Command Injection"},
			{Source: "owasp", ID: "A03:2021", URL: "https://owasp.org/Top10/A03_2021-Injection/", Title: "OWASP Top 10 — Injection"},
			{Source: "portswigger", URL: "https://portswigger.net/web-security/os-command-injection", Title: "PortSwigger Academy — OS command injection"},
		},
	},

	// =======================================================================
	// Discovery / recon family — lower severity, minimal references
	// =======================================================================
	"G-001": {
		Impact: "Exposed .git directory allows download of the application's " +
			"full source-code history, including any secrets committed in " +
			"earlier revisions. Removed secrets are still recoverable.",
		CVSSBase:    7.5,
		Remediation: "Remove .git from the web root at deploy time. Configure the web server to deny requests starting with /.git/. Rotate any secrets found in the repository history.",
		References: []types.Reference{
			{Source: "cwe", ID: "CWE-538", URL: "https://cwe.mitre.org/data/definitions/538.html", Title: "Insertion of Sensitive Information into Externally-Accessible File or Directory"},
		},
	},
	"D-001": {
		Impact: "Discovered path indicates a reachable endpoint not referenced from " +
			"the public site. Often points at admin surfaces, backup files, or " +
			"legacy interfaces worth further investigation.",
	},
	"H-001": {
		Impact: "Missing, weak, or disclosing HTTP response headers. Missing " +
			"Content-Security-Policy / Strict-Transport-Security weakens " +
			"browser-side defences against XSS and protocol downgrade. " +
			"Missing X-Frame-Options / X-Content-Type-Options / Referrer-Policy " +
			"removes layered mitigations. Server / X-Powered-By disclose " +
			"software versions and reduce attacker reconnaissance cost.",
		References: []types.Reference{
			{Source: "owasp", ID: "A05:2021", URL: "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/", Title: "OWASP Top 10 — Security Misconfiguration"},
			{Source: "cwe", ID: "CWE-200", URL: "https://cwe.mitre.org/data/definitions/200.html", Title: "Information Disclosure"},
			{Source: "cwe", ID: "CWE-693", URL: "https://cwe.mitre.org/data/definitions/693.html", Title: "Protection Mechanism Failure"},
		},
	},
	"V-001": {
		Impact: "Disclosed software version. Allows an attacker to look up known " +
			"vulnerabilities for the exact version in use. Enables targeted " +
			"exploitation rather than blind probing.",
	},
	"C-001": {
		Impact: "Discovered endpoint via crawl. Expands the scan's attack surface.",
	},
	"E-001": {
		Impact: "Public exploits may exist for software identified on this target. " +
			"Validate each exploit's applicability and preconditions before " +
			"running — never run PoCs on systems without explicit authorization.",
	},

	// =======================================================================
	// OWASP Top 10 coverage extensions
	// =======================================================================
	"CR-001": {
		Impact: "Permissive CORS lets attacker-controlled origins read " +
			"authenticated responses from the victim's browser. When the " +
			"origin is reflected and credentials are allowed, any page the " +
			"user visits can read their session-scoped data from this host — " +
			"the same-origin policy becomes a no-op for this application.",
		CVSSBase:    8.1,
		Remediation: "Validate Origin against an explicit allow-list; never reflect an arbitrary origin with Access-Control-Allow-Credentials: true; never combine ACAO: * with credentials. For subdomain allow-lists, match with dot boundaries (endsWith '.trusted.com') to prevent suffix-bypass via 'trusted.com.attacker'.",
		References: []types.Reference{
			{Source: "cwe", ID: "CWE-942", URL: "https://cwe.mitre.org/data/definitions/942.html", Title: "Permissive Cross-domain Policy with Untrusted Domains"},
			{Source: "owasp", ID: "A05:2021", URL: "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/", Title: "OWASP Top 10 — Security Misconfiguration"},
			{Source: "portswigger", URL: "https://portswigger.net/web-security/cors", Title: "PortSwigger Academy — CORS"},
		},
	},
	"K-001": {
		Impact: "Cookies without Secure can leak over plaintext HTTP; without " +
			"HttpOnly they can be stolen by any XSS on the origin; without " +
			"SameSite they are delivered on cross-site requests enabling CSRF. " +
			"Session-bearing cookies with any of these misconfigurations " +
			"directly undermine session confidentiality and integrity.",
		CVSSBase:    5.3,
		Remediation: "Set Secure, HttpOnly, and SameSite=Lax (or Strict) on every session-bearing cookie. Use SameSite=None only in combination with Secure, and only where cross-site context is legitimately required.",
		References: []types.Reference{
			{Source: "cwe", ID: "CWE-614", URL: "https://cwe.mitre.org/data/definitions/614.html", Title: "Sensitive Cookie Without Secure Attribute"},
			{Source: "cwe", ID: "CWE-1004", URL: "https://cwe.mitre.org/data/definitions/1004.html", Title: "Sensitive Cookie Without HttpOnly Flag"},
			{Source: "owasp", ID: "A05:2021", URL: "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/", Title: "OWASP Top 10 — Security Misconfiguration"},
		},
	},
	"B-001": {
		Impact: "Backup and editor-swap files left in the document root expose " +
			"application source code, database dumps, or earlier revisions of " +
			"configuration. Archives and SQL dumps frequently contain " +
			"credentials, API keys, or full user tables.",
		CVSSBase:    7.5,
		Remediation: "Remove backup, temp, and editor swap files from the web root at deploy time. Configure the web server to deny requests for *.bak, *.old, *~, *.swp, and common archive extensions. Rotate any credentials present in exposed content.",
		References: []types.Reference{
			{Source: "cwe", ID: "CWE-530", URL: "https://cwe.mitre.org/data/definitions/530.html", Title: "Exposure of Backup File to an Unauthorized Control Sphere"},
			{Source: "owasp", ID: "A05:2021", URL: "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/", Title: "OWASP Top 10 — Security Misconfiguration"},
		},
	},
	"M-001": {
		Impact: "Dangerous HTTP methods (PUT/DELETE/PATCH) enabled on the " +
			"origin can provide arbitrary file upload, resource destruction, " +
			"or modification primitives. TRACE enables Cross-Site Tracing " +
			"(XST), which can be chained with XSS to defeat HttpOnly cookies " +
			"on older clients.",
		CVSSBase:    7.5,
		Remediation: "Disable PUT, DELETE, PATCH, TRACE, and CONNECT at the web-server or reverse-proxy layer unless the application explicitly requires them. For REST APIs, restrict mutating verbs to authenticated and authorised routes only.",
		References: []types.Reference{
			{Source: "cwe", ID: "CWE-650", URL: "https://cwe.mitre.org/data/definitions/650.html", Title: "Trusting HTTP Permission Methods on the Server Side"},
			{Source: "owasp", ID: "A05:2021", URL: "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/", Title: "OWASP Top 10 — Security Misconfiguration"},
		},
	},
	"J-001": {
		Impact: "A JWT library that accepts alg:none allows any attacker to " +
			"mint tokens for any user. The server treats the header's alg " +
			"field as authoritative and skips signature verification, so " +
			"swapping a valid token's header to alg:none and blanking the " +
			"signature yields full authentication bypass.",
		CVSSBase:    9.8,
		Remediation: "Reject tokens whose header declares alg:none outright. Validate the algorithm against an explicit allow-list (e.g. HS256, RS256). Prefer libraries that require the algorithm to be pinned at verification time rather than read from the token header.",
		References: []types.Reference{
			{Source: "cwe", ID: "CWE-347", URL: "https://cwe.mitre.org/data/definitions/347.html", Title: "Improper Verification of Cryptographic Signature"},
			{Source: "owasp", ID: "A02:2021", URL: "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/", Title: "OWASP Top 10 — Cryptographic Failures"},
			{Source: "portswigger", URL: "https://portswigger.net/web-security/jwt", Title: "PortSwigger Academy — JWT attacks"},
		},
	},
	"OOB-001": {
		Impact: "An out-of-band interaction confirms that attacker-controlled " +
			"input reached a network-egress primitive — a shell, an HTTP " +
			"fetcher, a SQL driver, or a template engine — and caused the " +
			"application to initiate an outbound DNS or HTTP request to a " +
			"host the attacker controls. This is a high-confidence signal: " +
			"the callback couldn't happen without code execution or a " +
			"server-side fetch, neither of which the application intended. " +
			"Any finding here should be treated as a confirmed exploitable " +
			"bug in the originating check family (SSRF, SSTI, command " +
			"injection, SQLi, or blind XSS).",
		CVSSBase:    9.1,
		Remediation: "Trace the originating check (recorded in the finding's notes) to the vulnerable parameter and payload. Patch the underlying injection by parameterising queries, escaping template contexts, dropping shell concatenation, and validating fetcher URLs against an allow-list. As a defence-in-depth measure, restrict outbound network egress from the application server to explicitly approved destinations — a deny-by-default egress policy neutralises the callback channel this finding relied on.",
		References: []types.Reference{
			{Source: "cwe", ID: "CWE-918", URL: "https://cwe.mitre.org/data/definitions/918.html", Title: "CWE-918 — SSRF"},
			{Source: "cwe", ID: "CWE-78", URL: "https://cwe.mitre.org/data/definitions/78.html", Title: "CWE-78 — OS Command Injection"},
			{Source: "portswigger", URL: "https://portswigger.net/burp/documentation/collaborator", Title: "PortSwigger — Burp Collaborator (OOB technique reference)"},
			{Source: "owasp", ID: "A10:2021", URL: "https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/", Title: "OWASP Top 10 — SSRF"},
		},
	},
	"SS-001": {
		Impact: "SSRF to cloud instance metadata yields IAM credentials for " +
			"the compute role the app runs under. Those credentials can be " +
			"used from anywhere with the right API endpoint, often granting " +
			"wide access to S3/GCS buckets, KMS keys, compute control, and " +
			"other services in the account. This is one of the highest-" +
			"impact SSRF primitives possible.",
		CVSSBase:    9.8,
		Remediation: "Validate URLs supplied to server-side fetchers against an allow-list of approved hosts. Block the cloud metadata IP ranges (169.254.169.254, 100.100.100.200, fd00:ec2::254) at the application layer. On AWS, migrate to IMDSv2 which requires a session token and is resistant to SSRF. Run fetchers in a network namespace without a route to the metadata service.",
		References: []types.Reference{
			{Source: "cwe", ID: "CWE-918", URL: "https://cwe.mitre.org/data/definitions/918.html", Title: "Server-Side Request Forgery (SSRF)"},
			{Source: "owasp", ID: "A10:2021", URL: "https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/", Title: "OWASP Top 10 — SSRF"},
			{Source: "portswigger", URL: "https://portswigger.net/web-security/ssrf", Title: "PortSwigger Academy — SSRF"},
		},
	},

	// =======================================================================
	// Chain family — synthetic findings from the correlation pass
	// =======================================================================
	"CH-001": {
		Impact:      "Source code exposure + active injection primitive on the same host produces a confirmed compromise path. An attacker with the source can craft a guaranteed-working exploit against the injection point.",
		CVSSBase:    9.8,
		Remediation: "Fix both component findings immediately. Remove .git exposure at the web-server level; fix the injection in application code.",
	},
	"CH-002": {
		Impact:      "Administrative surface + reflected XSS allows session-hijack via a single crafted link sent to an administrator.",
		CVSSBase:    8.1,
		Remediation: "Restrict administrative endpoints by network (VPN / IP allow-list) AND fix the XSS by output-encoding untrusted input.",
	},
	"CH-003": {
		Impact:      "SQL injection + version disclosure shortens exploitation time dramatically — an attacker can tailor DB-dialect-specific payloads on the first attempt.",
		CVSSBase:    9.8,
		Remediation: "Fix the SQL injection (primary) and strip version-disclosing headers (defence in depth).",
	},
	"CH-004": {
		Impact:      "Technology disclosure on an authentication surface raises the value of credential-stuffing and targeted-exploit attacks against login.",
		CVSSBase:    5.0,
		Remediation: "Remove unnecessary disclosure headers. Add strict rate limiting and monitoring to authentication endpoints.",
	},
	"CH-005": {
		Impact:      "Path traversal + discovered sensitive file. Attacker can exfiltrate credentials, keys, or configuration in a single request.",
		CVSSBase:    9.8,
		Remediation: "Fix the traversal bug. Rotate any credentials or keys present in the exposed files. Move secrets out of the document root.",
	},
	"CH-006": {
		Impact:      "Open redirect + authentication endpoint on the same host is a phishing primitive — the URL a user sees is the real application's domain, but the destination is attacker-controlled.",
		CVSSBase:    6.1,
		Remediation: "Fix the open redirect by validating redirect targets against an allow-list. Consider user-visible interstitials on any off-domain navigation from login.",
	},
}
