package checks

// chains.go
//
// Chain discovery
// ===============
//
// A post-scan correlation pass that looks at the complete set of
// findings and identifies combinations that compose into real-world
// attack chains. Reports each chain as a synthetic CH-xxx finding
// with the component findings enumerated as evidence.
//
// The chains implemented here are the ones that consistently appear
// in real pentest reports — they're the "oh, this makes the whole
// engagement a compromise" combinations that pentesters pay close
// attention to. This is NOT a creative-reasoning engine; it's a
// hand-curated rule set. Rules that fire too often on benign
// signals are a bigger problem than rules that miss occasionally.
//
// Every rule implements the same contract:
//   - Pure function over existing Findings
//   - Reads findings + evidence; produces 0 or 1 new Finding per rule
//   - Never mutates its input
//
// Chains produced by this pass get IDs in the CH-xxx range so they
// sort to the top of the report (higher priority than individual
// S-001, T-001, etc. findings in the text renderer's ordering).

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/Zer0Daemon/tachyon/types"
)

// DiscoverChains runs every chain rule against the set of findings
// and returns the new chain findings. Safe to call with no findings
// (returns nil).
func DiscoverChains(findings []types.Finding) []types.Finding {
	if len(findings) == 0 {
		return nil
	}
	idx := indexFindings(findings)

	rules := []chainRule{
		gitExposureWithInjection,
		adminPathWithAuthWeakness,
		sqlInjectionWithVersionDisclosure,
		infoLeakWithAuthEndpoint,
		traversalWithSensitiveDisclosure,
		redirectWithAuthEndpoint,
	}

	var out []types.Finding
	for _, rule := range rules {
		if f, ok := rule(idx); ok {
			out = append(out, f)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Indexing: group findings by family so rules can query quickly
// ---------------------------------------------------------------------------

type findingIndex struct {
	// All findings we were given, untouched.
	all []types.Finding

	// By family (prefix-of-ID), lowercased:
	//   "s" → SQL injection (S-001, S-002)
	//   "x" → XSS
	//   "t" → path traversal
	//   "r" → open redirect
	//   "i" → SSTI
	//   "c" → cmd injection or crawl
	//   "g" → git exposure
	//   "d" → path discovery
	//   "h" → header fingerprint
	//   "v" → version audit
	byFamily map[string][]types.Finding

	// Hosts observed across findings, for cross-reference ("same host").
	hostsSeen map[string]struct{}
}

func indexFindings(findings []types.Finding) *findingIndex {
	idx := &findingIndex{
		all:       findings,
		byFamily:  map[string][]types.Finding{},
		hostsSeen: map[string]struct{}{},
	}
	for _, f := range findings {
		family := strings.ToLower(strings.TrimSpace(f.VulnerabilityID))
		if family == "" {
			continue
		}
		// Two-letter prefix like "S-" becomes family "s".
		family = string(family[0])
		idx.byFamily[family] = append(idx.byFamily[family], f)
		if h := extractHost(f); h != "" {
			idx.hostsSeen[h] = struct{}{}
		}
	}
	return idx
}

func extractHost(f types.Finding) string {
	if u, err := url.Parse(f.Request.URL); err == nil && u.Host != "" {
		return u.Host
	}
	for _, ev := range f.Evidence {
		if u, err := url.Parse(ev.URL); err == nil && u.Host != "" {
			return u.Host
		}
	}
	return ""
}

// findingsOnHost returns all findings in `family` whose URL host matches.
func (idx *findingIndex) findingsOnHost(family, host string) []types.Finding {
	var out []types.Finding
	for _, f := range idx.byFamily[family] {
		if extractHost(f) == host {
			out = append(out, f)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Chain rules
// ---------------------------------------------------------------------------

type chainRule func(idx *findingIndex) (types.Finding, bool)

// CH-001: Exposed .git on same host as an injection vulnerability.
// Impact: attacker can grab source code AND has an injection point
// to actually run or guide an attack with source context.
func gitExposureWithInjection(idx *findingIndex) (types.Finding, bool) {
	git := idx.byFamily["g"]
	if len(git) == 0 {
		return types.Finding{}, false
	}
	injectionFamilies := []string{"s", "x", "t", "i", "c"}
	for _, g := range git {
		host := extractHost(g)
		if host == "" {
			continue
		}
		for _, fam := range injectionFamilies {
			hits := idx.findingsOnHost(fam, host)
			if len(hits) > 0 {
				return buildChain(
					"CH-001",
					"CRITICAL",
					fmt.Sprintf("Git exposure + injection on %s", host),
					"The target exposes a .git directory (source-code leak) AND has an active injection vulnerability on the same host. "+
						"An attacker can retrieve the application source, understand its structure, and then craft a precise injection exploit.",
					"Fix both findings immediately. The git exposure must be removed at the web-server level; the injection must be fixed in application code. Neither is an acceptable issue alone; together they are a confirmed compromise path.",
					append([]types.Finding{g}, hits...),
				), true
			}
		}
	}
	return types.Finding{}, false
}

// CH-002: An admin-looking path was discovered AND the same host
// is missing basic auth hardening (no CSP / no auth headers / XSS).
func adminPathWithAuthWeakness(idx *findingIndex) (types.Finding, bool) {
	disco := idx.byFamily["d"]
	adminHosts := map[string]types.Finding{}
	for _, f := range disco {
		url := strings.ToLower(f.Request.URL)
		for _, keyword := range []string{"/admin", "/wp-admin", "/administrator", "/manage", "/console", "/phpmyadmin"} {
			if strings.Contains(url, keyword) {
				if h := extractHost(f); h != "" {
					adminHosts[h] = f
				}
				break
			}
		}
	}
	if len(adminHosts) == 0 {
		return types.Finding{}, false
	}
	for host, discoFinding := range adminHosts {
		xssHits := idx.findingsOnHost("x", host)
		if len(xssHits) > 0 {
			return buildChain(
				"CH-002",
				"HIGH",
				fmt.Sprintf("Admin surface with XSS on %s", host),
				"An administrative endpoint is exposed on this host AND the application has reflected-XSS. An attacker can craft a link that, when clicked by an admin, executes arbitrary script in the admin's authenticated session — session hijack or privileged action.",
				"Restrict admin endpoints via VPN / IP allowlist. Fix the XSS by output-encoding untrusted input. These issues compound: fix both.",
				append([]types.Finding{discoFinding}, xssHits...),
			), true
		}
	}
	return types.Finding{}, false
}

// CH-003: SQL injection + version disclosure (server header, framework
// banner). Attacker has both the exploit primitive AND the knowledge
// to tailor the payload to the exact DB dialect / framework version.
func sqlInjectionWithVersionDisclosure(idx *findingIndex) (types.Finding, bool) {
	sqli := idx.byFamily["s"]
	if len(sqli) == 0 {
		return types.Finding{}, false
	}
	for _, s := range sqli {
		host := extractHost(s)
		if host == "" {
			continue
		}
		versionHits := append(idx.findingsOnHost("v", host), idx.findingsOnHost("h", host)...)
		if len(versionHits) == 0 {
			continue
		}
		return buildChain(
			"CH-003",
			"HIGH",
			fmt.Sprintf("SQL injection with disclosed backend on %s", host),
			"A SQL injection flaw is present on a host that also discloses its framework / server version via headers. An attacker can tailor DB-specific payloads (UNION length, dialect-specific functions, error-based probes) using the disclosed version, dramatically shortening exploitation time.",
			"Remove version headers (X-Powered-By, Server details) as a defence-in-depth measure, and fix the SQL injection in the application.",
			append([]types.Finding{s}, versionHits...),
		), true
	}
	return types.Finding{}, false
}

// CH-004: Information leak (server version, git exposure, or SSTI
// leaking engine name) co-occurring with any authentication-related
// endpoint on the same host. Inform the client their login is a
// more attractive target than they think.
func infoLeakWithAuthEndpoint(idx *findingIndex) (types.Finding, bool) {
	leaks := append(idx.byFamily["g"], idx.byFamily["v"]...)
	leaks = append(leaks, idx.byFamily["h"]...)
	if len(leaks) == 0 {
		return types.Finding{}, false
	}
	authKeywords := []string{"/login", "/signin", "/auth", "/oauth", "/saml", "/sso", "/token"}
	for _, leak := range leaks {
		host := extractHost(leak)
		if host == "" {
			continue
		}
		disco := idx.findingsOnHost("d", host)
		disco = append(disco, idx.findingsOnHost("c", host)...) // crawl results too
		var authEndpoints []types.Finding
		for _, d := range disco {
			lower := strings.ToLower(d.Request.URL)
			for _, kw := range authKeywords {
				if strings.Contains(lower, kw) {
					authEndpoints = append(authEndpoints, d)
					break
				}
			}
		}
		if len(authEndpoints) == 0 {
			continue
		}
		return buildChain(
			"CH-004",
			"MEDIUM",
			fmt.Sprintf("Info leak near authentication surface on %s", host),
			"Authentication endpoint discovered on a host that also leaks technology/version information. Not a vulnerability by itself, but significantly lowers the cost for a targeted credential-stuffing or exploit-chain attack aimed at login.",
			"Treat info leak reduction as part of auth-surface hardening: strip unnecessary headers, remove source disclosure, ensure login endpoints have strict rate limiting and monitoring.",
			append([]types.Finding{leak}, authEndpoints...),
		), true
	}
	return types.Finding{}, false
}

// CH-005: Path traversal + sensitive discovery (config, env, or
// dot-files). Traversal is severe on its own, but paired with
// evidence the app serves config files means exfiltration is trivial.
func traversalWithSensitiveDisclosure(idx *findingIndex) (types.Finding, bool) {
	trav := idx.byFamily["t"]
	if len(trav) == 0 {
		return types.Finding{}, false
	}
	sensitiveKeywords := []string{".env", "config.yml", "config.yaml", "settings.py", "web.config", "wp-config", "database.yml", ".git", "id_rsa", ".aws/credentials"}
	for _, tr := range trav {
		host := extractHost(tr)
		if host == "" {
			continue
		}
		disco := idx.findingsOnHost("d", host)
		var sensitive []types.Finding
		for _, d := range disco {
			lower := strings.ToLower(d.Request.URL)
			for _, kw := range sensitiveKeywords {
				if strings.Contains(lower, kw) {
					sensitive = append(sensitive, d)
					break
				}
			}
		}
		if len(sensitive) == 0 {
			continue
		}
		return buildChain(
			"CH-005",
			"CRITICAL",
			fmt.Sprintf("Path traversal with sensitive files exposed on %s", host),
			"Path traversal is confirmed on this host AND discovery located sensitive configuration or credential files within the application tree. Combined impact: credentials, database strings, private keys, or cloud tokens can be exfiltrated in a single request.",
			"Fix the traversal bug. Rotate any credentials present in exposed config files. Move secrets out of the document root into environment variables or a secret manager.",
			append([]types.Finding{tr}, sensitive...),
		), true
	}
	return types.Finding{}, false
}

// CH-006: Open redirect + authentication endpoint on the same host.
// Classic phishing primitive — attacker sends victim a link to the
// real domain that bounces to attacker-controlled login clone.
func redirectWithAuthEndpoint(idx *findingIndex) (types.Finding, bool) {
	redirects := idx.byFamily["r"]
	if len(redirects) == 0 {
		return types.Finding{}, false
	}
	authKeywords := []string{"/login", "/signin", "/auth", "/oauth", "/sso"}
	for _, r := range redirects {
		host := extractHost(r)
		if host == "" {
			continue
		}
		disco := idx.findingsOnHost("d", host)
		disco = append(disco, idx.findingsOnHost("c", host)...)
		for _, d := range disco {
			lower := strings.ToLower(d.Request.URL)
			for _, kw := range authKeywords {
				if strings.Contains(lower, kw) {
					return buildChain(
						"CH-006",
						"HIGH",
						fmt.Sprintf("Open redirect near auth surface on %s", host),
						"The host has an open redirect vulnerability AND exposes an authentication endpoint. Attackers can phish users by sending links to legitimate login URLs that redirect to a credential-capturing clone — the URL preview shows the real domain.",
						"Fix the open redirect by validating all user-supplied redirect targets against an allow-list. In parallel, add a user-visible interstitial warning for any off-domain navigation from auth endpoints.",
						[]types.Finding{r, d},
					), true
				}
			}
		}
	}
	return types.Finding{}, false
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// buildChain assembles a CH-xxx finding referencing the given component
// findings. Evidence items name the component IDs so downstream reports
// can render a proper narrative.
func buildChain(id, severity, summary, desc, remediation string, components []types.Finding) types.Finding {
	evidence := make([]types.Evidence, 0, len(components)+1)
	evidence = append(evidence, types.Evidence{
		Step:  "overview",
		Title: "Component findings",
		Notes: fmt.Sprintf("chain combines %d finding%s", len(components), plural(len(components))),
	})
	for i, comp := range components {
		evidence = append(evidence, types.Evidence{
			Step:       fmt.Sprintf("component-%d", i+1),
			Title:      comp.VulnerabilityID + " — " + firstSentence(comp.Description),
			URL:        comp.Request.URL,
			StatusCode: 0,
			Notes:      fmt.Sprintf("component_id=%s severity=%s", comp.VulnerabilityID, comp.Severity),
		})
	}
	return types.Finding{
		VulnerabilityID: id,
		Severity:        severity,
		Description:     summary + " — " + desc,
		Remediation:     remediation,
		Verification: types.Verification{
			Status:     "verified",
			Confidence: 0.9,
			Method:     "chain-correlation",
		},
		Evidence: evidence,
	}
}

// plural returns "s" for n != 1, else empty. Duplicated here so
// chains.go doesn't have to reach into scanner.go helpers.
func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// firstSentence returns the text up to the first "." or a cap of
// 80 chars — used to make chain evidence titles compact.
func firstSentence(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, ".;"); i > 0 && i < 80 {
		return s[:i]
	}
	if len(s) > 80 {
		return s[:80] + "…"
	}
	return s
}
