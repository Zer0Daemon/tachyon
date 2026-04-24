package chain

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/Zer0Daemon/tachyon/types"
)

// extractTargets inspects a finding and returns (source-label,
// candidate-URLs) the chain engine should consider enqueuing.
// Returns ("", nil) for findings we don't chain off. The source
// label flows through as ChainOrigin.Source.
//
// Dispatch is by exact VulnerabilityID — family-prefix matching
// would collide between S-001/S-002 (SQLi) and S-003 (SSRF), which
// share the `S-` prefix. Keep the mapping table explicit.
func extractTargets(f types.Finding) (string, []string) {
	switch f.VulnerabilityID {
	case "S-003", "SS-001":
		return "ssrf-chain", extractSSRFTargets(f)
	case "R-001":
		return "redirect-chain", extractRedirectTargets(f)
	case "T-001":
		return "traversal-chain", extractTraversalTargets(f)
	}
	return "", nil
}

// ---------------------------------------------------------------------------
// SSRF
// ---------------------------------------------------------------------------

// extractSSRFTargets pulls HTTP(S) URLs and bare IPv4 addresses out
// of the SSRF response body + evidence snippets. Any host that
// matches a known probe target (127.0.0.1, localhost, metadata IPs)
// is dropped because the scanner itself is what put it in the body
// — rescanning it would just re-discover the SSRF we already found.
func extractSSRFTargets(f types.Finding) []string {
	text := bodyAndEvidence(f)
	if text == "" {
		return nil
	}
	out := findURLsInText(text)
	for _, ip := range findIPv4sInText(text) {
		out = append(out, "http://"+ip+"/")
	}
	return dedupStrings(filterStrings(out, func(s string) bool {
		u, err := url.Parse(s)
		if err != nil {
			return false
		}
		return !isSSRFProbeHost(u.Hostname())
	}))
}

// isSSRFProbeHost returns true for hostnames the SSRF check itself
// uses as confirmation payloads. We don't want the chain engine to
// re-scan those; they're artefacts of our own probe, not real
// internal services.
func isSSRFProbeHost(h string) bool {
	h = strings.ToLower(strings.TrimSpace(h))
	switch h {
	case "127.0.0.1", "localhost", "169.254.169.254",
		"100.100.100.200", "fd00:ec2::254":
		return true
	}
	return false
}

// ---------------------------------------------------------------------------
// Open redirect
// ---------------------------------------------------------------------------

// extractRedirectTargets pulls the redirect destination from an
// R-001 finding. Checks both the evidence snippet (which the
// openredirect check populates with the observed Location / refresh
// URL) and the response body for any absolute HTTP URL. The
// request's own URL is explicitly excluded so we don't loop.
func extractRedirectTargets(f types.Finding) []string {
	text := bodyAndEvidence(f)
	candidates := findURLsInText(text)
	reqURL := strings.TrimSpace(f.Request.URL)
	return dedupStrings(filterStrings(candidates, func(s string) bool {
		return s != reqURL
	}))
}

// ---------------------------------------------------------------------------
// Traversal / LFI
// ---------------------------------------------------------------------------

// extractTraversalTargets harvests HTTP(S) URLs from the content
// disclosed via path traversal. The idea: if a leaked config file
// references internal services, those are worth probing. /etc/passwd
// doesn't contain URLs so this rule is typically silent for
// Unix-password disclosures, but framework config files (Spring
// application.properties, Rails database.yml, etc.) routinely
// embed service URLs that become chain targets.
func extractTraversalTargets(f types.Finding) []string {
	text := bodyAndEvidence(f)
	return dedupStrings(findURLsInText(text))
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

// urlPattern matches absolute http/https URLs. The negative character
// class is deliberate — we stop at whitespace and the bracket/quote
// characters that typically fence URLs in HTML, JSON, and log output.
var urlPattern = regexp.MustCompile(`https?://[^\s"'<>)(\[\]{}]+`)

// ipv4Pattern matches dotted-quad IPv4 addresses. We don't validate
// each octet is ≤255 — the scope filter / URL parser downstream will
// throw away nonsense, and a stricter regex buys us nothing.
var ipv4Pattern = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)

func findURLsInText(text string) []string {
	if text == "" {
		return nil
	}
	matches := urlPattern.FindAllString(text, -1)
	for i, m := range matches {
		// Strip trailing punctuation that routinely sticks to URLs
		// in prose ("http://foo.com/bar." at the end of a sentence).
		matches[i] = strings.TrimRight(m, `.,;:!?`)
	}
	return matches
}

func findIPv4sInText(text string) []string {
	if text == "" {
		return nil
	}
	return ipv4Pattern.FindAllString(text, -1)
}

// bodyAndEvidence assembles a single haystack of text from a
// finding's response body plus each evidence snippet. Duplication
// between body and snippets is fine — the extraction regexes run
// once and dedup happens downstream.
func bodyAndEvidence(f types.Finding) string {
	var b strings.Builder
	if len(f.HTTPResponse) > 0 {
		b.Write(f.HTTPResponse)
		b.WriteByte('\n')
	}
	for _, ev := range f.Evidence {
		if ev.Snippet != "" {
			b.WriteString(ev.Snippet)
			b.WriteByte('\n')
		}
		if ev.Notes != "" {
			b.WriteString(ev.Notes)
			b.WriteByte('\n')
		}
		if ev.URL != "" {
			b.WriteString(ev.URL)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func dedupStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func filterStrings(in []string, keep func(string) bool) []string {
	out := in[:0]
	for _, s := range in {
		if keep(s) {
			out = append(out, s)
		}
	}
	return out
}
