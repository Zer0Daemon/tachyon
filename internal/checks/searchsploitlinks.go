package checks

import (
	"context"
	"fmt"
	"log"
	"regexp"
	"sort"
	"strings"

	"github.com/Zer0Daemon/tachyon/internal/engine"
	"github.com/Zer0Daemon/tachyon/internal/exploitdb"
	"github.com/Zer0Daemon/tachyon/internal/httpx"
	"github.com/Zer0Daemon/tachyon/types"
)

// SearchSploitLinks is an *optional* enrichment step.
// The actual enrichment runs via SearchSploitEnrich() after the
// main check phases; this type exists so the check can appear in
// --list-plugins and pass engine.Check filtering.
type SearchSploitLinks struct {
	enabled bool
}

func NewSearchSploitLinks(enabled bool) *SearchSploitLinks { return &SearchSploitLinks{enabled: enabled} }

func (s *SearchSploitLinks) ID() string          { return "E-001" }
func (s *SearchSploitLinks) Name() string        { return "Exploit-DB Suggestions" }
func (s *SearchSploitLinks) Description() string { return "Uses local searchsploit to suggest relevant public exploits (optional)" }

func (s *SearchSploitLinks) Run(ctx context.Context, client *httpx.Client, ep engine.Endpoint) ([]types.Finding, []engine.Endpoint, error) {
	_ = client
	_ = ep
	return nil, nil, nil
}

// SearchSploitEnrich reads the existing findings, extracts CVEs and
// product/version pairs, and queries searchsploit for each. Returns
// new E-001 findings for every query that produced results.
//
// Changes in this round:
//   - Pre-checks install status once, via exploitdb.CheckInstall().
//     If searchsploit isn't installed, we log a one-line notice
//     and return (instead of silently producing zero findings).
//   - If the database is missing / empty (common on fresh Kali VMs
//     that haven't synced yet), we emit a single informational
//     finding pointing the user at `searchsploit -u`.
//   - Queries are sorted and deduplicated more aggressively so we
//     never run two searches that differ only in trailing whitespace.
func SearchSploitEnrich(ctx context.Context, findings []types.Finding) []types.Finding {
	// Short-circuit if the tool isn't available: surface a useful
	// message once, don't pretend we looked.
	if err := exploitdb.CheckInstall(ctx); err != nil {
		switch err {
		case exploitdb.ErrNotInstalled:
			log.Printf("searchsploit: not installed — skipping enrichment (see scripts/setup-searchsploit.sh)")
			return nil
		case exploitdb.ErrDatabaseMissing:
			log.Printf("searchsploit: database missing or empty — run `searchsploit -u` to sync")
			return []types.Finding{{
				VulnerabilityID: "E-001",
				Severity:        "INFO",
				Description:     "Exploit-DB enrichment skipped: local searchsploit database is missing or empty",
				Remediation:     "Run `searchsploit -u` on the scanner host to sync the Exploit-DB repository, then re-run the scan.",
				Verification:    types.Verification{Status: "unverified", Confidence: 0, Method: "install-check"},
				Evidence: []types.Evidence{{
					Title: "Install diagnostic",
					Notes: "searchsploit binary was found but its local DB returned no results for the sanity probe",
				}},
			}}
		default:
			log.Printf("searchsploit: skipping enrichment (%v)", err)
			return nil
		}
	}

	queries := collectQueries(findings)
	if len(queries) == 0 {
		return nil
	}

	var out []types.Finding
	for _, q := range queries {
		r, err := exploitdb.SearchStructured(ctx, q, exploitdb.Options{})
		if err != nil || r.Raw == "" {
			continue
		}
		out = append(out, buildEnrichmentFinding(q, r))
	}
	return out
}

// buildEnrichmentFinding wraps a Result into a Finding with the
// parsed exploit rows as additional structured evidence. Parsed
// entries preserve EDB-IDs so downstream systems (SARIF, HTML report)
// can render per-exploit links.
func buildEnrichmentFinding(query string, r exploitdb.Result) types.Finding {
	ev := []types.Evidence{{
		Title:   "searchsploit results",
		Snippet: r.Raw,
		Notes:   fmt.Sprintf("query=%q matches=%d", query, len(r.Exploits)),
	}}
	for i, e := range r.Exploits {
		if i >= 10 {
			break
		}
		ev = append(ev, types.Evidence{
			Step:  fmt.Sprintf("exploit-%d", i+1),
			Title: e.Title,
			URL:   "https://www.exploit-db.com/exploits/" + strings.TrimSpace(e.ID),
			Notes: fmt.Sprintf("edb_id=%s type=%s platform=%s date=%s", e.ID, e.Type, e.Platform, e.Date),
		})
	}
	return types.Finding{
		VulnerabilityID: "E-001",
		Severity:        "INFO",
		Description:     "Exploit-DB searchsploit suggestions for: " + query,
		Remediation:     "Review and validate exploits manually; do not run PoCs on systems without explicit authorization.",
		Verification:    types.Verification{Status: "unverified", Confidence: 0.4, Method: "searchsploit"},
		Evidence:        ev,
	}
}

// collectQueries gathers deduplicated, capped query strings derived
// from the findings. CVEs first (highest signal), then product-version
// pairs, then fallback V- / header hints.
func collectQueries(findings []types.Finding) []string {
	seen := map[string]struct{}{}
	var out []string
	add := func(q string) {
		q = strings.TrimSpace(q)
		if q == "" {
			return
		}
		key := strings.ToLower(q)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, q)
	}

	for _, cve := range collectCVEs(findings) {
		add(cve)
	}
	for _, q := range collectVersionQueries(findings) {
		add(q)
	}
	for _, f := range findings {
		if strings.HasPrefix(f.VulnerabilityID, "V-") {
			add(f.VulnerabilityID)
		}
		for _, ev := range f.Evidence {
			if strings.Contains(ev.Notes, "product=") && strings.Contains(ev.Notes, "version=") {
				add(ev.Notes)
			}
		}
		if len(out) >= 24 {
			break
		}
	}
	return out
}

var cvePattern = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,7}\b`)

func collectCVEs(findings []types.Finding) []string {
	set := map[string]struct{}{}
	for _, f := range findings {
		for _, src := range []string{f.VulnerabilityID, f.Description, f.Remediation} {
			for _, m := range cvePattern.FindAllString(src, -1) {
				set[strings.ToUpper(strings.TrimSpace(m))] = struct{}{}
			}
		}
		for _, ev := range f.Evidence {
			for _, src := range []string{ev.Title, ev.Notes, ev.Snippet} {
				for _, m := range cvePattern.FindAllString(src, -1) {
					set[strings.ToUpper(strings.TrimSpace(m))] = struct{}{}
				}
			}
		}
	}
	out := make([]string, 0, len(set))
	for c := range set {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

var versionPairPattern = regexp.MustCompile(`(?i)\b([a-z][a-z0-9\-_]+)[/\s]+([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b`)

func collectVersionQueries(findings []types.Finding) []string {
	set := map[string]struct{}{}
	for _, f := range findings {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(f.VulnerabilityID)), "H-") ||
			strings.HasPrefix(strings.ToUpper(strings.TrimSpace(f.VulnerabilityID)), "V-") {
			for _, ev := range f.Evidence {
				for _, src := range []string{ev.Notes, ev.Snippet, f.Description} {
					addVersionMatches(set, src)
				}
			}
		} else {
			for _, ev := range f.Evidence {
				if strings.Contains(strings.ToLower(ev.Notes), "version=") {
					addVersionMatches(set, ev.Notes)
				}
			}
		}
	}
	out := make([]string, 0, len(set))
	for q := range set {
		out = append(out, q)
	}
	sort.Strings(out)
	return out
}

func addVersionMatches(set map[string]struct{}, src string) {
	src = strings.TrimSpace(src)
	if src == "" {
		return
	}
	for _, m := range versionPairPattern.FindAllStringSubmatch(src, -1) {
		if len(m) < 3 {
			continue
		}
		product := strings.ToLower(strings.TrimSpace(m[1]))
		version := strings.TrimSpace(m[2])
		if product == "" || version == "" {
			continue
		}
		switch product {
		case "server", "x-powered-by", "x_powered_by", "header":
			continue
		}
		set[product+" "+version] = struct{}{}
	}
}
