package report

import (
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Zer0Daemon/tachyon/internal/report/references"
	"github.com/Zer0Daemon/tachyon/types"
)

// BakeResults normalizes, deduplicates, merges, sorts, AND enriches
// findings with round-5 additions: per-finding PoC reproduction,
// context-aware severity calibration, and curated external references.
//
// Order matters:
//
//   1. Normalize       — strip whitespace, fill empty URLs, etc.
//   2. Dedupe + merge  — collapse identical findings
//   3. Cluster         — group reflection-XSS etc. under root causes
//   4. Enrich          — severity calibration + references + PoC
//   5. Sort            — by calibrated severity, then ID, then URL
//
// Enrichment happens AFTER clustering so the cluster-merged finding
// gets the PoC built from its representative request, not from the
// first component.
func BakeResults(in types.Results) types.Results {
	out := in
	if len(in.Findings) == 0 {
		return out
	}

	merged := make(map[string]types.Finding, len(in.Findings))
	for _, f := range in.Findings {
		nf := normalizeFinding(f, in.ScanTarget)
		k := dedupeKey(nf)
		if cur, ok := merged[k]; ok {
			merged[k] = mergeFinding(cur, nf)
		} else {
			merged[k] = nf
		}
	}

	out.Findings = out.Findings[:0]
	for _, f := range merged {
		out.Findings = append(out.Findings, f)
	}
	out.Findings = clusterFindings(out.Findings)

	// --- Round-5 enrichment pass ---
	for i := range out.Findings {
		out.Findings[i] = enrichFinding(out.Findings[i])
	}

	// Sort order: severity → confidence (desc) → uniqueness
	// (fewer-evidence items first, since they represent specific single
	// hits rather than aggregated clusters) → vuln ID → URL.
	sort.Slice(out.Findings, func(i, j int) bool {
		a := out.Findings[i]
		b := out.Findings[j]
		if severityRank(a.Severity) != severityRank(b.Severity) {
			return severityRank(a.Severity) < severityRank(b.Severity)
		}
		if a.Verification.Confidence != b.Verification.Confidence {
			return a.Verification.Confidence > b.Verification.Confidence
		}
		if len(a.Evidence) != len(b.Evidence) {
			return len(a.Evidence) < len(b.Evidence)
		}
		if a.VulnerabilityID != b.VulnerabilityID {
			return a.VulnerabilityID < b.VulnerabilityID
		}
		if a.Request.URL != b.Request.URL {
			return a.Request.URL < b.Request.URL
		}
		return a.Description < b.Description
	})

	return out
}

// enrichFinding applies the three round-5 enhancements. Each step
// is independent — if references has no entry for this check, we
// simply skip that part without affecting the others.
func enrichFinding(f types.Finding) types.Finding {
	// 1. Severity calibration (may change f.Severity, records original).
	newSev, original := CalibrateSeverity(f)
	if original != "" {
		f.SeverityOriginal = original
	}
	f.Severity = newSev

	// 2. External references + impact narrative + enhanced remediation.
	if info := references.Lookup(f.VulnerabilityID); info.Impact != "" || len(info.References) > 0 {
		if info.Impact != "" || info.CVSSBase > 0 {
			f.Impact = &types.Impact{
				Summary:  info.Impact,
				CVSSBase: info.CVSSBase,
			}
		}
		if len(info.References) > 0 {
			// Avoid duplicates if an earlier check already populated some.
			seen := map[string]struct{}{}
			for _, r := range f.References {
				seen[r.URL] = struct{}{}
			}
			for _, r := range info.References {
				if _, ok := seen[r.URL]; ok {
					continue
				}
				f.References = append(f.References, r)
			}
		}
		// Prefer the richer reference-pack remediation when the check
		// only supplied a one-liner.
		if info.Remediation != "" && len(f.Remediation) < len(info.Remediation) {
			f.Remediation = info.Remediation
		}
	}

	// 3. Reproduction artefacts (curl + raw HTTP + expected indicator).
	if repro := BuildReproduction(f); repro != nil {
		f.Repro = repro
	}

	return f
}

// ---------------------------------------------------------------------------
// Everything below this line is the pre-round-5 baking code, unchanged.
// ---------------------------------------------------------------------------

func clusterFindings(in []types.Finding) []types.Finding {
	if len(in) == 0 {
		return in
	}
	byCluster := map[string][]types.Finding{}
	unclustered := make([]types.Finding, 0, len(in))
	for _, f := range in {
		key, ok := clusterKey(f)
		if !ok {
			unclustered = append(unclustered, f)
			continue
		}
		byCluster[key] = append(byCluster[key], f)
	}

	out := make([]types.Finding, 0, len(unclustered)+len(byCluster))
	out = append(out, unclustered...)
	for key, group := range byCluster {
		if len(group) == 1 {
			out = append(out, group[0])
			continue
		}
		out = append(out, mergeCluster(key, group))
	}
	return out
}

func clusterKey(f types.Finding) (string, bool) {
	id := strings.ToUpper(strings.TrimSpace(f.VulnerabilityID))
	if id == "X-001" && looksLikePathReflectionXSS(f) {
		return "X-001:path-reflection-error-page", true
	}
	if id == "D-001" {
		// Group by (category + normalized base path) so e.g. every hit
		// against /server-info with varying query strings collapses to
		// one finding. Category keeps sensitive-file apart from admin-
		// interface even when paths happen to overlap.
		cat := discoveryCategory(f)
		base := normalizedBaseURL(f.Request.URL)
		return "D-001:" + cat + ":" + base, true
	}
	return "", false
}

// discoveryCategory reads the category label that the discovery check
// writes into evidence notes ("discovery category=sensitive-file" etc).
// Falls back to "uncategorized" so findings without the marker still
// cluster sensibly by URL.
func discoveryCategory(f types.Finding) string {
	for _, ev := range f.Evidence {
		if v := extractNoteValue(ev.Notes, "category"); v != "" {
			return v
		}
	}
	return "uncategorized"
}

// normalizedBaseURL drops the query string and trailing slash so
// /server-info?foo=1 and /server-info/ cluster together. Falls back
// to the raw URL if parsing fails.
func normalizedBaseURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u == nil {
		return strings.TrimRight(raw, "/")
	}
	host := strings.ToLower(u.Host)
	path := strings.TrimRight(u.Path, "/")
	if path == "" {
		path = "/"
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "" {
		return host + path
	}
	return scheme + "://" + host + path
}

func looksLikePathReflectionXSS(f types.Finding) bool {
	if !strings.Contains(strings.ToLower(f.Description), "context: text") {
		return false
	}
	blob := strings.ToLower(f.Description + " " + f.Request.URL)
	for _, ev := range f.Evidence {
		blob += " " + strings.ToLower(ev.Notes) + " " + strings.ToLower(ev.Snippet)
	}
	return strings.Contains(blob, "unexpected path")
}

func mergeCluster(cluster string, group []types.Finding) types.Finding {
	switch {
	case strings.HasPrefix(cluster, "D-001:"):
		return mergeDiscoveryCluster(cluster, group)
	default:
		return mergePathReflectionCluster(group)
	}
}

func mergePathReflectionCluster(group []types.Finding) types.Finding {
	base := group[0]
	urls := make([]string, 0, len(group))
	urlSeen := map[string]struct{}{}
	allEvidence := make([]types.Evidence, 0, len(group)*2)
	for _, f := range group {
		u := strings.TrimSpace(f.Request.URL)
		if u != "" {
			if _, ok := urlSeen[u]; !ok {
				urlSeen[u] = struct{}{}
				urls = append(urls, u)
			}
		}
		allEvidence = append(allEvidence, f.Evidence...)
		base = mergeFinding(base, f)
	}
	sort.Strings(urls)
	base.Description = "Global Issue: Path Reflection XSS (found on " + strconv.Itoa(len(urls)) + " endpoints)"
	base.Verification.Method = strings.Trim(base.Verification.Method+"+clustered-root-cause", "+")

	summary := types.Evidence{
		Step:    "summary",
		Title:   "Cluster Summary",
		URL:     base.Request.URL,
		Notes:   "root_cause=path-reflection-error-page affected_endpoints=" + strconv.Itoa(len(urls)),
		Snippet: strings.Join(sampleStrings(urls, 5), ", "),
	}
	evOut := []types.Evidence{summary}
	evOut = append(evOut, sampleEvidence(allEvidence, 3)...)
	base.Evidence = evOut
	return base
}

// mergeDiscoveryCluster collapses multiple D-001 findings that share
// (category, base-path) into a single finding. The merged finding
// keeps the highest severity seen in the group, lists every distinct
// URL as an evidence row, and puts a one-line summary up top so the
// operator can see the aggregate at a glance.
func mergeDiscoveryCluster(cluster string, group []types.Finding) types.Finding {
	category := clusterCategoryFromKey(cluster)

	base := group[0]
	urls := make([]string, 0, len(group))
	urlSeen := map[string]struct{}{}
	for _, f := range group {
		u := strings.TrimSpace(f.Request.URL)
		if u != "" {
			if _, ok := urlSeen[u]; !ok {
				urlSeen[u] = struct{}{}
				urls = append(urls, u)
			}
		}
		base = mergeFinding(base, f)
	}
	sort.Strings(urls)

	basePath := clusterBasePathFromKey(cluster)
	if len(urls) > 1 {
		base.Description = "Discovery cluster: " + humanizeCategory(category) +
			" at " + basePath + " (" + strconv.Itoa(len(urls)) + " variants)"
	} else {
		base.Description = "Discovery: " + humanizeCategory(category) + " at " + basePath
	}
	base.Verification.Method = strings.Trim(base.Verification.Method+"+grouped-by-base-path", "+")

	evOut := make([]types.Evidence, 0, len(urls)+1)
	evOut = append(evOut, types.Evidence{
		Step:    "summary",
		Title:   "Discovery Cluster",
		URL:     base.Request.URL,
		Notes:   "category=" + category + " base=" + basePath + " variants=" + strconv.Itoa(len(urls)),
		Snippet: strings.Join(sampleStrings(urls, 5), ", "),
	})
	// One concise evidence row per distinct URL, capped so huge clusters
	// don't swamp the renderer.
	for i, u := range urls {
		if i >= 20 {
			evOut = append(evOut, types.Evidence{
				Step:  "evidence",
				Title: "…",
				Notes: "truncated: " + strconv.Itoa(len(urls)-20) + " more variants omitted",
			})
			break
		}
		evOut = append(evOut, types.Evidence{
			Step:  "evidence",
			Title: "Discovered variant",
			URL:   u,
		})
	}
	base.Evidence = evOut
	return base
}

// clusterCategoryFromKey extracts the category segment from a
// "D-001:<category>:<base>" cluster key.
func clusterCategoryFromKey(key string) string {
	trimmed := strings.TrimPrefix(key, "D-001:")
	i := strings.Index(trimmed, ":")
	if i < 0 {
		return trimmed
	}
	return trimmed[:i]
}

// clusterBasePathFromKey extracts the base URL segment from a
// "D-001:<category>:<base>" cluster key.
func clusterBasePathFromKey(key string) string {
	trimmed := strings.TrimPrefix(key, "D-001:")
	i := strings.Index(trimmed, ":")
	if i < 0 || i == len(trimmed)-1 {
		return ""
	}
	return trimmed[i+1:]
}

// humanizeCategory turns an internal category label into something
// presentable in a finding description.
func humanizeCategory(cat string) string {
	switch cat {
	case "sensitive-file":
		return "Sensitive file exposed"
	case "sensitive-file-restricted":
		return "Sensitive file present (restricted)"
	case "admin-interface":
		return "Admin / management interface"
	case "admin-interface-restricted":
		return "Admin / management interface (restricted)"
	}
	return cat
}

func sampleEvidence(in []types.Evidence, n int) []types.Evidence {
	if n <= 0 || len(in) == 0 {
		return nil
	}
	out := make([]types.Evidence, 0, n)
	seen := map[string]struct{}{}
	for _, e := range in {
		k := strings.Join([]string{e.Step, e.Title, e.URL, e.Notes}, "|")
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, e)
		if len(out) >= n {
			break
		}
	}
	return out
}

func sampleStrings(in []string, n int) []string {
	if n <= 0 || len(in) == 0 {
		return nil
	}
	if len(in) <= n {
		return in
	}
	return in[:n]
}

func normalizeFinding(f types.Finding, target string) types.Finding {
	f.VulnerabilityID = strings.TrimSpace(f.VulnerabilityID)
	f.Severity = strings.ToUpper(strings.TrimSpace(f.Severity))
	if f.Severity == "" {
		f.Severity = "INFO"
	}
	f.Description = strings.TrimSpace(f.Description)
	f.Remediation = strings.TrimSpace(f.Remediation)
	if strings.TrimSpace(f.Request.URL) == "" {
		f.Request.URL = target
	}
	f.Verification.Status = strings.ToLower(strings.TrimSpace(f.Verification.Status))
	if f.Verification.Status == "" {
		f.Verification.Status = "unverified"
	}
	f.Verification.Method = strings.TrimSpace(f.Verification.Method)
	for i := range f.Evidence {
		f.Evidence[i].Step = strings.ToLower(strings.TrimSpace(f.Evidence[i].Step))
		f.Evidence[i].Title = strings.TrimSpace(f.Evidence[i].Title)
		f.Evidence[i].URL = strings.TrimSpace(f.Evidence[i].URL)
		f.Evidence[i].Snippet = strings.TrimSpace(f.Evidence[i].Snippet)
		f.Evidence[i].Notes = strings.TrimSpace(f.Evidence[i].Notes)
		if f.Evidence[i].URL == "" {
			f.Evidence[i].URL = f.Request.URL
		}
	}
	return f
}

func dedupeKey(f types.Finding) string {
	return strings.Join([]string{
		f.VulnerabilityID,
		f.Request.URL,
		f.Description,
	}, "|")
}

func mergeFinding(a, b types.Finding) types.Finding {
	out := a
	if severityRank(b.Severity) < severityRank(out.Severity) {
		out.Severity = b.Severity
	}
	if b.Remediation != "" && out.Remediation == "" {
		out.Remediation = b.Remediation
	}
	if verificationRank(b.Verification.Status) > verificationRank(out.Verification.Status) {
		out.Verification.Status = b.Verification.Status
	}
	if b.Verification.Confidence > out.Verification.Confidence {
		out.Verification.Confidence = b.Verification.Confidence
	}
	if out.Verification.Method == "" && b.Verification.Method != "" {
		out.Verification.Method = b.Verification.Method
	}
	if b.Verification.Method != "" && out.Verification.Method != b.Verification.Method {
		out.Verification.Method = out.Verification.Method + "+" + b.Verification.Method
	}

	seen := map[string]struct{}{}
	ev := make([]types.Evidence, 0, len(a.Evidence)+len(b.Evidence))
	for _, e := range append(a.Evidence, b.Evidence...) {
		k := strings.Join([]string{e.Step, e.Title, e.URL, e.Notes, e.Snippet}, "|")
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		ev = append(ev, e)
	}
	out.Evidence = ev

	if out.TimeDiscovered.IsZero() || (!b.TimeDiscovered.IsZero() && b.TimeDiscovered.Before(out.TimeDiscovered)) {
		out.TimeDiscovered = b.TimeDiscovered
	}
	if out.TimeDiscovered.IsZero() {
		out.TimeDiscovered = time.Now()
	}

	return out
}

func verificationRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "verified":
		return 3
	case "suspected":
		return 2
	case "unverified":
		return 1
	default:
		return 0
	}
}

func severityRank(sev string) int {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "CRITICAL":
		return 1
	case "HIGH":
		return 2
	case "MEDIUM":
		return 3
	case "LOW":
		return 4
	case "INFO":
		return 5
	default:
		return 6
	}
}
