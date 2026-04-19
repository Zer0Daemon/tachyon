package report

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Zer0Daemon/tachyon/types"
)

// BakeResults normalizes, deduplicates, merges, and sorts findings before output.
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

	sort.Slice(out.Findings, func(i, j int) bool {
		a := out.Findings[i]
		b := out.Findings[j]
		if severityRank(a.Severity) != severityRank(b.Severity) {
			return severityRank(a.Severity) < severityRank(b.Severity)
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
	// Cluster repeated reflected-path error-page XSS as one global issue.
	if id == "X-001" && looksLikePathReflectionXSS(f) {
		return "X-001:path-reflection-error-page", true
	}
	return "", false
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

	// Keep concise evidence: one summary + up to 3 representative evidence entries.
	summary := types.Evidence{
		Step:   "summary",
		Title:  "Cluster Summary",
		URL:    base.Request.URL,
		Notes:  "root_cause=path-reflection-error-page affected_endpoints=" + strconv.Itoa(len(urls)),
		Snippet: strings.Join(sampleStrings(urls, 5), ", "),
	}
	evOut := []types.Evidence{summary}
	evOut = append(evOut, sampleEvidence(allEvidence, 3)...)
	base.Evidence = evOut
	return base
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
	// Keep strongest verification.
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

	// Merge evidence with dedupe.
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

	// Keep earliest discovery time.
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

