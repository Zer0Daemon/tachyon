package report

import (
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Zer0Daemon/tachyon/internal/report/references"
	"github.com/Zer0Daemon/tachyon/types"
)

// maxEvidencePerFinding caps the number of evidence rows kept on a
// merged finding. The renderers paginate, but past ~20 the operator
// is reading variants of the same proof, not new information. The
// prioritisation pass picks the strongest, most diverse rows so the
// top of the list always surfaces the most actionable evidence first.
const maxEvidencePerFinding = 20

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

	// Group by (vulnID + normalized URL + location + parameter +
	// signal type / context). Findings with different signals or
	// contexts are kept separate even when the URL/param match,
	// because they evidence distinct vulnerabilities.
	type bucket struct {
		f     types.Finding
		count int
	}
	merged := make(map[string]*bucket, len(in.Findings))
	order := make([]string, 0, len(in.Findings))
	for _, f := range in.Findings {
		nf := normalizeFinding(f, in.ScanTarget)
		k := dedupeKey(nf)
		if cur, ok := merged[k]; ok {
			cur.f = mergeFinding(cur.f, nf)
			cur.count++
		} else {
			merged[k] = &bucket{f: nf, count: 1}
			order = append(order, k)
		}
	}

	out.Findings = out.Findings[:0]
	for _, k := range order {
		b := merged[k]
		f := b.f
		f.Evidence = prioritizeEvidence(f.Evidence, maxEvidencePerFinding)
		if b.count > 1 {
			f.Description = appendVariantCount(f.Description, b.count)
		}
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

	// 4. Context-aware confidence calibration. Runs last so it sees
	//    the merged evidence list and the calibrated severity.
	f = applyConfidenceCalibration(f)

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

// dedupeKey groups findings that evidence the same underlying issue.
// Two findings share a key only when ALL of these match:
//
//   - vulnerability ID
//   - normalized URL (scheme + host + path; query stripped)
//   - location (HTTP method + body type, e.g. "GET-query",
//     "POST-form-body", "POST-json-body")
//   - injected parameter
//   - signal type / context — XSS reflected/stored/DOM + html context
//     (script/attribute/text/url-attribute/...), SSRF direct/blind/
//     metadata, SQLi error-signature/boolean/time-based, etc.
//
// The signal/context segment is the load-bearing one: a reflected XSS
// in a `script` block is a different finding from a reflected XSS in
// an `attribute` value on the same param/URL — different exploitation
// path, different remediation guidance — so they MUST NOT be merged.
// Same logic for SSRF where blind (OOB-only) and direct (metadata
// fingerprint) carry very different impact signals.
func dedupeKey(f types.Finding) string {
	return strings.Join([]string{
		strings.ToUpper(strings.TrimSpace(f.VulnerabilityID)),
		normalizedBaseURL(f.Request.URL),
		findingLocation(f),
		findingParameter(f),
		findingSignal(f),
	}, "|")
}

// findingLocation labels where the injection point lives — query
// string, form body, JSON body, header, etc. Distinct locations are
// distinct findings even on the same URL/param: many apps sanitise
// query input but pass POST bodies straight to the renderer.
func findingLocation(f types.Finding) string {
	method := strings.ToUpper(strings.TrimSpace(f.Request.Method))
	if method == "" {
		method = "GET"
	}
	bodyType := ""
	for _, ev := range f.Evidence {
		if v := extractNoteValue(ev.Notes, "body_type"); v != "" {
			bodyType = strings.ToLower(v)
			break
		}
	}
	switch {
	case method == "POST" && bodyType == "json":
		return "POST-json-body"
	case method == "POST" && bodyType == "form":
		return "POST-form-body"
	case method == "POST":
		return "POST-body"
	default:
		return method + "-query"
	}
}

// findingParameter returns the injected parameter for grouping. We
// prefer the structured Request.InjectedParam, falling back to a
// `param=...` value in evidence notes for checks that don't populate
// the field yet. Empty string means "no parameter" (e.g. discovery
// hits) and is itself a valid grouping bucket.
func findingParameter(f types.Finding) string {
	if v := strings.TrimSpace(f.Request.InjectedParam); v != "" {
		return strings.ToLower(v)
	}
	for _, ev := range f.Evidence {
		if v := extractNoteValue(ev.Notes, "param"); v != "" {
			return strings.ToLower(v)
		}
	}
	return ""
}

// findingSignal classifies the detection signal and execution context
// so distinct vulnerability shapes don't collapse. Returns a stable,
// canonicalised string scoped per vuln family:
//
//	X-001  →  "<reflected|stored|dom>:<html|attribute|script|url-attribute|...>"
//	S-003  →  "<direct|blind|metadata>"
//	SS-001 →  "metadata:<provider>"
//	S-001  →  composite of error-signature/boolean/time-based/...
//
// Other check IDs fall back to the verification method, lower-cased
// and stripped of whitespace, so distinct evidence pathways still
// cluster sensibly without bespoke handling.
func findingSignal(f types.Finding) string {
	id := strings.ToUpper(strings.TrimSpace(f.VulnerabilityID))
	switch id {
	case "X-001":
		return xssSignal(f)
	case "S-003":
		return ssrfSignal(f)
	case "SS-001":
		return metadataSignal(f)
	}
	method := strings.ToLower(strings.TrimSpace(f.Verification.Method))
	method = strings.ReplaceAll(method, " ", "")
	return method
}

// xssSignal returns "<kind>:<context>" for an XSS finding. Kind is
// one of reflected / stored / dom (defaulting to "reflected" since
// the current X-001 path is reflection-only). Context is the HTML
// classification embedded in the evidence notes by classifyHTMLContext
// — script/attribute-*/text/url-attribute/comment.
func xssSignal(f types.Finding) string {
	kind := "reflected"
	method := strings.ToLower(f.Verification.Method)
	desc := strings.ToLower(f.Description)
	switch {
	case strings.Contains(method, "stored") || strings.Contains(desc, "stored"):
		kind = "stored"
	case strings.Contains(method, "dom") || strings.Contains(desc, "dom"):
		kind = "dom"
	}

	ctxKind := ""
	for _, ev := range f.Evidence {
		if v := extractNoteValue(ev.Notes, "context"); v != "" {
			ctxKind = strings.ToLower(v)
			break
		}
	}
	if ctxKind == "" {
		// Try to pull from description ("Context: text").
		if i := strings.Index(desc, "context:"); i >= 0 {
			rest := strings.TrimSpace(desc[i+len("context:"):])
			end := strings.IndexAny(rest, ",) ")
			if end > 0 {
				ctxKind = strings.TrimSpace(rest[:end])
			} else {
				ctxKind = rest
			}
		}
	}
	if ctxKind == "" {
		ctxKind = "unknown"
	}
	return kind + ":" + ctxKind
}

// ssrfSignal classifies an S-003 finding as direct (response-side
// connect-error echo), blind (OOB callback only), or metadata
// (loopback/metadata target labelled in evidence). The label note
// the SSRF check writes ("loopback-ipv4", "loopback-hostname",
// "cloud-metadata") drives the metadata sub-classification.
func ssrfSignal(f types.Finding) string {
	method := strings.ToLower(f.Verification.Method)
	if strings.Contains(method, "oob") || strings.Contains(method, "out-of-band") {
		return "blind"
	}
	for _, ev := range f.Evidence {
		if v := extractNoteValue(ev.Notes, "target"); v != "" {
			lower := strings.ToLower(v)
			if strings.Contains(lower, "metadata") {
				return "metadata"
			}
			return "direct:" + lower
		}
	}
	return "direct"
}

// metadataSignal classifies an SS-001 finding by cloud provider so
// AWS-IMDS hits and GCP-metadata hits remain distinct findings even
// when the same param drives both probes.
func metadataSignal(f types.Finding) string {
	for _, ev := range f.Evidence {
		if v := extractNoteValue(ev.Notes, "provider"); v != "" {
			return "metadata:" + strings.ToLower(v)
		}
	}
	return "metadata"
}

// appendVariantCount adds the "(N variants detected)" badge to a
// description, replacing any pre-existing badge so the count stays
// accurate when bake runs more than once on the same input.
func appendVariantCount(desc string, n int) string {
	if n <= 1 {
		return desc
	}
	desc = strings.TrimSpace(desc)
	if i := strings.LastIndex(desc, "("); i >= 0 && strings.HasSuffix(desc, "variants detected)") {
		desc = strings.TrimSpace(desc[:i])
	}
	return fmt.Sprintf("%s (%d variants detected)", desc, n)
}

// prioritizeEvidence orders rows so the strongest, most diverse
// proofs render first, then trims to `cap` entries. The renderer
// shows the head of the slice; this is what the operator reads.
//
// Ranking:
//
//   - executed / time-based / metadata signals beat reflection-only
//   - "summary" rows are pinned to the front so cluster summaries
//     stay visible
//   - "confirm" / "trigger" outrank "base" rows (proof beats baseline)
//   - higher status codes break ties between otherwise-equal rows
//   - within equal weight, prefer payload diversity — once a payload
//     is represented, additional rows with the same payload drop in
//     priority so the top of the list shows distinct attacks
func prioritizeEvidence(in []types.Evidence, cap int) []types.Evidence {
	if cap <= 0 || len(in) == 0 {
		return in
	}

	type ranked struct {
		ev      types.Evidence
		weight  int
		idx     int
		payload string
	}
	ranks := make([]ranked, 0, len(in))
	for i, ev := range in {
		ranks = append(ranks, ranked{
			ev:      ev,
			weight:  evidenceStrength(ev),
			idx:     i,
			payload: extractNoteValue(ev.Notes, "payload"),
		})
	}

	sort.SliceStable(ranks, func(i, j int) bool {
		if ranks[i].weight != ranks[j].weight {
			return ranks[i].weight > ranks[j].weight
		}
		// Pin "summary" first within equal weight so cluster headers
		// sit at the top of the rendered evidence block.
		ai, bi := ranks[i].ev.Step == "summary", ranks[j].ev.Step == "summary"
		if ai != bi {
			return ai
		}
		// Higher status codes (5xx > 4xx > 2xx) tend to indicate the
		// more interesting probe — sort them ahead of plain 200s.
		if ranks[i].ev.StatusCode != ranks[j].ev.StatusCode {
			return ranks[i].ev.StatusCode > ranks[j].ev.StatusCode
		}
		return ranks[i].idx < ranks[j].idx
	})

	out := make([]types.Evidence, 0, cap)
	seenPayload := map[string]struct{}{}
	deferred := make([]ranked, 0, len(ranks))
	for _, r := range ranks {
		if len(out) >= cap {
			break
		}
		if r.payload != "" {
			if _, dup := seenPayload[r.payload]; dup {
				deferred = append(deferred, r)
				continue
			}
			seenPayload[r.payload] = struct{}{}
		}
		out = append(out, r.ev)
	}
	// Fill remaining capacity with deferred rows so we don't drop
	// signal entirely when every row shares a payload.
	for _, r := range deferred {
		if len(out) >= cap {
			break
		}
		out = append(out, r.ev)
	}
	return out
}

// evidenceStrength scores a row by how strong the underlying signal
// is. The numbers don't have units; only the ordering matters.
//
//	100  summary headers (cluster overview)
//	 90  time-based / sleep proof (DB executed our payload)
//	 85  headless execution / alert fired
//	 80  metadata fingerprint (verified backend fetch)
//	 75  connect-error echo / OOB callback (verified)
//	 65  double-reflection or boolean confirm
//	 50  single reflection / status-flip
//	 40  unverified or info-only signals
//	 20  base / baseline rows
func evidenceStrength(ev types.Evidence) int {
	step := strings.ToLower(strings.TrimSpace(ev.Step))
	notes := strings.ToLower(ev.Notes)
	if step == "summary" {
		return 100
	}

	switch {
	case strings.Contains(notes, "time-based"),
		strings.Contains(notes, "sleep"),
		strings.Contains(notes, "pg_sleep"),
		strings.Contains(notes, "waitfor delay"):
		return 90
	case strings.Contains(notes, "headless-alert"),
		strings.Contains(notes, "headless-execution"),
		strings.Contains(notes, "headless-dom"),
		strings.Contains(notes, "executed"):
		return 85
	case strings.Contains(notes, "matched_fingerprint"),
		strings.Contains(notes, "fingerprint"),
		strings.Contains(notes, "metadata"):
		return 80
	case strings.Contains(notes, "connect-error"),
		strings.Contains(notes, "matched_fragment"),
		strings.Contains(notes, "oob"),
		strings.Contains(notes, "callback"):
		return 75
	case strings.Contains(notes, "double-reflection"),
		strings.Contains(notes, "boolean"),
		strings.Contains(notes, "directional"):
		return 65
	}

	switch step {
	case "confirm":
		return 70
	case "trigger":
		return 60
	case "evidence":
		return 50
	case "base":
		return 20
	}
	if strings.Contains(notes, "did not execute") || strings.Contains(notes, "reflection-only") {
		return 40
	}
	return 50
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
