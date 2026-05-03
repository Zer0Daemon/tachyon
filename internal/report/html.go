package report

import (
	"bytes"
	"fmt"
	"html/template"
	"sort"
	"strings"
	"time"

	"github.com/Zer0Daemon/tachyon/types"
)

// htmlFinding is a single rendered occurrence of a vulnerability — one
// row in a grouped card. Multiple htmlFindings sharing a Vulnerability
// ID + Severity collapse into a single htmlFindingGroup so the report
// doesn't repeat long URLs across near-identical instances.
type htmlFinding struct {
	ID          string
	Severity    string
	SevLower    string
	Description string
	Remediation string
	URL         string
	Verified    string
	Confidence  float64
	Evidence    []types.Evidence

	// Pentest-style narrative sections, rendered above evidence.
	Summary string
	Impact  string
	Fix     string

	// ChainOrigin, when non-nil, flags a finding as produced by
	// the attack-chaining follow-up phase. Template renders a
	// compact "from source (depth=N, parent=ID)" badge.
	ChainOrigin *types.ChainOrigin
}

// htmlFindingGroup bundles all instances of a single VulnerabilityID
// inside one severity section. Primary holds the highest-confidence
// instance and supplies the title / narrative; Variants lists the
// remaining instances (other affected URLs / evidence).
type htmlFindingGroup struct {
	ID          string
	Severity    string
	SevLower    string
	Title       string
	Endpoints   int
	Variants    int  // len(Variants), pre-computed for templating
	AutoExpand  bool // CRITICAL/HIGH groups render expanded by default
	Primary     htmlFinding
	OtherURLs   []string      // unique extra URLs (not the primary's)
	AllEvidence []evidenceRow // every evidence item across instances
}

// evidenceRow is one rendered evidence line, decorated with the URL
// of the instance it came from so collapsed groups don't lose the
// per-URL context.
type evidenceRow struct {
	InstanceURL string
	Evidence    types.Evidence
}

type htmlSeverityGroup struct {
	Severity   string // display label (e.g. "HIGH")
	SevLower   string // anchor-safe (e.g. "high")
	Count      int    // total instances (sum of Endpoints across groups)
	GroupCount int    // number of distinct vuln IDs in this severity
	AutoExpand bool   // open <details> by default for actionable severities
	Groups     []htmlFindingGroup
}

type htmlSeverityCount struct {
	Severity string
	SevLower string
	Count    int
	Active   bool // at least one finding in this bucket — drives nav visibility
}

// htmlMetadataRow is a single key/value line in the metadata block.
// Empty Value rows are filtered by the renderer so the block stays
// tight when stats are sparse.
type htmlMetadataRow struct {
	Label string
	Value string
}

// htmlRiskScore is the computed risk indicator at the top of the
// report. Score is 0..10; Label is one of "None", "Low", "Medium",
// "High", "Critical"; SevLower drives the colour of the score chip.
type htmlRiskScore struct {
	Score    float64
	Label    string
	SevLower string
	Message  string
}

// Display order for severity sections. CRITICAL and HIGH auto-expand;
// everything else stays collapsed by default to keep the top of the
// report scannable.
var htmlSeverityOrder = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}

func ToHTML(results types.Results) ([]byte, error) {
	items := make([]htmlFinding, 0, len(results.Findings))
	for _, f := range results.Findings {
		url := f.Request.URL
		if url == "" {
			url = results.ScanTarget
		}
		sev := strings.ToUpper(strings.TrimSpace(f.Severity))
		if sev == "" {
			sev = "INFO"
		}
		s := BuildSummarySections(f)
		items = append(items, htmlFinding{
			ID:          f.VulnerabilityID,
			Severity:    sev,
			SevLower:    strings.ToLower(sev),
			Description: f.Description,
			Remediation: f.Remediation,
			URL:         url,
			Verified:    f.Verification.Status,
			Confidence:  f.Verification.Confidence,
			Evidence:    f.Evidence,
			Summary:     s.Summary,
			Impact:      s.Impact,
			Fix:         s.Fix,
			ChainOrigin: f.ChainOrigin,
		})
	}

	// Sort: severity → confidence (desc) → uniqueness (fewer-evidence
	// first) → vuln ID → URL. Mirrors BakeResults so the rendered
	// order is stable and meaningful for quick triage.
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if htmlSeverityRank(a.Severity) != htmlSeverityRank(b.Severity) {
			return htmlSeverityRank(a.Severity) < htmlSeverityRank(b.Severity)
		}
		if a.Confidence != b.Confidence {
			return a.Confidence > b.Confidence
		}
		if len(a.Evidence) != len(b.Evidence) {
			return len(a.Evidence) < len(b.Evidence)
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.URL < b.URL
	})

	groups := make([]htmlSeverityGroup, 0, len(htmlSeverityOrder))
	counters := make([]htmlSeverityCount, 0, len(htmlSeverityOrder))
	for _, sev := range htmlSeverityOrder {
		bucket := make([]htmlFinding, 0)
		for _, it := range items {
			if it.Severity == sev {
				bucket = append(bucket, it)
			}
		}
		counters = append(counters, htmlSeverityCount{
			Severity: sev,
			SevLower: strings.ToLower(sev),
			Count:    len(bucket),
			Active:   len(bucket) > 0,
		})
		if len(bucket) == 0 {
			continue
		}
		findingGroups := groupByVulnID(bucket, sev)
		autoExpand := sev == "CRITICAL" || sev == "HIGH"
		for i := range findingGroups {
			findingGroups[i].AutoExpand = autoExpand
		}
		groups = append(groups, htmlSeverityGroup{
			Severity:   sev,
			SevLower:   strings.ToLower(sev),
			Count:      len(bucket),
			GroupCount: len(findingGroups),
			AutoExpand: autoExpand,
			Groups:     findingGroups,
		})
	}

	risk := computeRiskScore(counters)
	metadata := buildMetadata(results)

	tpl, err := template.New("report").Funcs(template.FuncMap{
		"renderSnippet": renderSnippet,
		"redactNotes":   renderNotes,
	}).Parse(htmlTemplate)
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	err = tpl.Execute(&buf, map[string]any{
		"Target":   results.ScanTarget,
		"RunDate":  results.RunDate,
		"Now":      time.Now().Format(time.RFC3339),
		"Groups":   groups,
		"Counters": counters,
		"Count":    len(items),
		"Risk":     risk,
		"Metadata": metadata,
	})
	if err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func htmlSeverityRank(sev string) int {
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
	}
	return 6
}

// groupByVulnID collapses findings sharing the same VulnerabilityID
// into one card per ID. Within a group, the first finding (post-sort)
// is the Primary — its narrative drives the card. Other URLs and all
// evidence rows are kept on the group so the reader can still see
// each affected endpoint without skimming through duplicate cards.
func groupByVulnID(bucket []htmlFinding, sev string) []htmlFindingGroup {
	if len(bucket) == 0 {
		return nil
	}
	type accum struct {
		primary    htmlFinding
		urls       []string
		seenURL    map[string]bool
		evidence   []evidenceRow
		instances  int
	}
	order := make([]string, 0)
	byID := make(map[string]*accum)
	for _, f := range bucket {
		key := f.ID
		if key == "" {
			// Fall back to URL so anonymous findings don't all
			// merge into one giant group.
			key = "url:" + f.URL
		}
		a, ok := byID[key]
		if !ok {
			a = &accum{primary: f, seenURL: map[string]bool{}}
			byID[key] = a
			order = append(order, key)
		}
		a.instances++
		if f.URL != "" && f.URL != a.primary.URL && !a.seenURL[f.URL] {
			a.urls = append(a.urls, f.URL)
			a.seenURL[f.URL] = true
		}
		for _, ev := range f.Evidence {
			a.evidence = append(a.evidence, evidenceRow{
				InstanceURL: f.URL,
				Evidence:    ev,
			})
		}
	}

	out := make([]htmlFindingGroup, 0, len(order))
	for _, key := range order {
		a := byID[key]
		title := groupTitle(a.primary)
		out = append(out, htmlFindingGroup{
			ID:          a.primary.ID,
			Severity:    sev,
			SevLower:    strings.ToLower(sev),
			Title:       title,
			Endpoints:   a.instances,
			Variants:    len(a.urls),
			Primary:     a.primary,
			OtherURLs:   a.urls,
			AllEvidence: a.evidence,
		})
	}
	return out
}

// groupTitle picks a short human-readable label for the card header.
// Prefers the first line of Summary (already short, written in prose)
// and falls back to the raw Description, then the vuln ID.
func groupTitle(f htmlFinding) string {
	for _, candidate := range []string{f.Summary, f.Description} {
		if line := firstNonEmptyLine(candidate); line != "" {
			return line
		}
	}
	return f.ID
}

func firstNonEmptyLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			return line
		}
	}
	return ""
}

// computeRiskScore summarises the run as a single 0..10 figure plus
// a label and one-line message. The weighting (Critical heavy, Info
// barely contributing) matches industry-standard pentest scoring —
// one Critical alone is enough to push the report into the High band.
func computeRiskScore(counters []htmlSeverityCount) htmlRiskScore {
	weights := map[string]float64{
		"CRITICAL": 10,
		"HIGH":     6,
		"MEDIUM":   3,
		"LOW":      1,
		"INFO":     0.2,
	}
	var (
		score    float64
		critical int
		high     int
		medium   int
		low      int
		info     int
		total    int
	)
	for _, c := range counters {
		w := weights[c.Severity]
		// Diminishing returns: first instance counts fully, subsequent
		// ones contribute log-style so a noisy Info bucket doesn't
		// drown a single Critical.
		for i := 0; i < c.Count; i++ {
			score += w / float64(1+i)
		}
		switch c.Severity {
		case "CRITICAL":
			critical = c.Count
		case "HIGH":
			high = c.Count
		case "MEDIUM":
			medium = c.Count
		case "LOW":
			low = c.Count
		case "INFO":
			info = c.Count
		}
		total += c.Count
	}
	if score > 10 {
		score = 10
	}
	if total == 0 {
		return htmlRiskScore{
			Score:    0,
			Label:    "None",
			SevLower: "info",
			Message:  "No findings reported. Either the scan was clean or coverage was limited — review the methodology section before relying on this result.",
		}
	}

	label, sevLower, message := "Info", "info", ""
	switch {
	case critical > 0:
		label, sevLower = "Critical", "critical"
		message = "Critical vulnerabilities detected requiring immediate attention. Treat this report as an active incident: prioritise remediation of every Critical finding before the next deploy."
	case high > 0:
		label, sevLower = "High", "high"
		message = "High-severity issues identified. These represent material risk to the application and should be remediated as part of the next release cycle."
	case medium > 0:
		label, sevLower = "Medium", "medium"
		message = "Medium-severity findings present. Schedule fixes alongside other engineering work; none of the findings appear to allow direct compromise on their own."
	case low > 0:
		label, sevLower = "Low", "low"
		message = "Low-severity findings only. Address opportunistically; the application's security posture is acceptable but not hardened."
	default:
		label, sevLower = "Info", "info"
		message = "Informational findings only. No exploitable issues were identified by the automated scan."
	}

	// Provide a short composition hint when severities mix.
	parts := []string{}
	if critical > 0 {
		parts = append(parts, fmt.Sprintf("%d critical", critical))
	}
	if high > 0 {
		parts = append(parts, fmt.Sprintf("%d high", high))
	}
	if medium > 0 {
		parts = append(parts, fmt.Sprintf("%d medium", medium))
	}
	if low > 0 {
		parts = append(parts, fmt.Sprintf("%d low", low))
	}
	if info > 0 {
		parts = append(parts, fmt.Sprintf("%d info", info))
	}
	if len(parts) > 0 {
		message = strings.Join(parts, " · ") + " — " + message
	}

	return htmlRiskScore{
		Score:    score,
		Label:    label,
		SevLower: sevLower,
		Message:  message,
	}
}

// buildMetadata flattens scan-context fields into a list of label/value
// rows for the template. Empty values are skipped so the metadata
// block stays compact when stats aren't populated.
func buildMetadata(r types.Results) []htmlMetadataRow {
	rows := []htmlMetadataRow{
		{"Target", r.ScanTarget},
		{"Run date", r.RunDate},
	}
	if r.Stats == nil {
		return filterMetadata(rows)
	}
	s := r.Stats
	rows = append(rows,
		htmlMetadataRow{"Profile", s.Profile},
		htmlMetadataRow{"Duration", formatHTMLDuration(s.Duration)},
		htmlMetadataRow{"Requests", formatUint64(s.Requests)},
		htmlMetadataRow{"Endpoints (discovered)", formatNonZeroInt(s.EndpointsPhase1)},
		htmlMetadataRow{"Endpoints (scanned)", formatNonZeroInt(s.EndpointsPhase2)},
		htmlMetadataRow{"Endpoints (chained)", formatNonZeroInt(s.EndpointsChain)},
		htmlMetadataRow{"Chain depth", formatNonZeroInt(s.ChainMaxDepth)},
		htmlMetadataRow{"Chain targets", formatNonZeroInt(s.ChainTargets)},
		htmlMetadataRow{"Auth", s.AuthLabel},
	)
	if len(s.Features) > 0 {
		rows = append(rows, htmlMetadataRow{"Features", strings.Join(s.Features, ", ")})
	}
	return filterMetadata(rows)
}

func filterMetadata(rows []htmlMetadataRow) []htmlMetadataRow {
	out := rows[:0]
	for _, r := range rows {
		if strings.TrimSpace(r.Value) == "" {
			continue
		}
		out = append(out, r)
	}
	return out
}

func formatUint64(v uint64) string {
	if v == 0 {
		return ""
	}
	return fmt.Sprintf("%d", v)
}

func formatNonZeroInt(v int) string {
	if v == 0 {
		return ""
	}
	return fmt.Sprintf("%d", v)
}

// formatHTMLDuration mirrors the text-report formatter (seconds /
// "Xm Ys" / "Xh Ym") but lives here so the report package doesn't
// depend on the main package. Returns empty for zero so the metadata
// row is skipped.
func formatHTMLDuration(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	if d < time.Second {
		return "<1s"
	}
	d = d.Round(time.Second)
	h := d / time.Hour
	d -= h * time.Hour
	m := d / time.Minute
	d -= m * time.Minute
	s := d / time.Second
	switch {
	case h > 0:
		return fmt.Sprintf("%dh %dm", h, m)
	case m > 0:
		return fmt.Sprintf("%dm %ds", m, s)
	default:
		return fmt.Sprintf("%ds", s)
	}
}

const htmlTemplate = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Tachyon Security Report</title>
  <style>
    :root {
      --fg: #0f172a;
      --fg-soft: #334155;
      --dim: #64748b;
      --rule: #e2e8f0;
      --bg: #f8fafc;
      --card: #ffffff;
      --code-bg: #f1f5f9;
      --critical: #b91c1c;
      --critical-bg: #fee2e2;
      --critical-border: #fca5a5;
      --high: #c2410c;
      --high-bg: #ffedd5;
      --high-border: #fdba74;
      --medium: #a16207;
      --medium-bg: #fef3c7;
      --medium-border: #fcd34d;
      --low: #1d4ed8;
      --low-bg: #dbeafe;
      --low-border: #93c5fd;
      --info: #475569;
      --info-bg: #e2e8f0;
      --info-border: #cbd5e1;
    }
    * { box-sizing: border-box; }
    body { font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; margin: 0; color: var(--fg); background: var(--bg); line-height: 1.55; }
    .wrap { max-width: 1080px; margin: 0 auto; padding: 24px 28px 64px; }

    h1 { font-size: 24px; margin: 0 0 4px 0; letter-spacing: -0.01em; }
    h2 { font-size: 18px; margin: 0; letter-spacing: -0.01em; }
    .subtitle { color: var(--dim); font-size: 13px; margin-bottom: 18px; }

    /* Sticky nav */
    .topnav { position: sticky; top: 0; z-index: 5; background: rgba(248, 250, 252, 0.92); backdrop-filter: saturate(180%) blur(6px); border-bottom: 1px solid var(--rule); padding: 10px 0; margin-bottom: 18px; }
    .topnav-inner { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
    .topnav-title { font-weight: 700; font-size: 13px; letter-spacing: 0.04em; text-transform: uppercase; color: var(--dim); margin-right: 6px; }
    .navlink { display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; text-decoration: none; color: var(--fg); border: 1px solid var(--rule); background: var(--card); }
    .navlink .n { font-variant-numeric: tabular-nums; }
    .navlink.inactive { opacity: 0.45; cursor: default; }

    /* Executive summary */
    .exec { display: grid; grid-template-columns: 1.4fr 1fr; gap: 16px; margin-bottom: 22px; }
    .exec-block { background: var(--card); border: 1px solid var(--rule); border-radius: 12px; padding: 16px 18px; box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04); }
    .exec-block h3 { margin: 0 0 8px 0; font-size: 12px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--dim); font-weight: 700; }

    .risk-row { display: flex; align-items: baseline; gap: 10px; }
    .risk-score { font-size: 38px; font-weight: 700; font-variant-numeric: tabular-nums; line-height: 1; letter-spacing: -0.02em; }
    .risk-label { font-size: 14px; font-weight: 700; padding: 3px 10px; border-radius: 999px; }
    .risk-message { margin-top: 8px; color: var(--fg-soft); font-size: 13px; }

    .sev-cards { display: grid; grid-template-columns: repeat(5, 1fr); gap: 8px; margin-top: 4px; }
    .sev-card { border-radius: 10px; padding: 10px 8px; text-align: center; border: 1px solid; text-decoration: none; color: inherit; }
    .sev-card .n { display: block; font-size: 22px; font-weight: 700; line-height: 1; font-variant-numeric: tabular-nums; }
    .sev-card .l { display: block; font-size: 11px; font-weight: 700; letter-spacing: 0.06em; text-transform: uppercase; margin-top: 4px; }
    .sev-card.inactive { opacity: 0.45; }

    /* Metadata block */
    .meta-table { background: var(--card); border: 1px solid var(--rule); border-radius: 12px; padding: 8px 16px; margin-bottom: 22px; box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04); }
    .meta-table dl { display: grid; grid-template-columns: max-content 1fr; gap: 6px 18px; margin: 6px 0; }
    .meta-table dt { color: var(--dim); font-size: 12px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; align-self: center; }
    .meta-table dd { margin: 0; font-size: 13px; word-break: break-word; }

    /* Severity sections */
    .sev-section { background: var(--card); border: 1px solid var(--rule); border-radius: 12px; margin-bottom: 14px; overflow: hidden; box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04); }
    .sev-section > summary { cursor: pointer; list-style: none; padding: 14px 18px; display: flex; align-items: center; gap: 10px; }
    .sev-section > summary::-webkit-details-marker { display: none; }
    .sev-section > summary::before { content: "▸"; color: var(--dim); transition: transform 0.15s; font-size: 12px; width: 12px; display: inline-block; }
    .sev-section[open] > summary::before { content: "▾"; }
    .sev-section > summary h2 { font-weight: 700; }
    .sev-section .sev-meta { color: var(--dim); font-size: 12px; margin-left: auto; }
    .sev-section .sev-body { padding: 0 18px 18px; }

    /* Severity stripe per section */
    .sev-section[data-sev="critical"] { border-top: 3px solid var(--critical); }
    .sev-section[data-sev="high"]     { border-top: 3px solid var(--high); }
    .sev-section[data-sev="medium"]   { border-top: 3px solid var(--medium); }
    .sev-section[data-sev="low"]      { border-top: 3px solid var(--low); }
    .sev-section[data-sev="info"]     { border-top: 3px solid var(--info); }

    /* Finding cards */
    .card { border: 1px solid var(--rule); border-left: 4px solid var(--rule); border-radius: 10px; padding: 16px 18px; margin: 12px 0; background: var(--card); }
    .card.sev-critical { border-left-color: var(--critical); }
    .card.sev-high     { border-left-color: var(--high); }
    .card.sev-medium   { border-left-color: var(--medium); }
    .card.sev-low      { border-left-color: var(--low); }
    .card.sev-info     { border-left-color: var(--info); }

    .card-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 6px; }
    .card-title { font-weight: 700; font-size: 16px; flex-grow: 1; min-width: 50%; }
    .card-id { color: var(--dim); font-family: ui-monospace, "SF Mono", Menlo, monospace; font-size: 12px; }

    .badge { display: inline-flex; align-items: center; gap: 4px; padding: 2px 9px; border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: 0.03em; text-transform: uppercase; border: 1px solid transparent; }
    .badge-critical { background: var(--critical-bg); color: var(--critical); border-color: var(--critical-border); }
    .badge-high     { background: var(--high-bg);     color: var(--high);     border-color: var(--high-border); }
    .badge-medium   { background: var(--medium-bg);   color: var(--medium);   border-color: var(--medium-border); }
    .badge-low      { background: var(--low-bg);      color: var(--low);      border-color: var(--low-border); }
    .badge-info     { background: var(--info-bg);     color: var(--info);     border-color: var(--info-border); }
    .badge-neutral  { background: #f1f5f9; color: var(--fg-soft); border-color: var(--rule); }
    .badge-chain    { background: #ede9fe; color: #5b21b6; border-color: #ddd6fe; }

    .field { margin-top: 10px; }
    .field-label { display: block; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: var(--dim); margin-bottom: 3px; }
    .field-body { font-size: 13.5px; color: var(--fg); }
    .field-body code, .field-body .url { font-family: ui-monospace, "SF Mono", Menlo, monospace; font-size: 12.5px; word-break: break-all; }
    .url { color: var(--fg-soft); }

    .other-urls { margin-top: 4px; }
    .other-urls summary { cursor: pointer; font-size: 12px; color: var(--dim); }
    .other-urls summary::-webkit-details-marker { display: none; }
    .other-urls summary::before { content: "▸ "; }
    .other-urls[open] summary::before { content: "▾ "; }
    .other-urls ul { margin: 6px 0 0 0; padding-left: 16px; font-size: 12.5px; }
    .other-urls li { font-family: ui-monospace, "SF Mono", Menlo, monospace; word-break: break-all; color: var(--fg-soft); margin: 2px 0; }

    .evidence { margin-top: 10px; border: 1px solid var(--rule); border-radius: 8px; background: var(--bg); }
    .evidence > summary { cursor: pointer; padding: 8px 12px; font-size: 12px; font-weight: 600; color: var(--dim); }
    .evidence > summary::-webkit-details-marker { display: none; }
    .evidence > summary::before { content: "▸ "; color: var(--dim); }
    .evidence[open] > summary::before { content: "▾ "; }
    .evidence-body { padding: 6px 12px 12px; }
    .evidence-row { padding: 8px 0; border-top: 1px dashed var(--rule); }
    .evidence-row:first-child { border-top: 0; padding-top: 4px; }
    .evidence-row .small { font-size: 12px; color: var(--dim); }
    pre { white-space: pre-wrap; word-break: break-word; background: var(--code-bg); padding: 10px 12px; border-radius: 6px; border: 1px solid var(--rule); font-size: 12.5px; margin: 6px 0 0 0; line-height: 1.45; }
    mark.payload { background: #fde68a; padding: 0 2px; border-radius: 3px; }
    .small { color: var(--dim); font-size: 12px; }

    /* Quiet links inside the sticky nav for inactive severities */
    a.navlink:hover { background: var(--bg); }

    @media (max-width: 720px) {
      .exec { grid-template-columns: 1fr; }
      .sev-cards { grid-template-columns: repeat(5, 1fr); gap: 6px; }
      .meta-table dl { grid-template-columns: 1fr; }
    }
    @media print {
      body { background: #fff; }
      .topnav { display: none; }
      .sev-section, .card, .exec-block, .meta-table { box-shadow: none; }
      .evidence, details.sev-section, details.other-urls { open: open; }
      details { display: block; }
      details > summary { list-style: none; }
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <h1>Tachyon Security Report</h1>
      <div class="subtitle">{{ .Target }} &middot; generated {{ .Now }}</div>
    </header>

    <nav class="topnav" aria-label="Jump to severity">
      <div class="topnav-inner">
        <span class="topnav-title">Jump to</span>
        <a class="navlink" href="#summary"><span class="n">{{ .Count }}</span> Summary</a>
        {{ range .Counters }}
          {{ if .Active }}
            <a class="navlink" href="#sev-{{ .SevLower }}"><span class="n">{{ .Count }}</span> {{ .Severity }}</a>
          {{ else }}
            <span class="navlink inactive"><span class="n">0</span> {{ .Severity }}</span>
          {{ end }}
        {{ end }}
      </div>
    </nav>

    <section id="summary" class="exec">
      <div class="exec-block">
        <h3>Executive Summary</h3>
        <div class="risk-row">
          <div class="risk-score">{{ printf "%.1f" .Risk.Score }}</div>
          <span class="risk-label badge-{{ .Risk.SevLower }}">{{ .Risk.Label }} risk</span>
        </div>
        <div class="risk-message">{{ .Risk.Message }}</div>
      </div>
      <div class="exec-block">
        <h3>Findings by severity</h3>
        <div class="sev-cards">
          {{ range .Counters }}
            {{ if .Active }}
              <a class="sev-card badge-{{ .SevLower }}" href="#sev-{{ .SevLower }}">
                <span class="n">{{ .Count }}</span>
                <span class="l">{{ .Severity }}</span>
              </a>
            {{ else }}
              <span class="sev-card badge-{{ .SevLower }} inactive">
                <span class="n">0</span>
                <span class="l">{{ .Severity }}</span>
              </span>
            {{ end }}
          {{ end }}
        </div>
      </div>
    </section>

    {{ if .Metadata }}
    <section class="meta-table" aria-label="Scan metadata">
      <dl>
        {{ range .Metadata }}
          <dt>{{ .Label }}</dt>
          <dd>{{ .Value }}</dd>
        {{ end }}
      </dl>
    </section>
    {{ end }}

    {{ range .Groups }}
    <details class="sev-section" data-sev="{{ .SevLower }}" id="sev-{{ .SevLower }}"{{ if .AutoExpand }} open{{ end }}>
      <summary>
        <span class="badge badge-{{ .SevLower }}">{{ .Severity }}</span>
        <h2>{{ .Severity }} findings</h2>
        <span class="sev-meta">{{ .Count }} instance{{ if ne .Count 1 }}s{{ end }} across {{ .GroupCount }} issue{{ if ne .GroupCount 1 }}s{{ end }}</span>
      </summary>
      <div class="sev-body">
        {{ range .Groups }}
          {{ $g := . }}
          {{ with .Primary }}
          <article class="card sev-{{ $g.SevLower }}">
            <div class="card-head">
              <span class="badge badge-{{ $g.SevLower }}">{{ $g.Severity }}</span>
              <span class="card-title">{{ $g.Title }}</span>
              <span class="card-id">{{ .ID }}</span>
              {{ if gt $g.Endpoints 1 }}<span class="badge badge-neutral" title="distinct affected endpoints">{{ $g.Endpoints }} endpoints</span>{{ end }}
              {{ if .Verified }}<span class="badge badge-neutral">verify: {{ .Verified }}</span>{{ end }}
              {{ if .Confidence }}<span class="badge badge-neutral">conf {{ printf "%.2f" .Confidence }}</span>{{ end }}
              {{ if .ChainOrigin }}<span class="badge badge-chain" title="produced by attack-chain follow-up">chain &middot; {{ .ChainOrigin.Source }} &middot; depth {{ .ChainOrigin.Depth }} &middot; parent {{ .ChainOrigin.ParentID }}</span>{{ end }}
            </div>

            <div class="field">
              <span class="field-label">Target</span>
              <div class="field-body"><span class="url">{{ .URL }}</span></div>
              {{ if $g.OtherURLs }}
              <details class="other-urls">
                <summary>{{ len $g.OtherURLs }} more affected endpoint{{ if ne (len $g.OtherURLs) 1 }}s{{ end }}</summary>
                <ul>
                  {{ range $g.OtherURLs }}<li>{{ . }}</li>{{ end }}
                </ul>
              </details>
              {{ end }}
            </div>

            {{ if .Summary }}
            <div class="field">
              <span class="field-label"><strong>Summary</strong></span>
              <div class="field-body">{{ .Summary }}</div>
            </div>
            {{ end }}
            {{ if .Impact }}
            <div class="field">
              <span class="field-label"><strong>Impact</strong></span>
              <div class="field-body">{{ .Impact }}</div>
            </div>
            {{ end }}
            {{ if .Fix }}
            <div class="field">
              <span class="field-label"><strong>Fix</strong></span>
              <div class="field-body">{{ .Fix }}</div>
            </div>
            {{ end }}

            {{ if .Description }}
            <div class="field">
              <span class="field-label">Detection notes</span>
              <div class="field-body small">{{ .Description }}</div>
            </div>
            {{ end }}

            {{ if and .Remediation (not .Fix) }}
            <div class="field">
              <span class="field-label">Remediation</span>
              <div class="field-body small">{{ .Remediation }}</div>
            </div>
            {{ end }}

            {{ if $g.AllEvidence }}
            <details class="evidence">
              <summary>Evidence ({{ len $g.AllEvidence }} item{{ if ne (len $g.AllEvidence) 1 }}s{{ end }})</summary>
              <div class="evidence-body">
                {{ range $g.AllEvidence }}
                  {{ $row := . }}
                  {{ with .Evidence }}
                  <div class="evidence-row">
                    <div class="small">
                      {{ if .Title }}<strong>{{ .Title }}</strong> &mdash; {{ end }}
                      {{ if .Step }}step={{ .Step }} &middot; {{ end }}
                      {{ if .URL }}{{ .URL }}{{ else }}{{ $row.InstanceURL }}{{ end }}
                      {{ if .StatusCode }} (status={{ .StatusCode }}){{ end }}
                      {{ if .Notes }} &mdash; {{ redactNotes .Notes }}{{ end }}
                    </div>
                    {{ if .Snippet }}<pre>{{ renderSnippet .Snippet .Notes }}</pre>{{ end }}
                  </div>
                  {{ end }}
                {{ end }}
              </div>
            </details>
            {{ end }}
          </article>
          {{ end }}
        {{ end }}
      </div>
    </details>
    {{ end }}
  </div>
</body>
</html>`

// renderNotes redacts sensitive values in an evidence Notes field
// and HTML-escapes the result. Returned as template.HTML because it
// was already escaped — otherwise the template would double-escape.
func renderNotes(notes string) template.HTML {
	return template.HTML(template.HTMLEscapeString(RedactSensitive(notes)))
}

func renderSnippet(snippet, notes string) template.HTML {
	// Redact sensitive tokens (cookies, bearer tokens, JWTs,
	// credential-ish key=value pairs) before HTML-escaping so the
	// shareable report never carries raw session values.
	safe := template.HTMLEscapeString(RedactSensitive(snippet))
	// Highlight custom marker tokens from scanner evidence.
	safe = strings.ReplaceAll(safe, "[[[", `<mark class="payload">`)
	safe = strings.ReplaceAll(safe, "]]]", `</mark>`)
	return template.HTML(safe)
}
