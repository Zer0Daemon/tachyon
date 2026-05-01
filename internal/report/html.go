package report

import (
	"bytes"
	"html/template"
	"sort"
	"strings"
	"time"

	"github.com/Zer0Daemon/tachyon/types"
)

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

type htmlSeverityGroup struct {
	Severity  string // display label (e.g. "HIGH")
	SevLower  string // anchor-safe (e.g. "high")
	Count     int
	Collapsed bool // render inside <details> folded by default
	Findings  []htmlFinding
}

type htmlSeverityCount struct {
	Severity string
	SevLower string
	Count    int
	Active   bool // at least one finding in this bucket — drives nav visibility
}

// Display order for severity sections. CRITICAL rides with HIGH in the
// "actionable" half, INFO is the only bucket collapsed by default.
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
		groups = append(groups, htmlSeverityGroup{
			Severity:  sev,
			SevLower:  strings.ToLower(sev),
			Count:     len(bucket),
			Collapsed: sev == "INFO",
			Findings:  bucket,
		})
	}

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

const htmlTemplate = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Tachyon Report</title>
  <style>
    body { font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 24px; color: #111; }
    .meta { margin-bottom: 18px; }
    .pill { display: inline-block; padding: 2px 10px; border-radius: 999px; background: #eee; font-size: 12px; margin-left: 8px; }
    .grid { display: grid; grid-template-columns: 1fr; gap: 12px; }
    .card { border: 1px solid #e5e7eb; border-radius: 10px; padding: 14px; }
    .id { font-weight: 700; }
    .sev { font-weight: 700; }
    .url { color: #374151; word-break: break-all; }
    .evidence { margin-top: 10px; padding-left: 18px; color: #111827; }
    pre { white-space: pre-wrap; word-break: break-word; background: #f9fafb; padding: 10px; border-radius: 8px; border: 1px solid #eee; }
    mark.payload { background: #ffe08a; padding: 0 2px; border-radius: 3px; }
    .small { color: #6b7280; font-size: 12px; }

    .summary { display: flex; flex-wrap: wrap; gap: 8px; margin: 14px 0 18px 0; }
    .count-pill { display: inline-flex; align-items: center; gap: 6px; padding: 4px 12px; border-radius: 999px; font-size: 13px; font-weight: 600; text-decoration: none; color: #111; border: 1px solid transparent; }
    .count-pill .n { font-variant-numeric: tabular-nums; }
    .count-pill.inactive { opacity: 0.5; }
    .count-critical { background: #fee2e2; border-color: #fca5a5; }
    .count-high     { background: #fee4e2; border-color: #fca5a5; }
    .count-medium   { background: #fef3c7; border-color: #fcd34d; }
    .count-low      { background: #dbeafe; border-color: #93c5fd; }
    .count-info     { background: #e5e7eb; border-color: #d1d5db; }

    .sev-section { margin-top: 18px; }
    .sev-section h2 { font-size: 18px; margin-bottom: 8px; border-bottom: 1px solid #e5e7eb; padding-bottom: 4px; }
    details.sev-section > summary { cursor: pointer; list-style: none; font-size: 18px; font-weight: 600; border-bottom: 1px solid #e5e7eb; padding-bottom: 4px; margin-bottom: 8px; }
    details.sev-section > summary::-webkit-details-marker { display: none; }
    details.sev-section > summary::before { content: "▸ "; color: #6b7280; }
    details.sev-section[open] > summary::before { content: "▾ "; color: #6b7280; }

    .card.sev-critical { border-left: 4px solid #dc2626; }
    .card.sev-high     { border-left: 4px solid #ef4444; }
    .card.sev-medium   { border-left: 4px solid #f59e0b; }
    .card.sev-low      { border-left: 4px solid #3b82f6; }
    .card.sev-info     { border-left: 4px solid #9ca3af; }

    .narrative { background: #f9fafb; border: 1px solid #e5e7eb; border-radius: 6px; padding: 8px 10px; line-height: 1.45; }
  </style>
</head>
<body>
  <div class="meta">
    <div><strong>Target</strong>: {{ .Target }} <span class="pill">{{ .Count }} findings</span></div>
    <div class="small"><strong>RunDate</strong>: {{ .RunDate }} | <strong>Generated</strong>: {{ .Now }}</div>
  </div>

  <div class="summary" role="navigation" aria-label="Jump to severity">
  {{ range .Counters }}
    {{ if .Active }}
      <a class="count-pill count-{{ .SevLower }}" href="#sev-{{ .SevLower }}"><span class="n">{{ .Count }}</span> {{ .Severity }}</a>
    {{ else }}
      <span class="count-pill count-{{ .SevLower }} inactive"><span class="n">0</span> {{ .Severity }}</span>
    {{ end }}
  {{ end }}
  </div>

  {{ range .Groups }}
    {{ if .Collapsed }}
    <details class="sev-section" id="sev-{{ .SevLower }}">
      <summary>{{ .Severity }} findings <span class="pill">{{ .Count }}</span></summary>
      <div class="grid">
      {{ range .Findings }}
        <div class="card sev-{{ .SevLower }}">
          <div><span class="id">{{ .ID }}</span> <span class="pill">{{ .Severity }}</span> <span class="pill">verify={{ .Verified }}</span> <span class="pill">conf={{ printf "%.2f" .Confidence }}</span>{{ if .ChainOrigin }} <span class="pill" title="chained finding">chain · {{ .ChainOrigin.Source }} · depth {{ .ChainOrigin.Depth }} · parent {{ .ChainOrigin.ParentID }}</span>{{ end }}</div>
          <div class="url">{{ .URL }}</div>
          {{ if .Summary }}<div class="narrative" style="margin-top:8px;"><div><strong>Summary</strong>: {{ .Summary }}</div>{{ if .Impact }}<div style="margin-top:4px;"><strong>Impact</strong>: {{ .Impact }}</div>{{ end }}{{ if .Fix }}<div style="margin-top:4px;"><strong>Fix</strong>: {{ .Fix }}</div>{{ end }}</div>{{ end }}
          <div style="margin-top:8px;" class="small">{{ .Description }}</div>
          {{ if .Remediation }}<div class="small" style="margin-top:6px;"><strong>Remediation</strong>: {{ .Remediation }}</div>{{ end }}
          {{ if .Evidence }}
          <div class="evidence">
            <strong>Evidence</strong>
            <ul>
            {{ range .Evidence }}
              <li>
                <div class="small">
                  {{ if .Title }}<strong>{{ .Title }}</strong> — {{ end }}
                  {{ if .Step }}step={{ .Step }} | {{ end }}
                  {{ .URL }} (status={{ .StatusCode }}) {{ if .Notes }}— {{ redactNotes .Notes }}{{ end }}
                </div>
                {{ if .Snippet }}<pre>{{ renderSnippet .Snippet .Notes }}</pre>{{ end }}
              </li>
            {{ end }}
            </ul>
          </div>
          {{ end }}
        </div>
      {{ end }}
      </div>
    </details>
    {{ else }}
    <section class="sev-section" id="sev-{{ .SevLower }}">
      <h2>{{ .Severity }} findings <span class="pill">{{ .Count }}</span></h2>
      <div class="grid">
      {{ range .Findings }}
        <div class="card sev-{{ .SevLower }}">
          <div><span class="id">{{ .ID }}</span> <span class="pill">{{ .Severity }}</span> <span class="pill">verify={{ .Verified }}</span> <span class="pill">conf={{ printf "%.2f" .Confidence }}</span>{{ if .ChainOrigin }} <span class="pill" title="chained finding">chain · {{ .ChainOrigin.Source }} · depth {{ .ChainOrigin.Depth }} · parent {{ .ChainOrigin.ParentID }}</span>{{ end }}</div>
          <div class="url">{{ .URL }}</div>
          {{ if .Summary }}<div class="narrative" style="margin-top:8px;"><div><strong>Summary</strong>: {{ .Summary }}</div>{{ if .Impact }}<div style="margin-top:4px;"><strong>Impact</strong>: {{ .Impact }}</div>{{ end }}{{ if .Fix }}<div style="margin-top:4px;"><strong>Fix</strong>: {{ .Fix }}</div>{{ end }}</div>{{ end }}
          <div style="margin-top:8px;" class="small">{{ .Description }}</div>
          {{ if .Remediation }}<div class="small" style="margin-top:6px;"><strong>Remediation</strong>: {{ .Remediation }}</div>{{ end }}
          {{ if .Evidence }}
          <div class="evidence">
            <strong>Evidence</strong>
            <ul>
            {{ range .Evidence }}
              <li>
                <div class="small">
                  {{ if .Title }}<strong>{{ .Title }}</strong> — {{ end }}
                  {{ if .Step }}step={{ .Step }} | {{ end }}
                  {{ .URL }} (status={{ .StatusCode }}) {{ if .Notes }}— {{ redactNotes .Notes }}{{ end }}
                </div>
                {{ if .Snippet }}<pre>{{ renderSnippet .Snippet .Notes }}</pre>{{ end }}
              </li>
            {{ end }}
            </ul>
          </div>
          {{ end }}
        </div>
      {{ end }}
      </div>
    </section>
    {{ end }}
  {{ end }}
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
