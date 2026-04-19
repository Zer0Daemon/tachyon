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
	Description string
	Remediation string
	URL         string
	Verified    string
	Confidence  float64
	Evidence    []types.Evidence
}

func ToHTML(results types.Results) ([]byte, error) {
	items := make([]htmlFinding, 0, len(results.Findings))
	for _, f := range results.Findings {
		url := f.Request.URL
		if url == "" {
			url = results.ScanTarget
		}
		items = append(items, htmlFinding{
			ID:          f.VulnerabilityID,
			Severity:    f.Severity,
			Description: f.Description,
			Remediation: f.Remediation,
			URL:         url,
			Verified:    f.Verification.Status,
			Confidence:  f.Verification.Confidence,
			Evidence:    f.Evidence,
		})
	}

	sort.Slice(items, func(i, j int) bool {
		if items[i].ID == items[j].ID {
			return items[i].URL < items[j].URL
		}
		return items[i].ID < items[j].ID
	})

	tpl, err := template.New("report").Funcs(template.FuncMap{
		"renderSnippet": renderSnippet,
	}).Parse(htmlTemplate)
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	err = tpl.Execute(&buf, map[string]any{
		"Target":   results.ScanTarget,
		"RunDate":  results.RunDate,
		"Now":      time.Now().Format(time.RFC3339),
		"Findings": items,
		"Count":    len(items),
	})
	if err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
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
  </style>
</head>
<body>
  <div class="meta">
    <div><strong>Target</strong>: {{ .Target }} <span class="pill">{{ .Count }} findings</span></div>
    <div class="small"><strong>RunDate</strong>: {{ .RunDate }} | <strong>Generated</strong>: {{ .Now }}</div>
  </div>

  <div class="grid">
  {{ range .Findings }}
    <div class="card">
      <div><span class="id">{{ .ID }}</span> <span class="pill">{{ .Severity }}</span> <span class="pill">verify={{ .Verified }}</span> <span class="pill">conf={{ printf "%.2f" .Confidence }}</span></div>
      <div class="url">{{ .URL }}</div>
      <div style="margin-top:8px;">{{ .Description }}</div>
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
              {{ .URL }} (status={{ .StatusCode }}) {{ if .Notes }}— {{ .Notes }}{{ end }}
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
</body>
</html>`

func renderSnippet(snippet, notes string) template.HTML {
	safe := template.HTMLEscapeString(snippet)
	// Highlight custom marker tokens from scanner evidence.
	safe = strings.ReplaceAll(safe, "[[[", `<mark class="payload">`)
	safe = strings.ReplaceAll(safe, "]]]", `</mark>`)
	return template.HTML(safe)
}

