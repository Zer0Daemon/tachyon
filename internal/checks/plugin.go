package checks

// plugin.go
//
// Tachyon Templates — a deliberately small YAML check format.
//
// Design goals:
//   * One request per template.
//   * Matchers cover the 95% case: status code, word (substring), regex.
//   * No DSL, no nested conditions, no payload fuzzing.
//   * Uses the shared httpx.Client so auth, retries, and rate limiting
//     apply to template traffic exactly as they do to built-in checks.
//
// YAML schema:
//
//   id:       CVE-2024-12345        # required, becomes VulnerabilityID
//   name:     "Short title"         # required
//   severity: HIGH                  # INFO|LOW|MEDIUM|HIGH|CRITICAL (default INFO)
//   description: "Longer text"      # optional
//   remediation: "Fix steps"        # optional
//   request:
//     method: GET                   # default GET
//     path:   /admin/config         # required; resolved against target base URL
//     headers:                      # optional
//       X-Foo: bar
//   matchers:                       # at least one required
//     - type: status
//       status: [200, 401]
//     - type: word
//       part: body                  # body|header (default body)
//       words: ["admin", "console"]
//     - type: regex
//       part: body
//       regex: ["Server:\\s*nginx/1\\.18"]
//   matchers_condition: and         # and|or (default or)
//
// A multi-template file uses `templates: [...]`; a single-template file
// may use `template: {...}` or put the fields at the top level directly.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Zer0Daemon/tachyon/internal/engine"
	"github.com/Zer0Daemon/tachyon/internal/httpx"
	"github.com/Zer0Daemon/tachyon/types"
	"gopkg.in/yaml.v3"
)

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

// TemplatePack is the on-disk envelope. All three fields are optional;
// loader merges whichever are present.
type TemplatePack struct {
	Templates []TemplateSpec `yaml:"templates"`
	Template  *TemplateSpec  `yaml:"template"`

	// Inline single-template fields. Present so operators can drop a
	// minimal `id:/name:/request:/matchers:` file without wrapping it
	// under `template:`.
	ID          string            `yaml:"id,omitempty"`
	Name        string            `yaml:"name,omitempty"`
	Severity    string            `yaml:"severity,omitempty"`
	Description string            `yaml:"description,omitempty"`
	Remediation string            `yaml:"remediation,omitempty"`
	Request     *TemplateRequest  `yaml:"request,omitempty"`
	Matchers    []TemplateMatcher `yaml:"matchers,omitempty"`
	Condition   string            `yaml:"matchers_condition,omitempty"`
}

type TemplateSpec struct {
	ID          string            `yaml:"id"`
	Name        string            `yaml:"name"`
	Severity    string            `yaml:"severity"`
	Description string            `yaml:"description"`
	Remediation string            `yaml:"remediation"`
	Request     TemplateRequest   `yaml:"request"`
	Matchers    []TemplateMatcher `yaml:"matchers"`
	// Condition controls how the matcher list is combined.
	// "and" = every matcher must match; "or" (default) = any one.
	Condition string `yaml:"matchers_condition"`
}

type TemplateRequest struct {
	Method  string            `yaml:"method"`
	Path    string            `yaml:"path"`
	Headers map[string]string `yaml:"headers"`
}

// TemplateMatcher is intentionally minimal: status / word / regex.
// `part` selects body (default) or header for word/regex matchers.
type TemplateMatcher struct {
	Type   string   `yaml:"type"` // status|word|regex
	Part   string   `yaml:"part"` // body|header (default body)
	Status []int    `yaml:"status"`
	Words  []string `yaml:"words"`
	Regex  []string `yaml:"regex"`
}

// ---------------------------------------------------------------------------
// Compiled plugin
// ---------------------------------------------------------------------------

type TemplatePlugin struct {
	spec     TemplateSpec
	matchers []compiledMatcher
}

type compiledMatcher struct {
	kind   string // status|word|regex
	part   string // body|header
	status []int
	words  []string
	regex  []*regexp.Regexp
}

// ---------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------

// LoadTemplatePlugins walks the supplied paths (files, directories, or
// globs) and compiles every template it finds into an engine.Check.
func LoadTemplatePlugins(paths []string) ([]engine.Check, error) {
	var out []engine.Check
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		entries, err := expandPath(p)
		if err != nil {
			return nil, err
		}
		for _, file := range entries {
			b, err := os.ReadFile(file)
			if err != nil {
				return nil, err
			}
			var pack TemplatePack
			if err := yaml.Unmarshal(b, &pack); err != nil {
				return nil, fmt.Errorf("parse %s: %w", file, err)
			}
			specs := collectSpecs(pack)
			if len(specs) == 0 {
				return nil, fmt.Errorf("%s: no templates found", file)
			}
			for _, t := range specs {
				pl, err := NewTemplatePlugin(t)
				if err != nil {
					return nil, fmt.Errorf("bad template %s (%s): %w", t.ID, file, err)
				}
				out = append(out, pl)
			}
		}
	}
	return out, nil
}

func collectSpecs(pack TemplatePack) []TemplateSpec {
	specs := make([]TemplateSpec, 0, len(pack.Templates)+2)
	specs = append(specs, pack.Templates...)
	if pack.Template != nil {
		specs = append(specs, *pack.Template)
	}
	// Inline single-template form.
	if pack.ID != "" && pack.Request != nil {
		specs = append(specs, TemplateSpec{
			ID:          pack.ID,
			Name:        pack.Name,
			Severity:    pack.Severity,
			Description: pack.Description,
			Remediation: pack.Remediation,
			Request:     *pack.Request,
			Matchers:    pack.Matchers,
			Condition:   pack.Condition,
		})
	}
	return specs
}

func expandPath(p string) ([]string, error) {
	st, err := os.Stat(p)
	if err == nil && st.IsDir() {
		ents, err := os.ReadDir(p)
		if err != nil {
			return nil, err
		}
		var out []string
		for _, e := range ents {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml") {
				out = append(out, filepath.Join(p, name))
			}
		}
		return out, nil
	}
	matches, _ := filepath.Glob(p)
	if len(matches) > 0 {
		return matches, nil
	}
	return []string{p}, nil
}

func NewTemplatePlugin(spec TemplateSpec) (*TemplatePlugin, error) {
	if strings.TrimSpace(spec.ID) == "" {
		return nil, errors.New("missing id")
	}
	if strings.TrimSpace(spec.Request.Path) == "" {
		return nil, errors.New("missing request.path")
	}
	if len(spec.Matchers) == 0 {
		return nil, errors.New("missing matchers")
	}
	if strings.TrimSpace(spec.Request.Method) == "" {
		spec.Request.Method = http.MethodGet
	}
	if strings.TrimSpace(spec.Severity) == "" {
		spec.Severity = "INFO"
	}
	if strings.TrimSpace(spec.Name) == "" {
		spec.Name = spec.ID
	}
	if strings.TrimSpace(spec.Description) == "" {
		spec.Description = spec.Name
	}
	if strings.TrimSpace(spec.Condition) == "" {
		spec.Condition = "or"
	}

	compiled := make([]compiledMatcher, 0, len(spec.Matchers))
	for i, m := range spec.Matchers {
		cm, err := compileMatcher(m)
		if err != nil {
			return nil, fmt.Errorf("matcher[%d]: %w", i, err)
		}
		compiled = append(compiled, cm)
	}
	return &TemplatePlugin{spec: spec, matchers: compiled}, nil
}

func compileMatcher(m TemplateMatcher) (compiledMatcher, error) {
	kind := strings.ToLower(strings.TrimSpace(m.Type))
	part := strings.ToLower(strings.TrimSpace(m.Part))
	if part == "" {
		part = "body"
	}
	if part != "body" && part != "header" {
		return compiledMatcher{}, fmt.Errorf("unsupported part %q (expected body|header)", m.Part)
	}
	cm := compiledMatcher{kind: kind, part: part, status: m.Status, words: m.Words}
	switch kind {
	case "status":
		if len(m.Status) == 0 {
			return cm, errors.New("status matcher requires status: [..]")
		}
	case "word":
		if len(m.Words) == 0 {
			return cm, errors.New("word matcher requires words: [..]")
		}
	case "regex":
		if len(m.Regex) == 0 {
			return cm, errors.New("regex matcher requires regex: [..]")
		}
		for _, raw := range m.Regex {
			re, err := regexp.Compile(raw)
			if err != nil {
				return cm, fmt.Errorf("bad regex %q: %w", raw, err)
			}
			cm.regex = append(cm.regex, re)
		}
	default:
		return cm, fmt.Errorf("unsupported matcher type %q (expected status|word|regex)", m.Type)
	}
	return cm, nil
}

// ---------------------------------------------------------------------------
// engine.Check interface
// ---------------------------------------------------------------------------

func (p *TemplatePlugin) ID() string          { return p.spec.ID }
func (p *TemplatePlugin) Name() string        { return p.spec.Name }
func (p *TemplatePlugin) Description() string { return p.spec.Description }

func (p *TemplatePlugin) Run(ctx context.Context, client *httpx.Client, ep engine.Endpoint) ([]types.Finding, []engine.Endpoint, error) {
	base, err := url.Parse(ep.URL)
	if err != nil {
		return nil, nil, nil
	}
	rel, err := url.Parse(p.spec.Request.Path)
	if err != nil {
		return nil, nil, nil
	}
	u := base.ResolveReference(rel).String()

	req, err := http.NewRequest(p.spec.Request.Method, u, nil)
	if err != nil {
		return nil, nil, nil
	}
	for k, v := range p.spec.Request.Headers {
		req.Header.Set(k, v)
	}

	rsp, err := client.Do(ctx, req)
	if err != nil || rsp == nil {
		return nil, nil, nil
	}

	if !p.evaluate(rsp) {
		return nil, nil, nil
	}

	snippet := snippetFromResponse(rsp, 240)
	return []types.Finding{{
		VulnerabilityID: p.spec.ID,
		Severity:        p.spec.Severity,
		Description:     p.spec.Description,
		Remediation:     p.spec.Remediation,
		Request: types.ScanRequest{
			URL:     u,
			Method:  p.spec.Request.Method,
			Headers: p.spec.Request.Headers,
		},
		HTTPResponse: rsp.Body,
		Verification: types.Verification{Status: "suspected", Confidence: 0.75, Method: "template"},
		Evidence: []types.Evidence{{
			URL:        u,
			StatusCode: rsp.StatusCode,
			Snippet:    snippet,
			Notes:      "template-match:" + p.spec.ID,
		}},
	}}, nil, nil
}

// evaluate applies the matcher list to the response, honouring
// matchers_condition (and|or). Empty matcher list is a non-match.
func (p *TemplatePlugin) evaluate(rsp *httpx.Response) bool {
	if rsp == nil || len(p.matchers) == 0 {
		return false
	}
	and := strings.EqualFold(strings.TrimSpace(p.spec.Condition), "and")
	for _, m := range p.matchers {
		ok := evalMatcher(m, rsp)
		if and && !ok {
			return false
		}
		if !and && ok {
			return true
		}
	}
	return and
}

func evalMatcher(m compiledMatcher, rsp *httpx.Response) bool {
	switch m.kind {
	case "status":
		for _, s := range m.status {
			if rsp.StatusCode == s {
				return true
			}
		}
		return false
	case "word":
		hay := responsePart(rsp, m.part)
		for _, w := range m.words {
			if w != "" && strings.Contains(hay, w) {
				return true
			}
		}
		return false
	case "regex":
		hay := responsePart(rsp, m.part)
		for _, re := range m.regex {
			if re != nil && re.MatchString(hay) {
				return true
			}
		}
		return false
	}
	return false
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func responsePart(rsp *httpx.Response, part string) string {
	if part == "header" {
		var b strings.Builder
		for k, vv := range rsp.Header {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(strings.Join(vv, ", "))
			b.WriteString("\n")
		}
		return b.String()
	}
	return string(rsp.Body)
}

func snippetFromResponse(rsp *httpx.Response, max int) string {
	if rsp == nil || len(rsp.Body) == 0 {
		return ""
	}
	body := string(rsp.Body)
	if max <= 0 || len(body) <= max {
		return body
	}
	return body[:max]
}
