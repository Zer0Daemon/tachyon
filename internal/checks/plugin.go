package checks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Zer0Daemon/tachyon/internal/engine"
	"github.com/Zer0Daemon/tachyon/internal/httpx"
	"github.com/Zer0Daemon/tachyon/types"
	"gopkg.in/yaml.v3"
)

// ---------------------------------------------------------------------------
// SignaturePack: top-level YAML envelope (legacy + template schemas)
// ---------------------------------------------------------------------------

type SignaturePack struct {
	Checks    []SignatureCheck `yaml:"checks"`
	Templates []TemplateSpec  `yaml:"templates"`
	Template  *TemplateSpec   `yaml:"template"`
}

// ---------------------------------------------------------------------------
// Legacy schema (kept for backward compatibility)
// ---------------------------------------------------------------------------

type SignatureCheck struct {
	ID          string            `yaml:"id"`
	Name        string            `yaml:"name"`
	Description string            `yaml:"description"`
	Severity    string            `yaml:"severity"`
	Remediation string            `yaml:"remediation"`
	Path        string            `yaml:"path"`
	Method      string            `yaml:"method"`
	Header      map[string]string `yaml:"header"`
	MatchStatus []int             `yaml:"match_status"`
	MatchBody   []string          `yaml:"match_body"`
	MatchRegex  []string          `yaml:"match_regex"`
}

type SignaturePlugin struct {
	spec SignatureCheck
	re   []*regexp.Regexp
}

// ---------------------------------------------------------------------------
// Template schema (Nuclei-inspired)
// ---------------------------------------------------------------------------

type TemplateSpec struct {
	ID       string              `yaml:"id"`
	Info     TemplateInfo        `yaml:"info"`
	Payloads map[string][]string `yaml:"payloads"`
	Requests []TemplateRequest   `yaml:"requests"`
}

// TemplateInfo now includes author, tags, references, CVE-ID and CVSS score.
type TemplateInfo struct {
	Name        string   `yaml:"name"`
	Description string   `yaml:"description"`
	Severity    string   `yaml:"severity"`
	Remediation string   `yaml:"remediation"`
	Author      string   `yaml:"author"`
	Tags        []string `yaml:"tags"`
	Reference   []string `yaml:"reference"`
	CVEID       string   `yaml:"cve-id"`
	CVSSScore   float64  `yaml:"cvss-score"`
}

type TemplateRequest struct {
	Method            string              `yaml:"method"`
	Path              string              `yaml:"path"`
	Header            map[string]string   `yaml:"header"`
	Params            map[string]string   `yaml:"params"`
	Body              string              `yaml:"body"`
	ContentType       string              `yaml:"content_type"`
	Attack            string              `yaml:"attack"` // batteringram|pitchfork|clusterbomb
	Matchers          []TemplateMatcher   `yaml:"matchers"`
	MatchersCondition string              `yaml:"matchers_condition"`
	Extractors        []TemplateExtractor `yaml:"extractors"`
}

// TemplateMatcher now supports negative matching and Nuclei-compat extensions.
type TemplateMatcher struct {
	Type     string   `yaml:"type"` // status|word|regex|binary|dsl
	Status   []int    `yaml:"status"`
	Words    []string `yaml:"words"`
	Regex    []string `yaml:"regex"`
	Part     string   `yaml:"part"` // body|header|all|request
	Negative bool     `yaml:"negative"`

	// Nuclei-compat extensions (see nuclei_compat.go for semantics)
	Condition       string   `yaml:"condition"`        // "and" or "or" across patterns within this matcher
	CaseInsensitive bool     `yaml:"case-insensitive"` // applies to `word` matchers
	Binary          []string `yaml:"binary"`           // hex-encoded patterns for type=binary
	DSL             []string `yaml:"dsl"`              // expressions for type=dsl
}

// TemplateExtractor captures values from a response for use in subsequent steps.
type TemplateExtractor struct {
	Name  string `yaml:"name"`
	Type  string `yaml:"type"` // regex
	Part  string `yaml:"part"` // body|header
	Regex string `yaml:"regex"`
	Group int    `yaml:"group"` // capture group index (0 = full match)
}

// ---------------------------------------------------------------------------
// Pre-compiled internal types (regexes compiled once at load time)
// ---------------------------------------------------------------------------

type precompiledRequest struct {
	spec       TemplateRequest
	matchers   []precompiledMatcher
	extractors []precompiledExtractor
}

type precompiledMatcher struct {
	orig    TemplateMatcher
	regexps []*regexp.Regexp
}

type precompiledExtractor struct {
	orig TemplateExtractor
	re   *regexp.Regexp
}

type TemplatePlugin struct {
	spec    TemplateSpec
	precomp []precompiledRequest
}

// ---------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------

func LoadSignaturePlugins(paths []string) ([]engine.Check, error) {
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
			var pack SignaturePack
			if err := yaml.Unmarshal(b, &pack); err != nil {
				return nil, fmt.Errorf("parse %s: %w", file, err)
			}

			// Template-style checks
			templateSpecs := make([]TemplateSpec, 0, len(pack.Templates)+1)
			templateSpecs = append(templateSpecs, pack.Templates...)
			if pack.Template != nil {
				templateSpecs = append(templateSpecs, *pack.Template)
			}
			for _, t := range templateSpecs {
				pl, err := NewTemplatePlugin(t)
				if err != nil {
					return nil, fmt.Errorf("bad template %s (%s): %w", t.ID, file, err)
				}
				out = append(out, pl)
			}

			// Legacy checks
			for _, c := range pack.Checks {
				pl, err := NewSignaturePlugin(c)
				if err != nil {
					return nil, fmt.Errorf("bad signature %s (%s): %w", c.ID, file, err)
				}
				out = append(out, pl)
			}
		}
	}
	return out, nil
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

// ---------------------------------------------------------------------------
// Constructors
// ---------------------------------------------------------------------------

func NewSignaturePlugin(spec SignatureCheck) (*SignaturePlugin, error) {
	if spec.ID == "" {
		return nil, errors.New("missing id")
	}
	if spec.Method == "" {
		spec.Method = http.MethodGet
	}
	var compiled []*regexp.Regexp
	for _, s := range spec.MatchRegex {
		r, err := regexp.Compile(s)
		if err != nil {
			return nil, err
		}
		compiled = append(compiled, r)
	}
	return &SignaturePlugin{spec: spec, re: compiled}, nil
}

func NewTemplatePlugin(spec TemplateSpec) (*TemplatePlugin, error) {
	if strings.TrimSpace(spec.ID) == "" {
		return nil, errors.New("missing id")
	}
	if len(spec.Requests) == 0 {
		return nil, errors.New("missing requests")
	}

	// Apply defaults
	if strings.TrimSpace(spec.Info.Severity) == "" {
		spec.Info.Severity = "INFO"
	}
	if strings.TrimSpace(spec.Info.Name) == "" {
		spec.Info.Name = spec.ID
	}
	if strings.TrimSpace(spec.Info.Description) == "" {
		spec.Info.Description = spec.Info.Name
	}

	// Pre-compile all regexes
	precomp := make([]precompiledRequest, len(spec.Requests))
	for i, req := range spec.Requests {
		if strings.TrimSpace(req.Method) == "" {
			spec.Requests[i].Method = http.MethodGet
			req.Method = http.MethodGet
		}
		if strings.TrimSpace(req.Path) == "" {
			return nil, fmt.Errorf("request[%d] missing path", i)
		}
		if strings.TrimSpace(req.MatchersCondition) == "" {
			spec.Requests[i].MatchersCondition = "or"
			req.MatchersCondition = "or"
		}

		// Compile matchers
		cms := make([]precompiledMatcher, len(req.Matchers))
		for j, m := range req.Matchers {
			var regexps []*regexp.Regexp
			for _, raw := range m.Regex {
				re, err := regexp.Compile(raw)
				if err != nil {
					return nil, fmt.Errorf("template %s request[%d] matcher[%d] bad regex %q: %w", spec.ID, i, j, raw, err)
				}
				regexps = append(regexps, re)
			}
			cms[j] = precompiledMatcher{orig: m, regexps: regexps}
		}

		// Compile extractors
		ces := make([]precompiledExtractor, len(req.Extractors))
		for j, e := range req.Extractors {
			var re *regexp.Regexp
			if e.Regex != "" {
				var err error
				re, err = regexp.Compile(e.Regex)
				if err != nil {
					return nil, fmt.Errorf("template %s request[%d] extractor[%d] bad regex %q: %w", spec.ID, i, j, e.Regex, err)
				}
			}
			if strings.TrimSpace(e.Part) == "" {
				e.Part = "body"
			}
			ces[j] = precompiledExtractor{orig: e, re: re}
		}

		precomp[i] = precompiledRequest{
			spec:       spec.Requests[i],
			matchers:   cms,
			extractors: ces,
		}
	}

	return &TemplatePlugin{spec: spec, precomp: precomp}, nil
}

// ---------------------------------------------------------------------------
// Interface implementations
// ---------------------------------------------------------------------------

func (p *SignaturePlugin) ID() string          { return p.spec.ID }
func (p *SignaturePlugin) Name() string        { return p.spec.Name }
func (p *SignaturePlugin) Description() string { return p.spec.Description }

func (p *TemplatePlugin) ID() string          { return p.spec.ID }
func (p *TemplatePlugin) Name() string        { return p.spec.Info.Name }
func (p *TemplatePlugin) Description() string { return p.spec.Info.Description }

// ---------------------------------------------------------------------------
// SignaturePlugin.Run (legacy)
// ---------------------------------------------------------------------------

func (p *SignaturePlugin) Run(ctx context.Context, client *httpx.Client, ep engine.Endpoint) ([]types.Finding, []engine.Endpoint, error) {
	base, err := url.Parse(ep.URL)
	if err != nil {
		return nil, nil, nil
	}
	u := base.ResolveReference(&url.URL{Path: p.spec.Path}).String()

	req, err := http.NewRequest(p.spec.Method, u, nil)
	if err != nil {
		return nil, nil, nil
	}
	for k, v := range p.spec.Header {
		req.Header.Set(k, v)
	}

	rsp, err := client.Do(ctx, req)
	if err != nil {
		return nil, nil, nil
	}

	if !p.matches(rsp) {
		return nil, nil, nil
	}

	bodyStr := string(rsp.Body)
	return []types.Finding{{
		VulnerabilityID: p.spec.ID,
		Severity:        p.spec.Severity,
		Description:     p.spec.Description,
		Remediation:     p.spec.Remediation,
		Request:         types.ScanRequest{URL: u, Method: p.spec.Method, Headers: p.spec.Header},
		HTTPResponse:    rsp.Body,
		Verification:    types.Verification{Status: "suspected", Confidence: 0.7, Method: "signature"},
		Evidence: []types.Evidence{{
			URL:        u,
			StatusCode: rsp.StatusCode,
			Snippet:    bodyStr[:min(len(bodyStr), 240)],
			Notes:      "signature-match",
		}},
	}}, nil, nil
}

func (p *SignaturePlugin) matches(rsp *httpx.Response) bool {
	if rsp == nil {
		return false
	}
	if len(p.spec.MatchStatus) > 0 {
		for _, code := range p.spec.MatchStatus {
			if rsp.StatusCode == code {
				return true
			}
		}
	}
	body := string(rsp.Body)
	for _, s := range p.spec.MatchBody {
		if s != "" && strings.Contains(body, s) {
			return true
		}
	}
	for _, r := range p.re {
		if r != nil && r.MatchString(body) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// TemplatePlugin.Run (new: payloads, extractors, POST body, negative matchers)
// ---------------------------------------------------------------------------

func (p *TemplatePlugin) Run(ctx context.Context, client *httpx.Client, ep engine.Endpoint) ([]types.Finding, []engine.Endpoint, error) {
	base, err := url.Parse(ep.URL)
	if err != nil {
		return nil, nil, nil
	}

	baseVars := map[string]string{
		"BaseURL":  strings.TrimRight(base.String(), "/"),
		"Hostname": base.Hostname(),
		"Host":     base.Host,
		"Scheme":   base.Scheme,
	}

	// Determine attack mode from the first request that declares one.
	attackMode := ""
	for _, r := range p.spec.Requests {
		if r.Attack != "" {
			attackMode = r.Attack
			break
		}
	}

	combos := generatePayloadCombos(p.spec.Payloads, attackMode)

	for _, combo := range combos {
		if finding, ok := p.runWithCombo(ctx, client, ep, base, baseVars, combo); ok {
			return []types.Finding{finding}, nil, nil
		}
	}
	return nil, nil, nil
}

func (p *TemplatePlugin) runWithCombo(
	ctx context.Context,
	client *httpx.Client,
	ep engine.Endpoint,
	base *url.URL,
	baseVars map[string]string,
	payloadCombo map[string]string,
) (types.Finding, bool) {
	// Merge base vars + payload combo into working vars.
	vars := make(map[string]string, len(baseVars)+len(payloadCombo))
	for k, v := range baseVars {
		vars[k] = v
	}
	for k, v := range payloadCombo {
		vars[k] = v
	}

	var allEvidence []types.Evidence

	for stepIdx, pr := range p.precomp {
		reqSpec := pr.spec

		reqURL, err := buildRequestURL(base, reqSpec, vars)
		if err != nil {
			return types.Finding{}, false
		}

		// Build request — support POST body.
		var req *http.Request
		if reqSpec.Body != "" {
			bodyStr := interpolate(reqSpec.Body, vars)
			req, err = http.NewRequest(reqSpec.Method, reqURL, bytes.NewBufferString(bodyStr))
		} else {
			req, err = http.NewRequest(reqSpec.Method, reqURL, nil)
		}
		if err != nil {
			return types.Finding{}, false
		}

		// Set Content-Type if a body is present.
		if reqSpec.Body != "" {
			ct := reqSpec.ContentType
			if ct == "" {
				ct = "application/x-www-form-urlencoded"
			}
			req.Header.Set("Content-Type", ct)
		}

		for k, v := range reqSpec.Header {
			req.Header.Set(k, interpolate(v, vars))
		}

		rsp, err := client.Do(ctx, req)
		if err != nil {
			return types.Finding{}, false
		}

		matched := evalMatchersPrecomp(pr.matchers, reqSpec.MatchersCondition, rsp)

		// Run extractors — captured values become available to subsequent steps.
		for _, ext := range pr.extractors {
			if val, ok := runExtractor(ext, rsp); ok {
				vars[ext.orig.Name] = val
			}
		}

		payloadNote := ""
		if len(payloadCombo) > 0 {
			payloadNote = fmt.Sprintf(" payload=%v", payloadCombo)
		}
		allEvidence = append(allEvidence, types.Evidence{
			Step:       fmt.Sprintf("request-%d", stepIdx+1),
			Title:      "Template request step",
			URL:        reqURL,
			StatusCode: rsp.StatusCode,
			Snippet:    snippetFromResponse(rsp, 220),
			Notes:      fmt.Sprintf("matched=%t%s", matched, payloadNote),
		})

		if !matched {
			return types.Finding{}, false
		}
	}

	return types.Finding{
		VulnerabilityID: p.spec.ID,
		Severity:        p.spec.Info.Severity,
		Description:     p.spec.Info.Description,
		Remediation:     p.spec.Info.Remediation,
		Request:         types.ScanRequest{URL: ep.URL, Method: http.MethodGet},
		Verification:    types.Verification{Status: "suspected", Confidence: 0.8, Method: "yaml-template"},
		Evidence:        allEvidence,
	}, true
}

// ---------------------------------------------------------------------------
// Payload generation
// ---------------------------------------------------------------------------

// generatePayloadCombos produces one map[varName]value per iteration.
// Returns a slice containing a single empty map when there are no payloads,
// so the caller can always range over the result uniformly.
func generatePayloadCombos(payloads map[string][]string, attack string) []map[string]string {
	if len(payloads) == 0 {
		return []map[string]string{{}}
	}

	names := make([]string, 0, len(payloads))
	for k := range payloads {
		names = append(names, k)
	}
	sort.Strings(names)

	switch strings.ToLower(strings.TrimSpace(attack)) {
	case "batteringram":
		// All payload variables receive the same value, iterated from the first list.
		first := payloads[names[0]]
		combos := make([]map[string]string, len(first))
		for i, v := range first {
			m := make(map[string]string, len(names))
			for _, n := range names {
				m[n] = v
			}
			combos[i] = m
		}
		return combos

	case "pitchfork":
		// Parallel iteration — shortest list determines length.
		minLen := len(payloads[names[0]])
		for _, n := range names {
			if len(payloads[n]) < minLen {
				minLen = len(payloads[n])
			}
		}
		combos := make([]map[string]string, minLen)
		for i := 0; i < minLen; i++ {
			m := make(map[string]string, len(names))
			for _, n := range names {
				m[n] = payloads[n][i]
			}
			combos[i] = m
		}
		return combos

	case "clusterbomb":
		// Cartesian product of all payload lists.
		combos := []map[string]string{{}}
		for _, n := range names {
			var next []map[string]string
			for _, combo := range combos {
				for _, v := range payloads[n] {
					newCombo := make(map[string]string, len(combo)+1)
					for k, val := range combo {
						newCombo[k] = val
					}
					newCombo[n] = v
					next = append(next, newCombo)
				}
			}
			combos = next
		}
		return combos

	default:
		// Auto-select: batteringram for single list, pitchfork for multiple.
		if len(names) == 1 {
			return generatePayloadCombos(payloads, "batteringram")
		}
		return generatePayloadCombos(payloads, "pitchfork")
	}
}

// ---------------------------------------------------------------------------
// Matcher evaluation (pre-compiled, supports negative)
// ---------------------------------------------------------------------------

func evalMatchersPrecomp(matchers []precompiledMatcher, condition string, rsp *httpx.Response) bool {
	if len(matchers) == 0 {
		return false
	}
	cond := strings.ToLower(strings.TrimSpace(condition))
	if cond == "" {
		cond = "or"
	}

	results := make([]bool, len(matchers))
	for i, m := range matchers {
		results[i] = evalMatcherPrecomp(m, rsp)
	}

	if cond == "and" {
		for _, r := range results {
			if !r {
				return false
			}
		}
		return true
	}
	for _, r := range results {
		if r {
			return true
		}
	}
	return false
}

func evalMatcherPrecomp(m precompiledMatcher, rsp *httpx.Response) bool {
	if rsp == nil {
		return false
	}
	part := strings.ToLower(strings.TrimSpace(m.orig.Part))
	if part == "" {
		part = "body"
	}

	var result bool
	switch strings.ToLower(strings.TrimSpace(m.orig.Type)) {
	case "status":
		for _, s := range m.orig.Status {
			if rsp.StatusCode == s {
				result = true
				break
			}
		}
	case "word":
		// Use extended evaluator when condition or case-insensitive set,
		// otherwise fall back to the simple "any" semantics for compat.
		if m.orig.Condition != "" || m.orig.CaseInsensitive {
			// Extended matcher honours `part: all` as well.
			extResp := responsePartAware(rsp, part)
			result = evalWordsExtendedOnString(m.orig.Words, m.orig.Condition, m.orig.CaseInsensitive, extResp)
		} else {
			hay := responsePart(rsp, part)
			for _, w := range m.orig.Words {
				if w != "" && strings.Contains(hay, w) {
					result = true
					break
				}
			}
		}
	case "regex":
		hay := responsePartAware(rsp, part)
		if strings.EqualFold(strings.TrimSpace(m.orig.Condition), "and") {
			// AND across regex patterns
			allOk := len(m.regexps) > 0
			for _, re := range m.regexps {
				if re == nil || !re.MatchString(hay) {
					allOk = false
					break
				}
			}
			result = allOk
		} else {
			for _, re := range m.regexps {
				if re != nil && re.MatchString(hay) {
					result = true
					break
				}
			}
		}
	case "binary":
		// Nuclei-compat: hex-encoded byte-pattern matcher.
		result = evalBinaryMatcher(m.orig.Binary, m.orig.Condition, part, rsp)
	case "dsl":
		// Nuclei-compat: expression language matcher.
		result = evalDSL(m.orig.DSL, m.orig.Condition, rsp)
	}

	if m.orig.Negative {
		return !result
	}
	return result
}

// responsePartAware dispatches to responsePartExtended (defined in
// nuclei_compat.go) when the part is one of the extended values
// ("all", "request"), and falls back to the base responsePart otherwise.
// Keeping this wrapper here avoids having to change every existing caller.
func responsePartAware(rsp *httpx.Response, part string) string {
	p := strings.ToLower(strings.TrimSpace(part))
	if p == "all" || p == "request" {
		return responsePartExtended(rsp, p)
	}
	return responsePart(rsp, part)
}

// evalWordsExtendedOnString is a thin wrapper matching the signature
// evalMatcherPrecomp expects. Delegates to evalWordsExtended in
// nuclei_compat.go by reconstructing the walk on the already-extracted
// haystack; it duplicates the loop to avoid a second responsePart call.
func evalWordsExtendedOnString(words []string, condition string, caseInsensitive bool, hay string) bool {
	if len(words) == 0 {
		return false
	}
	if caseInsensitive {
		hay = strings.ToLower(hay)
	}
	andMode := strings.EqualFold(strings.TrimSpace(condition), "and")
	for _, w := range words {
		if w == "" {
			continue
		}
		needle := w
		if caseInsensitive {
			needle = strings.ToLower(needle)
		}
		found := strings.Contains(hay, needle)
		if andMode && !found {
			return false
		}
		if !andMode && found {
			return true
		}
	}
	return andMode
}

// ---------------------------------------------------------------------------
// Extractor execution
// ---------------------------------------------------------------------------

func runExtractor(ext precompiledExtractor, rsp *httpx.Response) (string, bool) {
	if rsp == nil || ext.re == nil {
		return "", false
	}
	part := strings.ToLower(strings.TrimSpace(ext.orig.Part))
	if part == "" {
		part = "body"
	}
	hay := responsePart(rsp, part)

	switch strings.ToLower(strings.TrimSpace(ext.orig.Type)) {
	case "regex":
		matches := ext.re.FindStringSubmatch(hay)
		if matches == nil {
			return "", false
		}
		group := ext.orig.Group
		if group < 0 || group >= len(matches) {
			group = 0
		}
		return matches[group], true
	}
	return "", false
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func buildRequestURL(base *url.URL, spec TemplateRequest, vars map[string]string) (string, error) {
	path := interpolate(spec.Path, vars)
	rel, err := url.Parse(path)
	if err != nil {
		return "", err
	}
	u := base.ResolveReference(rel)
	if len(spec.Params) > 0 {
		q := u.Query()
		for k, v := range spec.Params {
			q.Set(k, interpolate(v, vars))
		}
		u.RawQuery = q.Encode()
	}
	return u.String(), nil
}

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

func interpolate(s string, vars map[string]string) string {
	out := s
	for k, v := range vars {
		out = strings.ReplaceAll(out, "{{"+k+"}}", v)
	}
	return out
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

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
