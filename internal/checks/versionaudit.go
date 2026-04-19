package checks

import (
	"context"
	"embed"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/Zer0Daemon/tachyon/internal/engine"
	"github.com/Zer0Daemon/tachyon/internal/httpx"
	"github.com/Zer0Daemon/tachyon/types"
	"gopkg.in/yaml.v3"
)

//go:embed versiondb.yaml
var versionDBFS embed.FS

type VersionAudit struct{}

func NewVersionAudit() *VersionAudit { return &VersionAudit{} }

func (v *VersionAudit) ID() string          { return "V-000" }
func (v *VersionAudit) Name() string        { return "Version Audit" }
func (v *VersionAudit) Description() string { return "Matches software versions against known vulnerable ranges and confirms when possible" }

type versionDB struct {
	Rules []versionRule `yaml:"rules"`
}

type versionRule struct {
	ID          string `yaml:"id"`
	Product     string `yaml:"product"`
	Severity    string `yaml:"severity"`
	Description string `yaml:"description"`
	Remediation string `yaml:"remediation"`

	Header headerRule `yaml:"header"`

	Vulnerable vulnerableVersions `yaml:"vulnerable_versions"`
	Confirm    *confirmProbe      `yaml:"confirm"`
}

type headerRule struct {
	Name               string `yaml:"name"`
	Regex              string `yaml:"regex"`
	VersionCaptureGroup int   `yaml:"version_capture_group"`
}

type vulnerableVersions struct {
	AnyOf []versionMatch `yaml:"any_of"`
}

type versionMatch struct {
	Equals string `yaml:"equals,omitempty"`
	Lt     string `yaml:"lt,omitempty"`
	Lte    string `yaml:"lte,omitempty"`
	Gt     string `yaml:"gt,omitempty"`
	Gte    string `yaml:"gte,omitempty"`
}

type confirmProbe struct {
	Method             string   `yaml:"method"`
	Path               string   `yaml:"path"`
	MatchBodySubstrings []string `yaml:"match_body_substrings"`
}

func (v *VersionAudit) Run(ctx context.Context, client *httpx.Client, ep engine.Endpoint) ([]types.Finding, []engine.Endpoint, error) {
	db, err := loadVersionDB()
	if err != nil {
		return nil, nil, nil
	}

	// Fetch headers once.
	rsp, err := client.Get(ctx, ep.URL)
	if err != nil || rsp == nil {
		return nil, nil, nil
	}

	var findings []types.Finding
	for _, rule := range db.Rules {
		hv := rsp.Header.Get(rule.Header.Name)
		if hv == "" {
			continue
		}

		re, err := regexp.Compile(rule.Header.Regex)
		if err != nil {
			continue
		}
		m := re.FindStringSubmatch(hv)
		if m == nil {
			continue
		}
		gi := rule.Header.VersionCaptureGroup
		if gi <= 0 || gi >= len(m) {
			continue
		}
		version := strings.TrimSpace(m[gi])
		if version == "" {
			continue
		}

		if !isVulnerableVersion(version, rule.Vulnerable) {
			continue
		}

		status := "suspected"
		conf := 0.75
		method := "version-match"
		var evidence []types.Evidence
		evidence = append(evidence, types.Evidence{
			URL:        ep.URL,
			StatusCode: rsp.StatusCode,
			Snippet:    hv,
			Notes:      fmt.Sprintf("%s header matched version=%s product=%s", rule.Header.Name, version, rule.Product),
		})

		// Optional confirmation probe.
		if rule.Confirm != nil && rule.Confirm.Path != "" {
			verified, ev := runConfirm(ctx, client, ep.URL, *rule.Confirm)
			if ev.URL != "" {
				evidence = append(evidence, ev)
			}
			if verified {
				status = "verified"
				conf = 0.95
				method = "version-match+confirm-probe"
			} else {
				// Still a useful lead if version matched.
				conf = 0.80
			}
		}

		findings = append(findings, types.Finding{
			VulnerabilityID: rule.ID,
			Severity:        rule.Severity,
			Description:     rule.Description,
			Remediation:     rule.Remediation,
			Request:         types.ScanRequest{URL: ep.URL, Method: http.MethodGet},
			Verification:    types.Verification{Status: status, Confidence: conf, Method: method},
			Evidence:        evidence,
		})
	}

	return findings, nil, nil
}

func loadVersionDB() (*versionDB, error) {
	b, err := versionDBFS.ReadFile("versiondb.yaml")
	if err != nil {
		return nil, err
	}
	var db versionDB
	if err := yaml.Unmarshal(b, &db); err != nil {
		return nil, err
	}
	return &db, nil
}

func runConfirm(ctx context.Context, client *httpx.Client, baseRaw string, probe confirmProbe) (bool, types.Evidence) {
	base, err := url.Parse(baseRaw)
	if err != nil {
		return false, types.Evidence{}
	}
	rel, err := url.Parse(probe.Path)
	if err != nil {
		return false, types.Evidence{}
	}
	u := base.ResolveReference(rel).String()

	method := probe.Method
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequest(method, u, nil)
	if err != nil {
		return false, types.Evidence{}
	}
	rsp, err := client.Do(ctx, req)
	if err != nil || rsp == nil {
		return false, types.Evidence{URL: u, Notes: "confirm-probe-error"}
	}
	body := string(rsp.Body)
	for _, s := range probe.MatchBodySubstrings {
		if s != "" && strings.Contains(body, s) {
			return true, types.Evidence{
				URL:        u,
				StatusCode: rsp.StatusCode,
				Snippet:    snippetAroundVA(body, s, 220),
				Notes:      "confirm-probe-match",
			}
		}
	}
	return false, types.Evidence{
		URL:        u,
		StatusCode: rsp.StatusCode,
		Snippet:    body[:minVA(len(body), 220)],
		Notes:      "confirm-probe-no-match",
	}
}

func snippetAroundVA(haystack, needle string, max int) string {
	if max <= 0 {
		max = 180
	}
	i := strings.Index(haystack, needle)
	if i < 0 {
		if len(haystack) > max {
			return haystack[:max]
		}
		return haystack
	}
	start := i - max/2
	if start < 0 {
		start = 0
	}
	end := start + max
	if end > len(haystack) {
		end = len(haystack)
	}
	return haystack[start:end]
}

func minVA(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func isVulnerableVersion(ver string, vuln vulnerableVersions) bool {
	for _, m := range vuln.AnyOf {
		if matchVersion(ver, m) {
			return true
		}
	}
	return false
}

func matchVersion(ver string, m versionMatch) bool {
	if m.Equals != "" {
		return compareVersion(ver, m.Equals) == 0
	}
	if m.Lt != "" {
		return compareVersion(ver, m.Lt) < 0
	}
	if m.Lte != "" {
		return compareVersion(ver, m.Lte) <= 0
	}
	if m.Gt != "" {
		return compareVersion(ver, m.Gt) > 0
	}
	if m.Gte != "" {
		return compareVersion(ver, m.Gte) >= 0
	}
	return false
}

// compareVersion compares dotted numeric versions like 2.4.49.
// Returns -1 if a<b, 0 if a==b, 1 if a>b.
func compareVersion(a, b string) int {
	aa := parseDotted(a)
	bb := parseDotted(b)
	n := len(aa)
	if len(bb) > n {
		n = len(bb)
	}
	for i := 0; i < n; i++ {
		av := 0
		if i < len(aa) {
			av = aa[i]
		}
		bv := 0
		if i < len(bb) {
			bv = bb[i]
		}
		if av < bv {
			return -1
		}
		if av > bv {
			return 1
		}
	}
	return 0
}

func parseDotted(s string) []int {
	parts := strings.Split(strings.TrimSpace(s), ".")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		// strip trailing non-digits like "2.4.49 (Unix)"
		p = trimNonDigitSuffix(p)
		n, err := strconv.Atoi(p)
		if err != nil {
			break
		}
		out = append(out, n)
	}
	return out
}

func trimNonDigitSuffix(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return s[:i]
		}
	}
	return s
}

