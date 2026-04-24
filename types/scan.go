// tachyon/types/scan.go
package types

import (
	"encoding/json"
	"time"
)

// GlobalParameters: Universal inputs for fuzzing
var GlobalParameters = []string{
	"id", "q", "query", "search", "user", "username", "email",
	"page", "cat", "category", "txtSearch", "token", "file", "url",
}

// GlobalPaths: Universal hidden paths for discovery.
// Intentionally mixes directory names (admin, backup) and
// sensitive-file probes (.env, .git/HEAD, web.config) so D-001
// doubles as a forced-browse + sensitive-file probe. Any 200/3xx
// hit here is recursively handed to the crawler so it explores the
// new subtree for further endpoints.
var GlobalPaths = []string{
	"admin", "login", "api", "v1", "config", "backup", "search",
	"dev", "test", "uploads", "phpinfo.php", "index.php",
	// sensitive files / VCS / editor / cloud metadata leaks
	".env", ".env.local", ".env.backup", ".env.production",
	".git/HEAD", ".git/config", ".git/index", ".gitignore",
	".svn/entries", ".hg/hgrc", ".DS_Store",
	"web.config", "web.config.bak", "wp-config.php.bak",
	"config.php.bak", "config.bak",
	"server-status", "server-info",
	// backups / database dumps
	"backup.zip", "backup.tar.gz", "db.sql", "dump.sql",
	// framework configs / credentials frequently left in web root
	"settings.py", "id_rsa", ".ssh/authorized_keys",
	// operational / management surfaces
	"debug", "actuator/health", "actuator/env",
}

// ScanRequest records everything needed to reproduce the request
// that triggered a finding. Body / Headers previously existed only
// partially — we now capture them consistently so PoC rendering can
// emit a faithful curl or raw HTTP block.
type ScanRequest struct {
	URL     string            `json:"url,omitempty"`
	Method  string            `json:"method,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
	// Parameter that carried the payload, when applicable. Lets the
	// PoC renderer highlight the injection point in the output.
	InjectedParam string `json:"injected_param,omitempty"`
}

type Evidence struct {
	Step       string `json:"step,omitempty"`
	Title      string `json:"title,omitempty"`
	URL        string `json:"url,omitempty"`
	Snippet    string `json:"snippet,omitempty"`
	StatusCode int    `json:"status_code,omitempty"`
	Notes      string `json:"notes,omitempty"`
}

type Verification struct {
	Status     string  `json:"status,omitempty"`
	Confidence float64 `json:"confidence,omitempty"`
	Method     string  `json:"method,omitempty"`
}

// Reproduction holds rendered PoC artefacts attached to a finding
// by the baking step. All fields are optional — callers render only
// what's populated. A nil/empty Reproduction means the finding is
// non-reproducible (discovery / info findings, for example).
type Reproduction struct {
	// Curl is a shell-ready one-liner. Single line, properly quoted,
	// safe to copy-paste into bash/zsh. Empty when the finding can't
	// be reproduced with a single request.
	Curl string `json:"curl,omitempty"`
	// RawHTTP is the request formatted as an HTTP/1.1 wire message,
	// suitable for pasting into Burp Repeater. Includes the full
	// request line, headers, blank line, and body if present.
	RawHTTP string `json:"raw_http,omitempty"`
	// Expected describes what a successful reproduction looks like
	// in the response ("look for SQL error", "response time > 3s",
	// "body contains 'root:x:0:0'", etc.). Human-readable.
	Expected string `json:"expected,omitempty"`
}

// Reference is a single external link attached to a finding. Populated
// by the reference enrichment step. Source is one of: "cwe", "owasp",
// "cve", "portswigger", "vendor", "other".
type Reference struct {
	Source string `json:"source,omitempty"`
	ID     string `json:"id,omitempty"`
	URL    string `json:"url,omitempty"`
	Title  string `json:"title,omitempty"`
}

// Impact is a short free-text explanation of what an attacker gains
// if this finding is exploited. Populated for findings that have a
// non-trivial impact narrative; stays empty for self-explanatory
// discovery findings.
type Impact struct {
	Summary string `json:"summary,omitempty"`
	// CVSS base score, if known (0..10). Zero means "unknown".
	CVSSBase float64 `json:"cvss_base,omitempty"`
}

// ChainOrigin tags a finding that was produced by a chained follow-up
// scan rather than the initial attack-surface pass. Source names the
// rule family that triggered the follow-up ("ssrf-chain",
// "redirect-chain", "traversal-chain"). ParentID / ParentURL name the
// upstream finding that provided the lead. Depth is 1 for findings
// triggered directly off an initial-scan finding, 2 for ones triggered
// off a depth-1 chained finding, and so on.
//
// The attached pointer is nil for non-chained findings, so JSON
// consumers get back-compat output by default. Renderers that want
// to surface the chain origin can look for this field.
type ChainOrigin struct {
	Source    string `json:"source,omitempty"`
	ParentID  string `json:"parent_id,omitempty"`
	ParentURL string `json:"parent_url,omitempty"`
	Depth     int    `json:"depth,omitempty"`
}

type Finding struct {
	VulnerabilityID string
	Severity        string
	Description     string
	Remediation     string
	HTTPResponse    []byte
	Request         ScanRequest
	TimeDiscovered  time.Time

	Verification Verification `json:"verification,omitempty"`
	Evidence     []Evidence   `json:"evidence,omitempty"`

	// Round-5 additions, all optional:
	//
	//   Repro       — rendered PoC (curl, raw HTTP, expected indicator)
	//   Impact      — narrative + CVSS base
	//   References  — CWE / OWASP / CVE / vendor links
	//   SeverityOriginal — the check's default severity before per-
	//                      instance context calibration. Kept so
	//                      reports can show "downgraded from HIGH".
	Repro            *Reproduction `json:"reproduction,omitempty"`
	Impact           *Impact       `json:"impact,omitempty"`
	References       []Reference   `json:"references,omitempty"`
	SeverityOriginal string        `json:"severity_original,omitempty"`

	// ChainOrigin is set only on findings produced by the attack-
	// chaining follow-up phase. Nil on everything else.
	ChainOrigin *ChainOrigin `json:"chain_origin,omitempty"`
}

// ScanStats carries the operational telemetry the end-of-run summary
// block renders. Populated incrementally by the scanner and handed
// to the text report at save time. Zero values are acceptable for any
// field — the renderer skips anything that's empty.
type ScanStats struct {
	Profile         string        `json:"profile,omitempty"`
	Duration        time.Duration `json:"duration,omitempty"`
	Requests        uint64        `json:"requests,omitempty"`
	EndpointsPhase1 int           `json:"endpoints_phase1,omitempty"`
	EndpointsPhase2 int           `json:"endpoints_phase2,omitempty"`
	EndpointsChain  int           `json:"endpoints_chain,omitempty"`

	// Chain-mode telemetry. Only populated when --chain was on.
	ChainTargets  int `json:"chain_targets,omitempty"`
	ChainMaxDepth int `json:"chain_max_depth,omitempty"`

	// Feature labels to list on the Features line. Order preserved
	// so the scanner decides the presentation.
	Features []string `json:"features,omitempty"`

	// AuthLabel describes the active auth state ("none",
	// "bearer+cookie", "login+jwt", etc.) for the summary.
	AuthLabel string `json:"auth_label,omitempty"`
}

type Results struct {
	ScanTarget string    `json:"scan_target"`
	RunDate    string    `json:"run_date"`
	Findings   []Finding `json:"findings"`

	// Stats carries scan telemetry used by the text renderer.
	// Machine outputs keep the field with omitempty so it's only
	// serialised when non-empty — back-compat for any downstream
	// parser that didn't know about it.
	Stats *ScanStats `json:"stats,omitempty"`
}

func (r *Results) ToJSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}
