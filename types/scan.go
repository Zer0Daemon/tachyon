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

// GlobalPaths: Universal hidden paths for discovery
var GlobalPaths = []string{
	"admin", "login", "api", "v1", "config", "backup", "search", 
	"dev", "test", "uploads", ".env", "phpinfo.php", "index.php",
}

type ScanRequest struct {
	URL     string
	Method  string
	Headers map[string]string
}

type Evidence struct {
	// Step indicates where this evidence sits in a PoC chain
	// (e.g. "base", "trigger", "aha"), when applicable.
	Step string `json:"step,omitempty"`
	// Title is a human-readable short name for this evidence item.
	Title string `json:"title,omitempty"`
	// URL is the final URL requested for this evidence.
	URL string `json:"url,omitempty"`
	// Snippet is a small excerpt supporting the claim (not full body).
	Snippet string `json:"snippet,omitempty"`
	// StatusCode is the HTTP status observed.
	StatusCode int `json:"status_code,omitempty"`
	// Notes can include matching rule, parameter name, etc.
	Notes string `json:"notes,omitempty"`
}

type Verification struct {
	// Status is one of: "unverified", "suspected", "verified".
	Status string `json:"status,omitempty"`
	// Confidence is 0..1.
	Confidence float64 `json:"confidence,omitempty"`
	// Method describes how the verification was done.
	Method string `json:"method,omitempty"`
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
}

type Results struct {
	ScanTarget string    `json:"scan_target"`
	RunDate    string    `json:"run_date"`
	Findings   []Finding `json:"findings"`
}

// ToJSON converts the results struct into a pretty-printed JSON byte array
func (r *Results) ToJSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}