package report

import (
	"strings"
	"testing"

	"github.com/Zer0Daemon/tachyon/types"
)

func TestBuildSummary_HasThreeSections(t *testing.T) {
	f := types.Finding{
		VulnerabilityID: "S-001",
		Request: types.ScanRequest{
			URL:           "https://example.com/login",
			Method:        "POST",
			InjectedParam: "username",
		},
		Evidence: []types.Evidence{{Notes: `signal=error-signature matched_error="syntax error at or near"`}},
	}
	out := BuildSummary(f)
	for _, head := range []string{"Summary:", "Impact:", "Fix:"} {
		if !strings.Contains(out, head) {
			t.Errorf("BuildSummary missing %q in output: %q", head, out)
		}
	}
}

func TestBuildSummarySections_SQLi_UsesSignalAndParam(t *testing.T) {
	f := types.Finding{
		VulnerabilityID: "S-001",
		Request: types.ScanRequest{
			URL:           "https://target/api/items?id=1",
			Method:        "GET",
			InjectedParam: "id",
		},
		Evidence: []types.Evidence{{Notes: "matched_error=PostgreSQL syntax error"}},
	}
	s := BuildSummarySections(f)
	if !strings.Contains(s.Summary, "`id`") {
		t.Errorf("Summary should mention parameter name `id`: %q", s.Summary)
	}
	if !strings.Contains(s.Summary, "error-signature") && !strings.Contains(s.Summary, "error message") {
		t.Errorf("Summary should reference the error-based signal: %q", s.Summary)
	}
	if !strings.Contains(s.Fix, "parameterised") {
		t.Errorf("Fix should mention parameterised queries: %q", s.Fix)
	}
}

func TestBuildSummarySections_BlindSQLi_TimeBased(t *testing.T) {
	f := types.Finding{
		VulnerabilityID: "S-002",
		Request: types.ScanRequest{
			URL:           "https://target/api/q",
			InjectedParam: "q",
		},
		Evidence: []types.Evidence{{Notes: "signal=time-based delay=5s"}},
	}
	s := BuildSummarySections(f)
	if !strings.Contains(s.Summary, "Blind") {
		t.Errorf("Summary should call out blind SQLi: %q", s.Summary)
	}
	if !strings.Contains(s.Summary, "time-based") {
		t.Errorf("Summary should mention time-based signal: %q", s.Summary)
	}
}

func TestBuildSummarySections_XSS_UsesContext(t *testing.T) {
	f := types.Finding{
		VulnerabilityID: "X-001",
		Request: types.ScanRequest{
			URL:           "https://app.example.com/search",
			InjectedParam: "q",
		},
		Evidence: []types.Evidence{{Notes: "context=script payload=alert(1)"}},
	}
	s := BuildSummarySections(f)
	if !strings.Contains(s.Summary, "Reflected XSS") {
		t.Errorf("Summary should label reflected XSS: %q", s.Summary)
	}
	if !strings.Contains(s.Summary, "<script>") {
		t.Errorf("Summary should mention the <script> context: %q", s.Summary)
	}
	if !strings.Contains(s.Fix, "Content-Security-Policy") {
		t.Errorf("Fix should mention CSP: %q", s.Fix)
	}
}

func TestBuildSummarySections_SSRF_Blind(t *testing.T) {
	f := types.Finding{
		VulnerabilityID: "S-003",
		Request: types.ScanRequest{
			URL:           "https://app/api/fetch",
			InjectedParam: "url",
		},
		Verification: types.Verification{Method: "oob-callback"},
	}
	s := BuildSummarySections(f)
	if !strings.Contains(s.Summary, "Server-side request forgery") {
		t.Errorf("Summary should label SSRF: %q", s.Summary)
	}
	if !strings.Contains(s.Summary, "out-of-band") && !strings.Contains(s.Summary, "callback") {
		t.Errorf("Summary should call out blind/oob signal: %q", s.Summary)
	}
}

func TestBuildSummarySections_Discovery_SensitiveFile(t *testing.T) {
	f := types.Finding{
		VulnerabilityID: "D-001",
		Request:         types.ScanRequest{URL: "https://app/.env"},
		Evidence:        []types.Evidence{{Notes: "category=sensitive-file"}},
	}
	s := BuildSummarySections(f)
	if !strings.Contains(s.Summary, "Sensitive file") {
		t.Errorf("Summary should label sensitive file: %q", s.Summary)
	}
	if !strings.Contains(s.Fix, "Remove the file") {
		t.Errorf("Fix should advise removing the file: %q", s.Fix)
	}
}

func TestBuildSummarySections_Generic_FallsBackToFields(t *testing.T) {
	f := types.Finding{
		VulnerabilityID: "Z-999",
		Description:     "Custom plugin issue",
		Remediation:     "follow vendor advice",
		Request:         types.ScanRequest{URL: "https://app/x"},
	}
	s := BuildSummarySections(f)
	if s.Summary == "" || s.Impact == "" || s.Fix == "" {
		t.Errorf("Generic fallback should populate all three sections: %+v", s)
	}
	if !strings.Contains(s.Fix, "vendor advice") {
		t.Errorf("Generic fallback should reuse the finding's Remediation: %q", s.Fix)
	}
}

func TestBuildSummary_OmitsEmptySection(t *testing.T) {
	// All-empty finding: BuildSummary should return a non-empty
	// generic block rather than headerless garbage.
	f := types.Finding{VulnerabilityID: "U-000"}
	out := BuildSummary(f)
	if out == "" {
		t.Fatalf("BuildSummary returned empty for unknown vuln")
	}
	// Each present section is prefixed with its label.
	for _, head := range []string{"Summary:", "Impact:", "Fix:"} {
		if !strings.Contains(out, head) {
			t.Errorf("expected %q label in output: %q", head, out)
		}
	}
}

func TestPentestMarkdown_IncludesSummarySections(t *testing.T) {
	r := types.Results{
		ScanTarget: "https://example.com",
		RunDate:    "2025-01-01",
		Findings: []types.Finding{{
			VulnerabilityID: "S-001",
			Severity:        "HIGH",
			Description:     "SQL injection",
			Request: types.ScanRequest{
				URL:           "https://example.com/login",
				Method:        "POST",
				InjectedParam: "username",
			},
			Evidence: []types.Evidence{{Notes: "signal=error-signature"}},
		}},
	}
	md, err := ToPentestMarkdown(r)
	if err != nil {
		t.Fatalf("ToPentestMarkdown error: %v", err)
	}
	body := string(md)
	for _, head := range []string{"#### Summary", "#### Impact", "#### Fix"} {
		if !strings.Contains(body, head) {
			t.Errorf("Markdown missing section header %q", head)
		}
	}
}

func TestPentestHTML_IncludesSummarySections(t *testing.T) {
	r := types.Results{
		ScanTarget: "https://example.com",
		RunDate:    "2025-01-01",
		Findings: []types.Finding{{
			VulnerabilityID: "X-001",
			Severity:        "MEDIUM",
			Description:     "Reflected XSS",
			Request: types.ScanRequest{
				URL:           "https://example.com/search",
				InjectedParam: "q",
			},
			Evidence: []types.Evidence{{Notes: "context=script"}},
		}},
	}
	out, err := ToPentestHTML(r)
	if err != nil {
		t.Fatalf("ToPentestHTML error: %v", err)
	}
	body := string(out)
	for _, head := range []string{"<h4>Summary</h4>", "<h4>Impact</h4>", "<h4>Fix</h4>"} {
		if !strings.Contains(body, head) {
			t.Errorf("HTML missing section header %q", head)
		}
	}
}

func TestDashboardHTML_IncludesNarrative(t *testing.T) {
	r := types.Results{
		ScanTarget: "https://example.com",
		RunDate:    "2025-01-01",
		Findings: []types.Finding{{
			VulnerabilityID: "T-001",
			Severity:        "HIGH",
			Description:     "Path traversal",
			Request:         types.ScanRequest{URL: "https://example.com/view", InjectedParam: "file"},
			Evidence:        []types.Evidence{{Notes: `matched_fingerprint="root:x:0:0"`}},
		}},
	}
	out, err := ToHTML(r)
	if err != nil {
		t.Fatalf("ToHTML error: %v", err)
	}
	body := string(out)
	if !strings.Contains(body, "Summary</strong>") {
		t.Errorf("dashboard HTML missing Summary block: %q", body)
	}
	if !strings.Contains(body, "Impact</strong>") {
		t.Errorf("dashboard HTML missing Impact block")
	}
	if !strings.Contains(body, "Fix</strong>") {
		t.Errorf("dashboard HTML missing Fix block")
	}
}
