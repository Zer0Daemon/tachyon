package report

import (
	"strings"
	"testing"

	"github.com/Zer0Daemon/tachyon/types"
)

// Valid SQLi against a 200 response with strong differential signals
// and an app marker should keep its high confidence (and ideally tick
// up by the +0.05 app-marker boost). It must NOT be downgraded.
func TestCalibrateConfidence_ValidSQLi200KeepsHighConfidence(t *testing.T) {
	f := types.Finding{
		VulnerabilityID: "S-001",
		Severity:        "CRITICAL",
		Description:     "SQL injection via param id",
		Request:         types.ScanRequest{URL: "https://example.com/api/orders?id=1", Method: "GET", InjectedParam: "id"},
		Verification:    types.Verification{Status: "verified", Confidence: 0.9, Method: "error-signature+boolean"},
		Evidence: []types.Evidence{{
			Step:       "trigger",
			StatusCode: 200,
			Notes:      "param=id base_code=200 base_len=1024 inj_code=200 inj_len=2048 content_type=text/html app_marker=true",
			Snippet:    "<html><body>order #42 ng-app=\"shop\"</body></html>",
		}},
	}
	got, reason := CalibrateConfidence(f)
	if got < 0.9 {
		t.Fatalf("expected confidence to remain >= 0.9 for valid SQLi, got %.2f (reason=%q)", got, reason)
	}
	if got > 1.0 {
		t.Fatalf("expected confidence clamped at 1.0, got %.2f", got)
	}
}

// SQLi-style finding that landed on a 404 page should have its
// confidence reduced — the response context says we hit a fallback,
// not the real endpoint. Reason text must mention 404.
func TestCalibrateConfidence_SQLiOn404PageReduced(t *testing.T) {
	f := types.Finding{
		VulnerabilityID: "S-001",
		Severity:        "CRITICAL",
		Description:     "SQL injection via param id",
		Request:         types.ScanRequest{URL: "https://example.com/api/orders?id=1", Method: "GET", InjectedParam: "id"},
		Verification:    types.Verification{Status: "suspected", Confidence: 0.7, Method: "error-signature"},
		Evidence: []types.Evidence{{
			Step:       "trigger",
			StatusCode: 404,
			Notes:      "param=id base_code=404 base_len=512 inj_code=404 inj_len=512 content_type=text/html",
			Snippet:    "<html><body>404 Not Found</body></html>",
		}},
	}
	got, reason := CalibrateConfidence(f)
	if got >= 0.7 {
		t.Fatalf("expected reduced confidence on 404, got %.2f (reason=%q)", got, reason)
	}
	if !strings.Contains(strings.ToLower(reason), "404") {
		t.Fatalf("expected reason to mention 404 context, got %q", reason)
	}
}

// Headless-XSS finding (alert fired in real browser) is the strongest
// possible XSS signal and must not be reduced even if the reflection
// evidence looks weak in isolation.
func TestCalibrateConfidence_HeadlessXSSStaysHigh(t *testing.T) {
	f := types.Finding{
		VulnerabilityID: "X-001",
		Severity:        "HIGH",
		Description:     "Reflected XSS confirmed via headless browser",
		Request:         types.ScanRequest{URL: "https://example.com/search", Method: "GET", InjectedParam: "q"},
		Verification:    types.Verification{Status: "verified", Confidence: 0.95, Method: "headless-execution"},
		Evidence: []types.Evidence{{
			Step:       "confirm",
			StatusCode: 200,
			Notes:      "param=q context=script payload=<script>alert(1)</script> headless-alert=true",
		}},
	}
	got, reason := CalibrateConfidence(f)
	if got < 0.9 {
		t.Fatalf("expected headless XSS confidence >= 0.9, got %.2f (reason=%q)", got, reason)
	}
}

// Identical-baseline (injected response byte-for-byte equal to the
// benign baseline) signals no observable effect — confidence must
// drop. This applies only to non-strong signals; a time-based SQLi
// proves itself by timing, not body diff.
func TestCalibrateConfidence_IdenticalResponseReduced(t *testing.T) {
	f := types.Finding{
		VulnerabilityID: "S-002",
		Severity:        "HIGH",
		Description:     "Boolean-blind SQL injection",
		Request:         types.ScanRequest{URL: "https://example.com/list?id=1", Method: "GET", InjectedParam: "id"},
		Verification:    types.Verification{Status: "suspected", Confidence: 0.6, Method: "error-signature"},
		Evidence: []types.Evidence{{
			Step:       "trigger",
			StatusCode: 200,
			Notes:      "param=id base_code=200 base_len=1024 inj_code=200 inj_len=1024 content_type=text/html",
		}},
	}
	got, reason := CalibrateConfidence(f)
	if got >= 0.6 {
		t.Fatalf("expected reduced confidence for identical baseline, got %.2f (reason=%q)", got, reason)
	}
	if !strings.Contains(strings.ToLower(reason), "identical") {
		t.Fatalf("expected reason to mention identical baseline, got %q", reason)
	}
}

// XSS finding whose response Content-Type is binary cannot execute in
// a browser — confidence should drop and the reason should explain.
func TestCalibrateConfidence_XSSOnBinaryContentTypeReduced(t *testing.T) {
	f := types.Finding{
		VulnerabilityID: "X-001",
		Severity:        "HIGH",
		Description:     "Reflected XSS",
		Request:         types.ScanRequest{URL: "https://example.com/api/icon", Method: "GET", InjectedParam: "q"},
		Verification:    types.Verification{Status: "suspected", Confidence: 0.7, Method: "html-reflection"},
		Evidence: []types.Evidence{{
			Step:       "trigger",
			StatusCode: 200,
			Notes:      "param=q content_type=image/png",
		}},
	}
	got, reason := CalibrateConfidence(f)
	if got >= 0.7 {
		t.Fatalf("expected reduced confidence for binary content-type XSS, got %.2f (reason=%q)", got, reason)
	}
	if !strings.Contains(reason, "binary") {
		t.Fatalf("expected reason to mention binary content-type, got %q", reason)
	}
}

// SSRF metadata fingerprint is a strong signal — even without an app
// marker or extra context it should retain its high floor.
func TestCalibrateConfidence_SSRFMetadataKeepsFloor(t *testing.T) {
	f := types.Finding{
		VulnerabilityID: "SS-001",
		Severity:        "CRITICAL",
		Description:     "SSRF via cloud metadata",
		Request:         types.ScanRequest{URL: "https://api.example.com/fetch?url=x", Method: "GET", InjectedParam: "url"},
		Verification:    types.Verification{Status: "verified", Confidence: 0.92, Method: "metadata-fingerprint"},
		Evidence: []types.Evidence{{
			Step:       "evidence",
			StatusCode: 200,
			Notes:      "provider=aws matched_fingerprint=ami-id target=cloud-metadata",
		}},
	}
	got, _ := CalibrateConfidence(f)
	if got < 0.9 {
		t.Fatalf("expected SSRF metadata confidence to stay >= 0.9, got %.2f", got)
	}
}

// Findings without numeric confidence (some discovery checks) must
// pass through untouched — calibration shouldn't materialise a number.
func TestCalibrateConfidence_NoConfidenceNoOp(t *testing.T) {
	f := types.Finding{
		VulnerabilityID: "D-001",
		Severity:        "LOW",
		Description:     "Discovered /admin",
		Request:         types.ScanRequest{URL: "https://example.com/admin", Method: "GET"},
		Verification:    types.Verification{Status: "unverified"},
		Evidence:        []types.Evidence{{Step: "evidence", StatusCode: 200}},
	}
	got, reason := CalibrateConfidence(f)
	if got != 0 || reason != "" {
		t.Fatalf("expected pass-through, got conf=%.2f reason=%q", got, reason)
	}
}

// Verified-status finding with a borderline 5xx context: the floor
// keeps it above 0.7. The score should drop a little but not into
// noise territory.
func TestCalibrateConfidence_VerifiedFindingFloor(t *testing.T) {
	f := types.Finding{
		VulnerabilityID: "S-001",
		Severity:        "CRITICAL",
		Description:     "Verified SQL injection",
		Request:         types.ScanRequest{URL: "https://example.com/api/x", Method: "GET", InjectedParam: "id"},
		Verification:    types.Verification{Status: "verified", Confidence: 0.78, Method: "error-signature"},
		Evidence: []types.Evidence{{
			Step:       "trigger",
			StatusCode: 500,
			Notes:      "param=id inj_code=500 inj_len=200 base_code=200 base_len=400",
			Snippet:    "Internal Server Error",
		}},
	}
	got, _ := CalibrateConfidence(f)
	if got < 0.7 {
		t.Fatalf("expected verified-finding floor 0.7, got %.2f", got)
	}
}

// applyConfidenceCalibration appends a calibration evidence row only
// when something actually changed. A no-op call leaves evidence alone.
func TestApplyConfidenceCalibration_AppendsExplanation(t *testing.T) {
	f := types.Finding{
		VulnerabilityID: "S-001",
		Verification:    types.Verification{Status: "suspected", Confidence: 0.7, Method: "error-signature"},
		Evidence: []types.Evidence{{
			Step:       "trigger",
			StatusCode: 404,
			Notes:      "param=id inj_code=404 inj_len=120 base_code=404 base_len=120",
		}},
	}
	out := applyConfidenceCalibration(f)
	if out.Verification.Confidence >= 0.7 {
		t.Fatalf("expected confidence to drop, got %.2f", out.Verification.Confidence)
	}
	hasCalib := false
	for _, ev := range out.Evidence {
		if ev.Step == "calibration" {
			hasCalib = true
			if !strings.Contains(ev.Notes, "context_adjustment=") {
				t.Fatalf("calibration row missing adjustment note: %+v", ev)
			}
			break
		}
	}
	if !hasCalib {
		t.Fatalf("expected calibration evidence row, got %+v", out.Evidence)
	}
}

// End-to-end through BakeResults: a SQLi finding on a 404 page should
// arrive at the renderer with its confidence already adjusted and a
// calibration evidence row attached.
func TestBakeResults_AppliesConfidenceCalibration(t *testing.T) {
	r := types.Results{
		ScanTarget: "https://example.com",
		Findings: []types.Finding{{
			VulnerabilityID: "S-001",
			Severity:        "CRITICAL",
			Description:     "SQL injection via id",
			Request:         types.ScanRequest{URL: "https://example.com/missing?id=1", Method: "GET", InjectedParam: "id"},
			Verification:    types.Verification{Status: "suspected", Confidence: 0.75, Method: "error-signature"},
			Evidence: []types.Evidence{{
				Step:       "trigger",
				StatusCode: 404,
				Notes:      "param=id inj_code=404 inj_len=200 base_code=404 base_len=200 content_type=text/html",
				Snippet:    "Page Not Found",
			}},
		}},
	}
	out := BakeResults(r)
	if len(out.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(out.Findings))
	}
	got := out.Findings[0]
	if got.Verification.Confidence >= 0.75 {
		t.Fatalf("expected confidence reduced after bake, got %.2f", got.Verification.Confidence)
	}
	hasCalib := false
	for _, ev := range got.Evidence {
		if ev.Step == "calibration" {
			hasCalib = true
			break
		}
	}
	if !hasCalib {
		t.Fatalf("expected calibration evidence attached after bake, got %+v", got.Evidence)
	}
}
