package report

import (
	"strings"
	"testing"

	"github.com/Zer0Daemon/tachyon/types"
)

// findFinding returns the first finding matching id+description-substring,
// or nil. Tests assert against specific groupings and need to fish the
// right finding out of the baked slice.
func findFinding(in []types.Finding, id, descContains string) *types.Finding {
	for i := range in {
		if in[i].VulnerabilityID != id {
			continue
		}
		if descContains == "" || strings.Contains(in[i].Description, descContains) {
			return &in[i]
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Dedupe / signal-type separation
// ---------------------------------------------------------------------------

// XSS in two different HTML contexts on the same param/URL must NOT
// merge — they're distinct vulnerabilities with distinct exploitation
// paths. Same goes for separate signal kinds.
func TestBake_XSSContextsKeptSeparate(t *testing.T) {
	r := types.Results{
		ScanTarget: "https://example.com",
		Findings: []types.Finding{
			{
				VulnerabilityID: "X-001",
				Severity:        "HIGH",
				Description:     "Reflected XSS at /a (Param: q, Context: script, Method: GET)",
				Request:         types.ScanRequest{URL: "https://example.com/a?q=1", Method: "GET", InjectedParam: "q"},
				Verification:    types.Verification{Status: "verified", Confidence: 0.9, Method: "html-reflection+context"},
				Evidence: []types.Evidence{{
					Step: "trigger", Notes: "param=q context=script payload=<script>x</script>",
				}},
			},
			{
				VulnerabilityID: "X-001",
				Severity:        "HIGH",
				Description:     "Reflected XSS at /a (Param: q, Context: attribute-double-quote, Method: GET)",
				Request:         types.ScanRequest{URL: "https://example.com/a?q=1", Method: "GET", InjectedParam: "q"},
				Verification:    types.Verification{Status: "verified", Confidence: 0.9, Method: "html-reflection+context"},
				Evidence: []types.Evidence{{
					Step: "trigger", Notes: `param=q context=attribute-double-quote payload="><svg/onload=x>`,
				}},
			},
		},
	}
	out := BakeResults(r)
	xss := 0
	for _, f := range out.Findings {
		if f.VulnerabilityID == "X-001" {
			xss++
		}
	}
	if xss != 2 {
		t.Fatalf("expected two distinct X-001 findings (script vs attribute), got %d:\n%+v", xss, out.Findings)
	}
}

// SSRF direct (connect-error echo on loopback) and metadata (cloud
// fingerprint) are different signal types; they must remain separate
// even when grouped against the same endpoint.
func TestBake_SSRFSignalsKeptSeparate(t *testing.T) {
	r := types.Results{
		ScanTarget: "https://api.example.com",
		Findings: []types.Finding{
			{
				VulnerabilityID: "S-003",
				Severity:        "HIGH",
				Description:     "SSRF via loopback-ipv4",
				Request:         types.ScanRequest{URL: "https://api.example.com/fetch?url=x", Method: "GET", InjectedParam: "url"},
				Verification:    types.Verification{Status: "verified", Method: "connect-error-echo"},
				Evidence: []types.Evidence{{
					Step: "trigger", Notes: `target=loopback-ipv4 host=127.0.0.1 matched_fragment="connection refused"`,
				}},
			},
			{
				VulnerabilityID: "S-003",
				Severity:        "HIGH",
				Description:     "SSRF via cloud-metadata",
				Request:         types.ScanRequest{URL: "https://api.example.com/fetch?url=x", Method: "GET", InjectedParam: "url"},
				Verification:    types.Verification{Status: "verified", Method: "connect-error-echo"},
				Evidence: []types.Evidence{{
					Step: "trigger", Notes: `target=cloud-metadata host=169.254.169.254 matched_fragment="connection refused"`,
				}},
			},
		},
	}
	out := BakeResults(r)
	ssrf := 0
	for _, f := range out.Findings {
		if f.VulnerabilityID == "S-003" {
			ssrf++
		}
	}
	if ssrf != 2 {
		t.Fatalf("expected SSRF direct and metadata to remain separate, got %d:\n%+v", ssrf, out.Findings)
	}
}

// Two findings sharing every key dimension SHOULD merge, with a
// "(N variants detected)" badge attached and evidence aggregated.
func TestBake_DuplicateFindingsMergeWithVariantBadge(t *testing.T) {
	r := types.Results{
		ScanTarget: "https://example.com",
		Findings: []types.Finding{
			{
				VulnerabilityID: "X-001",
				Severity:        "HIGH",
				Description:     "Reflected XSS at /a (Param: q, Context: script, Method: GET)",
				Request:         types.ScanRequest{URL: "https://example.com/a?q=1", Method: "GET", InjectedParam: "q"},
				Verification:    types.Verification{Status: "verified", Confidence: 0.85, Method: "html-reflection+context"},
				Evidence: []types.Evidence{{
					Step: "trigger", Notes: "param=q context=script payload=<script>1</script>",
				}},
			},
			{
				VulnerabilityID: "X-001",
				Severity:        "HIGH",
				Description:     "Reflected XSS at /a (Param: q, Context: script, Method: GET)",
				Request:         types.ScanRequest{URL: "https://example.com/a?q=2", Method: "GET", InjectedParam: "q"},
				Verification:    types.Verification{Status: "verified", Confidence: 0.85, Method: "html-reflection+context"},
				Evidence: []types.Evidence{{
					Step: "trigger", Notes: "param=q context=script payload=<script>2</script>",
				}},
			},
			{
				VulnerabilityID: "X-001",
				Severity:        "HIGH",
				Description:     "Reflected XSS at /a (Param: q, Context: script, Method: GET)",
				Request:         types.ScanRequest{URL: "https://example.com/a?q=3", Method: "GET", InjectedParam: "q"},
				Verification:    types.Verification{Status: "verified", Confidence: 0.85, Method: "html-reflection+context"},
				Evidence: []types.Evidence{{
					Step: "trigger", Notes: "param=q context=script payload=<script>3</script>",
				}},
			},
		},
	}
	out := BakeResults(r)
	xs := 0
	var got *types.Finding
	for i := range out.Findings {
		if out.Findings[i].VulnerabilityID == "X-001" {
			xs++
			got = &out.Findings[i]
		}
	}
	if xs != 1 {
		t.Fatalf("expected one merged X-001 finding, got %d", xs)
	}
	if !strings.Contains(got.Description, "(3 variants detected)") {
		t.Fatalf("expected variant count in description, got %q", got.Description)
	}
}

// Different injected parameters on the same URL/context must NOT merge.
func TestBake_DifferentParametersKeptSeparate(t *testing.T) {
	r := types.Results{
		ScanTarget: "https://example.com",
		Findings: []types.Finding{
			{
				VulnerabilityID: "X-001",
				Severity:        "HIGH",
				Description:     "Reflected XSS at /a (Param: q, Context: script)",
				Request:         types.ScanRequest{URL: "https://example.com/a", Method: "GET", InjectedParam: "q"},
				Verification:    types.Verification{Method: "html-reflection+context"},
				Evidence:        []types.Evidence{{Step: "trigger", Notes: "param=q context=script"}},
			},
			{
				VulnerabilityID: "X-001",
				Severity:        "HIGH",
				Description:     "Reflected XSS at /a (Param: search, Context: script)",
				Request:         types.ScanRequest{URL: "https://example.com/a", Method: "GET", InjectedParam: "search"},
				Verification:    types.Verification{Method: "html-reflection+context"},
				Evidence:        []types.Evidence{{Step: "trigger", Notes: "param=search context=script"}},
			},
		},
	}
	out := BakeResults(r)
	if c := countByID(out.Findings, "X-001"); c != 2 {
		t.Fatalf("expected per-parameter findings to stay separate, got %d", c)
	}
}

// Same URL/param but different locations (query vs JSON body) must
// NOT merge — the injection points differ.
func TestBake_DifferentLocationsKeptSeparate(t *testing.T) {
	r := types.Results{
		ScanTarget: "https://example.com",
		Findings: []types.Finding{
			{
				VulnerabilityID: "X-001",
				Severity:        "HIGH",
				Description:     "Reflected XSS via GET",
				Request:         types.ScanRequest{URL: "https://example.com/a", Method: "GET", InjectedParam: "q"},
				Verification:    types.Verification{Method: "html-reflection+context"},
				Evidence:        []types.Evidence{{Step: "trigger", Notes: "param=q context=script"}},
			},
			{
				VulnerabilityID: "X-001",
				Severity:        "HIGH",
				Description:     "Reflected XSS via POST JSON",
				Request:         types.ScanRequest{URL: "https://example.com/a", Method: "POST", InjectedParam: "q"},
				Verification:    types.Verification{Method: "post-body+html-reflection+context"},
				Evidence:        []types.Evidence{{Step: "trigger", Notes: "method=POST param=q body_type=json context=script"}},
			},
		},
	}
	out := BakeResults(r)
	if c := countByID(out.Findings, "X-001"); c != 2 {
		t.Fatalf("expected GET and POST-JSON findings to stay separate, got %d", c)
	}
}

// ---------------------------------------------------------------------------
// Evidence prioritisation
// ---------------------------------------------------------------------------

func TestPrioritizeEvidence_StrongSignalsFirst(t *testing.T) {
	in := []types.Evidence{
		{Step: "base", Notes: "no attack payload"},
		{Step: "trigger", Notes: "param=q payload=foo"},
		{Step: "confirm", Notes: "time-based: response delay 2.1s"},
		{Step: "evidence", Notes: "matched_fingerprint=instance-id"},
	}
	out := prioritizeEvidence(in, 10)
	if len(out) != 4 {
		t.Fatalf("expected all 4 evidence rows kept, got %d", len(out))
	}
	if !strings.Contains(strings.ToLower(out[0].Notes), "time-based") {
		t.Fatalf("expected time-based row first, got step=%q notes=%q", out[0].Step, out[0].Notes)
	}
	if out[len(out)-1].Step != "base" {
		t.Fatalf("expected baseline row last, got %q", out[len(out)-1].Step)
	}
}

func TestPrioritizeEvidence_CapsAt20(t *testing.T) {
	in := make([]types.Evidence, 0, 30)
	for i := 0; i < 30; i++ {
		in = append(in, types.Evidence{
			Step:  "trigger",
			Notes: "param=q payload=" + strings.Repeat("x", i+1),
		})
	}
	out := prioritizeEvidence(in, maxEvidencePerFinding)
	if len(out) != maxEvidencePerFinding {
		t.Fatalf("expected cap at %d, got %d", maxEvidencePerFinding, len(out))
	}
}

func TestPrioritizeEvidence_PayloadDiversity(t *testing.T) {
	// Five rows: three share payload "A", two are unique. With cap 3
	// we should see "A" once and the two unique payloads, not three
	// "A" duplicates.
	in := []types.Evidence{
		{Step: "trigger", Notes: "param=q payload=A"},
		{Step: "trigger", Notes: "param=q payload=A"},
		{Step: "trigger", Notes: "param=q payload=A"},
		{Step: "trigger", Notes: "param=q payload=B"},
		{Step: "trigger", Notes: "param=q payload=C"},
	}
	out := prioritizeEvidence(in, 3)
	if len(out) != 3 {
		t.Fatalf("expected 3 rows, got %d", len(out))
	}
	seen := map[string]int{}
	for _, e := range out {
		seen[extractNoteValue(e.Notes, "payload")]++
	}
	if seen["A"] != 1 || seen["B"] != 1 || seen["C"] != 1 {
		t.Fatalf("expected diverse payloads A/B/C once each, got %+v", seen)
	}
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

func countByID(in []types.Finding, id string) int {
	n := 0
	for _, f := range in {
		if f.VulnerabilityID == id {
			n++
		}
	}
	return n
}
