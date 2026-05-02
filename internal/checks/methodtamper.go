// tachyon/internal/checks/methodtamper.go
//
// M-001 — HTTP Method Tampering / Dangerous Verbs.
//
// Probes each endpoint with verbs that should not be exposed by a
// typical web app:
//
//   - TRACE    — echoes request; Cross-Site Tracing primitive
//   - PUT      — arbitrary file upload if accepted
//   - DELETE   — resource destruction
//   - PATCH    — arbitrary resource modification
//
// Also parses OPTIONS' Allow header: if the server advertises any of
// the above, we flag even when the direct probe returns an error
// (method may be filtered at an edge but present on the origin).
//
// A "dangerous method accepted" is defined as status ∈ {200, 201,
// 202, 204, 207}. 405 (Method Not Allowed) and 501 (Not Implemented)
// are safe responses. TRACE is flagged on 200 regardless of content.

package checks

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/Zer0Daemon/tachyon/internal/engine"
	"github.com/Zer0Daemon/tachyon/internal/httpx"
	"github.com/Zer0Daemon/tachyon/types"
)

type MethodTamper struct{}

func NewMethodTamper() *MethodTamper { return &MethodTamper{} }

func (m *MethodTamper) ID() string          { return "M-001" }
func (m *MethodTamper) Name() string        { return "Dangerous HTTP Methods" }
func (m *MethodTamper) Description() string { return "Probes for PUT/DELETE/PATCH/TRACE" }

var dangerousMethods = []string{
	http.MethodPut,
	http.MethodDelete,
	http.MethodPatch,
	http.MethodTrace,
}

func acceptedStatus(code int) bool {
	switch code {
	case http.StatusOK, http.StatusCreated, http.StatusAccepted,
		http.StatusNoContent, http.StatusMultiStatus:
		return true
	}
	return false
}

func (m *MethodTamper) Run(ctx context.Context, client *httpx.Client, ep engine.Endpoint) ([]types.Finding, []engine.Endpoint, error) {
	var findings []types.Finding

	// Baseline GET: catch-all routers return identical HTML for any
	// verb. If PUT/DELETE/PATCH/TRACE returns byte-for-byte the same
	// body as GET, the server isn't accepting the verb — it's just
	// routing everything to the same handler.
	var baselineBody []byte
	if getReq, err := http.NewRequest(http.MethodGet, ep.URL, nil); err == nil {
		if rsp, err := client.Do(ctx, getReq); err == nil && rsp != nil {
			baselineBody = rsp.Body
		}
	}

	// OPTIONS first — a permissive Allow header is useful even if the
	// direct verb probes are filtered.
	optReq, err := http.NewRequest(http.MethodOptions, ep.URL, nil)
	if err == nil {
		if rsp, err := client.Do(ctx, optReq); err == nil && rsp != nil {
			allow := rsp.Header.Get("Allow")
			if allow != "" {
				dangerous := advertisedDangerous(allow)
				if len(dangerous) > 0 {
					findings = append(findings, types.Finding{
						VulnerabilityID: "M-001",
						Severity:        "MEDIUM",
						Description:     fmt.Sprintf("OPTIONS advertises dangerous methods at %s: %s", ep.URL, strings.Join(dangerous, ", ")),
						Remediation:     "Disable PUT, DELETE, PATCH, TRACE, and CONNECT at the web-server or reverse-proxy layer unless your application explicitly requires them. For TRACE specifically: disable it outright (no legitimate production use case; it enables Cross-Site Tracing).",
						Request:         types.ScanRequest{URL: ep.URL, Method: http.MethodOptions},
						Verification: types.Verification{
							Status:     "verified",
							Confidence: 0.85,
							Method:     "options-allow-header",
						},
						Evidence: []types.Evidence{{
							Step:       "trigger",
							Title:      "OPTIONS Allow",
							URL:        ep.URL,
							StatusCode: rsp.StatusCode,
							Snippet:    "Allow: " + allow,
							Notes:      "advertised=" + strings.Join(dangerous, ","),
						}},
					})
				}
			}
		}
	}

	for _, method := range dangerousMethods {
		if ctx.Err() != nil {
			break
		}
		req, err := http.NewRequest(method, ep.URL, nil)
		if err != nil {
			continue
		}
		// TRACE probe with a canary header — if it echoes, XST is alive.
		canary := "X-Tachyon-Trace-" + randomHex(4)
		if method == http.MethodTrace {
			req.Header.Set(canary, "1")
		}
		rsp, err := client.Do(ctx, req)
		if err != nil || rsp == nil {
			continue
		}

		if !acceptedStatus(rsp.StatusCode) {
			continue
		}

		sev := "HIGH"
		note := fmt.Sprintf("method=%s status=%d", method, rsp.StatusCode)
		traceEchoed := false
		if method == http.MethodTrace {
			traceEchoed = strings.Contains(string(rsp.Body), canary)
			if traceEchoed {
				note += " (header echoed — XST confirmed)"
			} else {
				// TRACE 200 without echo is weaker — it's enabled but
				// no clear XST path. Worth noting, at MEDIUM.
				sev = "MEDIUM"
				note += " (no header echo observed)"
			}
		}
		// Same body as GET → catch-all router, not real verb support.
		// TRACE with confirmed canary echo is exempt: that proves the
		// verb is actually being processed, not just routed.
		if !(method == http.MethodTrace && traceEchoed) &&
			len(baselineBody) > 0 && bytes.Equal(rsp.Body, baselineBody) {
			continue
		}

		findings = append(findings, types.Finding{
			VulnerabilityID: "M-001",
			Severity:        sev,
			Description:     fmt.Sprintf("%s accepted at %s (status %d)", method, ep.URL, rsp.StatusCode),
			Remediation:     "Disable the method at the web-server or reverse-proxy layer unless the application legitimately requires it. For REST APIs, restrict mutating verbs to authenticated and authorised routes only.",
			Request:         types.ScanRequest{URL: ep.URL, Method: method},
			Verification: types.Verification{
				Status:     "verified",
				Confidence: 0.9,
				Method:     "direct-method-probe",
			},
			Evidence: []types.Evidence{{
				Step:       "trigger",
				Title:      "Dangerous method accepted",
				URL:        ep.URL,
				StatusCode: rsp.StatusCode,
				Snippet:    snippetPrefix(string(rsp.Body), 160),
				Notes:      note,
			}},
		})
	}

	return findings, nil, nil
}

func advertisedDangerous(allow string) []string {
	var out []string
	for _, raw := range strings.Split(allow, ",") {
		m := strings.ToUpper(strings.TrimSpace(raw))
		switch m {
		case "PUT", "DELETE", "PATCH", "TRACE", "CONNECT":
			out = append(out, m)
		}
	}
	return out
}
