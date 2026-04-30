package report

// confidence.go
//
// Context-aware confidence scoring.
//
// Detection logic in the check modules already produces a per-finding
// confidence (see Verification.Confidence). That score reflects how
// strong the detection SIGNAL was — e.g. a time-based SQLi sleep that
// triggered reliably will be 0.9+, an XSS that only reflected once
// might be 0.5.
//
// The check has no view of broader response context, though. A 200 OK
// from the actual app endpoint is not the same kind of evidence as a
// 200 from the WAF's "blocked" page or a generic 404 fallback. Two
// findings that look identical to the check can have very different
// real-world reliability.
//
// CalibrateConfidence runs during the bake/enrichment pass and
// reweights confidence based on response context. It is intentionally
// independent of detection: it never adds or removes findings, only
// shifts the confidence number and records a short rationale in
// evidence.

import (
	"strconv"
	"strings"

	"github.com/Zer0Daemon/tachyon/types"
)

// confidenceCtx captures the response context signals we care about,
// pulled out of the finding's evidence. Zero values mean "unknown" —
// the calibrator skips a rule when its inputs are missing rather than
// guessing.
type confidenceCtx struct {
	status         int
	contentType    string
	bodyLen        int
	baselineLen    int
	hasAppMarker   bool
	genericError   bool
	identicalToBase bool
	authed         bool
	redirected     bool
}

// CalibrateConfidence returns the adjusted confidence (clamped to
// [0, 1]) and a short human-readable explanation describing every
// adjustment that fired. The explanation is empty when no adjustment
// applied.
//
// Strong-signal detections (time-based SQLi, headless XSS execution,
// SSRF metadata fingerprint) keep their high floor unless context is
// clearly invalid — those signals don't depend on body content the
// way reflection-only detections do.
func CalibrateConfidence(f types.Finding) (float64, string) {
	original := f.Verification.Confidence
	if original <= 0 {
		// Nothing to calibrate. Some checks emit findings without a
		// numeric confidence; leave them alone.
		return original, ""
	}

	ctx := extractConfidenceContext(f)
	strong := hasStrongSignal(f)

	adjusted := original
	reasons := make([]string, 0, 4)

	// --- Negative adjustments (reduce confidence on weak context) ---

	// 404 / 5xx generic error pages: detection signal probably hit a
	// fallback, not the live app. Penalise reflection-style findings;
	// only nudge strong signals down a little.
	if ctx.status == 404 || ctx.genericError {
		delta := -0.15
		if strong {
			delta = -0.05
		}
		adjusted += delta
		reasons = append(reasons, "reduced due to "+errorContextLabel(ctx))
	} else if ctx.status >= 500 && ctx.status < 600 {
		delta := -0.1
		if strong {
			delta = -0.05
		}
		adjusted += delta
		reasons = append(reasons, "reduced due to 5xx response context")
	}

	// Body identical to baseline: the payload didn't change anything
	// observable, so the apparent signal is most likely noise. Strong
	// out-of-band signals (time-based, OOB callback) are unaffected
	// because their proof doesn't live in the body.
	if ctx.identicalToBase && !strong {
		adjusted -= 0.15
		reasons = append(reasons, "reduced due to identical baseline response")
	}

	// Content-type mismatch: an XSS finding that surfaces in a binary
	// or JSON-only response can't actually execute in a browser, and
	// SQLi/error-signature findings against a binary body are usually
	// false positives.
	if mismatch, why := contentTypeMismatch(f, ctx); mismatch {
		adjusted -= 0.15
		reasons = append(reasons, "reduced due to "+why)
	}

	// --- Positive adjustments (boost on strong context) ---

	// Real application content present (not a 404/login wall) —
	// gives modest extra confidence the finding hit the live app.
	if ctx.hasAppMarker && !ctx.genericError && ctx.status >= 200 && ctx.status < 400 {
		adjusted += 0.05
		reasons = append(reasons, "increased due to app-marker context")
	}

	// Reflection landed inside the injection point (payload appears
	// adjacent to where it was inserted): strongest reflection signal
	// the analyser can give us.
	if reflectedNearInjection(f) {
		adjusted += 0.1
		reasons = append(reasons, "increased due to reflection near injection point")
	}

	// --- Safety floors ---

	// Strong signals stay above 0.85 unless the response context is
	// clearly invalid (binary mismatch was the relevant case above).
	if strong && adjusted < 0.85 && !ctx.identicalToBase {
		// Clamp back up; a strong signal only loses its floor if we
		// have a positive reason to believe it.
		if !looksClearlyInvalid(ctx) {
			adjusted = 0.85
		}
	}

	// VERIFIED-status findings: never drop below 0.7 unless context
	// is clearly invalid. The verifier already proved it — context
	// fine-tuning shouldn't paper over that.
	if strings.EqualFold(f.Verification.Status, "verified") && adjusted < 0.7 {
		if !looksClearlyInvalid(ctx) {
			adjusted = 0.7
		}
	}

	adjusted = clampConfidence(adjusted)

	if adjusted == original {
		return original, ""
	}
	return adjusted, strings.Join(reasons, "; ")
}

// extractConfidenceContext reads response signals out of the finding's
// evidence. We rely on the informal `key=value` convention the checks
// already use; missing keys leave their fields zero.
func extractConfidenceContext(f types.Finding) confidenceCtx {
	c := confidenceCtx{}

	// Status: first non-zero StatusCode wins (evidence is ordered by
	// the prioritisation pass, so the strongest signal is at the top).
	for _, ev := range f.Evidence {
		if ev.StatusCode != 0 {
			c.status = ev.StatusCode
			break
		}
	}
	// Fallback: status carried in notes (inj_code=, status=, code=).
	if c.status == 0 {
		for _, ev := range f.Evidence {
			for _, key := range []string{"inj_code", "status", "code", "status_code"} {
				if v := extractNoteValue(ev.Notes, key); v != "" {
					if n, err := strconv.Atoi(v); err == nil {
						c.status = n
						break
					}
				}
			}
			if c.status != 0 {
				break
			}
		}
	}

	c.contentType = strings.ToLower(headerValue(f, "Content-Type"))

	// Body lengths: inj_len / tampered_len for the candidate, base_len /
	// original_len for the baseline.
	c.bodyLen = firstNoteInt(f, []string{"inj_len", "tampered_len", "body_len", "len"})
	c.baselineLen = firstNoteInt(f, []string{"base_len", "baseline_len", "original_len"})

	// Identical-baseline: lengths match exactly and we have both.
	if c.bodyLen > 0 && c.baselineLen > 0 && c.bodyLen == c.baselineLen {
		c.identicalToBase = true
	}

	// App marker / generic-error labels can be set explicitly by the
	// check or inferred from common patterns in evidence snippets.
	c.hasAppMarker = noteFlag(f, "app_marker") || hasAppMarkerSnippet(f)
	c.genericError = noteFlag(f, "generic_error") || looksGenericError(f, c.status)

	c.authed = strings.EqualFold(noteValue(f, "auth"), "authenticated") ||
		noteFlag(f, "authed") || noteFlag(f, "authenticated")

	c.redirected = c.status >= 300 && c.status < 400
	if !c.redirected {
		if v := noteValue(f, "redirects"); v != "" && v != "0" {
			c.redirected = true
		}
	}

	return c
}

// hasStrongSignal returns true for detections whose proof does not
// depend on body parsing — the kind that should keep high confidence
// even when surrounding context looks weak.
func hasStrongSignal(f types.Finding) bool {
	method := strings.ToLower(f.Verification.Method)
	if strings.Contains(method, "time-based") ||
		strings.Contains(method, "headless") ||
		strings.Contains(method, "oob") ||
		strings.Contains(method, "out-of-band") ||
		strings.Contains(method, "metadata") {
		return true
	}
	for _, ev := range f.Evidence {
		notes := strings.ToLower(ev.Notes)
		switch {
		case strings.Contains(notes, "time-based"),
			strings.Contains(notes, "pg_sleep"),
			strings.Contains(notes, "waitfor delay"),
			strings.Contains(notes, "headless-alert"),
			strings.Contains(notes, "headless-execution"),
			strings.Contains(notes, "headless-dom"),
			strings.Contains(notes, "matched_fingerprint"),
			strings.Contains(notes, "oob"),
			strings.Contains(notes, "callback"):
			return true
		}
	}
	return false
}

// reflectedNearInjection inspects evidence for an explicit "reflected
// adjacent to payload" / "executed at injection point" marker. Checks
// can opt in by setting reflected_near=true (or executed=true) in
// their evidence notes.
func reflectedNearInjection(f types.Finding) bool {
	if noteFlag(f, "reflected_near") || noteFlag(f, "executed") ||
		noteFlag(f, "executed_at_injection") {
		return true
	}
	for _, ev := range f.Evidence {
		notes := strings.ToLower(ev.Notes)
		if strings.Contains(notes, "double-reflection") ||
			strings.Contains(notes, "executed_at_injection") {
			return true
		}
	}
	return false
}

// contentTypeMismatch flags findings whose declared response
// content-type can't carry the kind of payload that was claimed.
//
//   - X-001 (XSS) in JSON / binary / non-HTML: cannot execute.
//   - S-001 / S-002 (SQLi error-signature) in binary: error strings
//     don't appear in compiled formats, almost always false-positive.
func contentTypeMismatch(f types.Finding, ctx confidenceCtx) (bool, string) {
	id := strings.ToUpper(strings.TrimSpace(f.VulnerabilityID))
	ct := ctx.contentType
	if ct == "" {
		return false, ""
	}

	if id == "X-001" {
		if isBinaryContentType(ct) {
			return true, "binary content-type for XSS"
		}
		// Pure JSON with no HTML rendering wrapper: XSS doesn't
		// execute. Note: severity calibration already downgrades
		// these — we additionally trim confidence so the report
		// orders them below true HTML XSS.
		if strings.Contains(ct, "application/json") && !strings.Contains(ct, "html") {
			return true, "non-HTML content-type for XSS"
		}
	}

	if id == "S-001" || id == "S-002" {
		if isBinaryContentType(ct) {
			return true, "binary content-type for SQLi"
		}
	}
	return false, ""
}

func isBinaryContentType(ct string) bool {
	for _, prefix := range []string{
		"application/octet-stream",
		"image/", "video/", "audio/", "font/",
		"application/pdf", "application/zip",
		"application/x-protobuf", "application/x-msgpack",
	} {
		if strings.HasPrefix(ct, prefix) {
			return true
		}
	}
	return false
}

// looksGenericError tries to recognise a generic 404/500 page even
// when the check didn't tag it. Looks for common error-page phrases
// in evidence snippets.
func looksGenericError(f types.Finding, status int) bool {
	if status != 404 && (status < 500 || status >= 600) {
		return false
	}
	for _, ev := range f.Evidence {
		blob := strings.ToLower(ev.Snippet + " " + ev.Title + " " + ev.Notes)
		if blob == "" {
			continue
		}
		switch {
		case strings.Contains(blob, "not found"),
			strings.Contains(blob, "page not found"),
			strings.Contains(blob, "404 error"),
			strings.Contains(blob, "internal server error"),
			strings.Contains(blob, "500 error"),
			strings.Contains(blob, "service unavailable"):
			return true
		}
	}
	return false
}

// hasAppMarkerSnippet looks for tell-tale application markers in the
// evidence snippet — session cookies, framework names, the kind of
// thing that proves we hit the live app. Conservative: only fires on
// strong matches so we don't accidentally boost a 404.
func hasAppMarkerSnippet(f types.Finding) bool {
	for _, ev := range f.Evidence {
		blob := strings.ToLower(ev.Snippet)
		if blob == "" {
			continue
		}
		switch {
		case strings.Contains(blob, "set-cookie: session"),
			strings.Contains(blob, "x-csrf"),
			strings.Contains(blob, "wp-content"),
			strings.Contains(blob, "csrfmiddlewaretoken"),
			strings.Contains(blob, "data-react"),
			strings.Contains(blob, "ng-app"):
			return true
		}
	}
	return false
}

// errorContextLabel produces a short label describing which error
// context drove the reduction, for the explanation string.
func errorContextLabel(ctx confidenceCtx) string {
	switch {
	case ctx.status == 404:
		return "404 response context"
	case ctx.genericError:
		return "generic error page context"
	default:
		return "weak response context"
	}
}

// looksClearlyInvalid is a tighter check than ctx.genericError — used
// as the gate that lets us drop strong / verified findings below
// their normal floors. Body/length-only mismatches don't qualify;
// only an outright "this response can't represent the vuln" does.
func looksClearlyInvalid(ctx confidenceCtx) bool {
	if ctx.status == 404 && ctx.identicalToBase {
		return true
	}
	if ctx.status >= 500 && ctx.status < 600 && ctx.identicalToBase {
		return true
	}
	return false
}

func firstNoteInt(f types.Finding, keys []string) int {
	for _, ev := range f.Evidence {
		for _, k := range keys {
			if v := extractNoteValue(ev.Notes, k); v != "" {
				if n, err := strconv.Atoi(v); err == nil {
					return n
				}
			}
		}
	}
	return 0
}

func noteValue(f types.Finding, key string) string {
	for _, ev := range f.Evidence {
		if v := extractNoteValue(ev.Notes, key); v != "" {
			return v
		}
	}
	return ""
}

func noteFlag(f types.Finding, key string) bool {
	v := strings.ToLower(noteValue(f, key))
	return v == "true" || v == "1" || v == "yes"
}

func clampConfidence(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

// applyConfidenceCalibration runs CalibrateConfidence against the
// finding and persists the new score plus a one-line explanation in
// evidence (only when something actually changed). Centralised so
// the bake pipeline stays readable.
func applyConfidenceCalibration(f types.Finding) types.Finding {
	newConf, reason := CalibrateConfidence(f)
	if reason == "" {
		return f
	}
	f.Verification.Confidence = newConf
	f.Evidence = append(f.Evidence, types.Evidence{
		Step:  "calibration",
		Title: "Confidence calibration",
		Notes: "context_adjustment=" + reason,
	})
	return f
}
