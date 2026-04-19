package report

// severity.go
//
// Context-aware severity calibration.
//
// Check modules assign severity based on the vulnerability class
// (e.g. "SQLi is always CRITICAL"). That's a fine starting point,
// but a real pentest report calibrates per-instance based on:
//
//   - URL path context (admin? api? public?)
//   - Authentication context (anonymous-reachable or behind login?)
//   - What the attack actually achieves (read hosts file vs. passwd?)
//   - Request method and verification confidence
//
// This module runs during BakeResults. It inspects every finding
// and may upgrade, downgrade, or keep the severity — always storing
// the original in Finding.SeverityOriginal so the report renderer
// can show "downgraded from HIGH" when we changed it.
//
// Design principle: stay conservative. Only downgrade when the
// context REALLY makes the finding less severe, and only upgrade
// when the context demonstrably increases impact. When in doubt,
// leave the check's own severity alone.

import (
	"net/url"
	"strings"

	"github.com/Zer0Daemon/tachyon/types"
)

// CalibrateSeverity returns the (possibly adjusted) severity and
// stores the original in f.SeverityOriginal. Pure function — the
// caller is responsible for assigning results back into the finding.
func CalibrateSeverity(f types.Finding) (newSev, originalSev string) {
	original := strings.ToUpper(strings.TrimSpace(f.Severity))
	if original == "" {
		original = "INFO"
	}
	sev := original

	id := strings.ToUpper(strings.TrimSpace(f.VulnerabilityID))
	path := extractPath(f.Request.URL)
	low := strings.ToLower(path)

	// --- Upgrades ---

	// Admin / internal surface + any injection → bump one level
	// (unless already CRITICAL).
	if isAdminOrInternal(low) && isInjectionFinding(id) {
		sev = upgrade(sev)
	}

	// SQLi on an API endpoint returning (likely) structured data
	// is CRITICAL regardless of the check's default.
	if id == "S-001" || id == "S-002" {
		if strings.Contains(low, "/api/") || strings.HasSuffix(low, ".json") {
			sev = "CRITICAL"
		}
	}

	// Traversal that hit /etc/passwd or a credential file is CRITICAL.
	if id == "T-001" {
		fp := strings.ToLower(extractFingerprint(f))
		if strings.Contains(fp, "root:x:0:0") ||
			strings.Contains(fp, "id_rsa") ||
			strings.Contains(fp, "aws_access_key") {
			sev = "CRITICAL"
		}
	}

	// --- Downgrades ---

	// Traversal that only reached /etc/hosts (public info on most
	// systems) → max MEDIUM. Still a real vuln, but not the
	// full-compromise-level that CRITICAL implies.
	if id == "T-001" {
		fp := strings.ToLower(extractFingerprint(f))
		if strings.Contains(fp, "127.0.0.1\tlocalhost") && !strings.Contains(fp, "root:x:0:0") {
			sev = downgradeTo(sev, "MEDIUM")
		}
	}

	// XSS reflected in a non-HTML context (JSON API) has very
	// limited impact — no browser rendering means no execution.
	if id == "X-001" {
		ct := strings.ToLower(headerValue(f, "Content-Type"))
		if strings.Contains(ct, "application/json") && !strings.Contains(ct, "html") {
			sev = downgradeTo(sev, "LOW")
		}
	}

	// Open redirect on a path that's not auth-adjacent is less
	// severe — the phishing primitive relies on the user being
	// on their way to something sensitive.
	if id == "R-001" {
		if !isAuthAdjacent(low) {
			sev = downgradeTo(sev, "LOW")
		}
	}

	// --- Confidence-based adjustments ---
	// Unverified findings should not carry a CRITICAL label; cap
	// them at HIGH until something upgrades verification.
	if strings.ToLower(f.Verification.Status) == "unverified" && sev == "CRITICAL" {
		sev = "HIGH"
	}

	if sev != original {
		return sev, original
	}
	return sev, ""
}

// ---------------------------------------------------------------------------
// Rule helpers
// ---------------------------------------------------------------------------

func isInjectionFinding(id string) bool {
	switch id {
	case "S-001", "S-002", "X-001", "T-001", "I-001", "C-002":
		return true
	}
	return false
}

func isAdminOrInternal(lowerPath string) bool {
	for _, kw := range []string{
		"/admin", "/administrator", "/wp-admin", "/manage", "/manager",
		"/console", "/phpmyadmin", "/dashboard", "/backend", "/internal",
		"/_admin", "/admin.php", "/admin_area",
	} {
		if strings.Contains(lowerPath, kw) {
			return true
		}
	}
	return false
}

func isAuthAdjacent(lowerPath string) bool {
	for _, kw := range []string{
		"/login", "/signin", "/auth", "/oauth", "/sso", "/saml",
		"/account", "/profile", "/session", "/token",
	} {
		if strings.Contains(lowerPath, kw) {
			return true
		}
	}
	return false
}

func extractPath(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	if u.Path == "" {
		return "/"
	}
	return u.Path
}

func headerValue(f types.Finding, name string) string {
	name = strings.ToLower(name)
	// Evidence notes are the only place we reliably have response
	// headers today — look for "content_type=foo" or similar.
	for _, ev := range f.Evidence {
		if v := extractNoteValue(ev.Notes, strings.ReplaceAll(name, "-", "_")); v != "" {
			return v
		}
		if v := extractNoteValue(ev.Notes, name); v != "" {
			return v
		}
	}
	return ""
}

// upgrade moves severity one step more severe.
func upgrade(sev string) string {
	switch strings.ToUpper(sev) {
	case "INFO":
		return "LOW"
	case "LOW":
		return "MEDIUM"
	case "MEDIUM":
		return "HIGH"
	case "HIGH":
		return "CRITICAL"
	}
	return sev
}

// downgradeTo caps a severity at a floor, returning the floor if
// the current severity is more severe. Never upgrades.
func downgradeTo(sev, floor string) string {
	if rankFor(sev) < rankFor(floor) {
		return floor
	}
	return sev
}

func rankFor(sev string) int {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "CRITICAL":
		return 1
	case "HIGH":
		return 2
	case "MEDIUM":
		return 3
	case "LOW":
		return 4
	case "INFO":
		return 5
	}
	return 6
}
