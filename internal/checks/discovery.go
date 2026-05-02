package checks

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/Zer0Daemon/tachyon/internal/engine"
	"github.com/Zer0Daemon/tachyon/internal/httpx"
	"github.com/Zer0Daemon/tachyon/types"
)

type Discovery struct {
	paths []string
}

func NewDiscovery(paths []string) *Discovery {
	merged := make([]string, 0, len(types.GlobalPaths)+len(paths))
	seen := map[string]struct{}{}
	add := func(p string) {
		p = strings.TrimSpace(strings.TrimPrefix(p, "/"))
		if p == "" {
			return
		}
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		merged = append(merged, p)
	}
	for _, p := range types.GlobalPaths {
		add(p)
	}
	for _, p := range paths {
		add(p)
	}
	return &Discovery{paths: merged}
}

func (d *Discovery) ID() string          { return "D-001" }
func (d *Discovery) Name() string        { return "Discovery" }
func (d *Discovery) Description() string { return "Fuzzes for common hidden paths" }

func (d *Discovery) Run(ctx context.Context, client *httpx.Client, ep engine.Endpoint) ([]types.Finding, []engine.Endpoint, error) {
	base, err := url.Parse(ep.URL)
	if err != nil {
		return nil, nil, nil
	}

	var findings []types.Finding
	var discovered []engine.Endpoint

	// Soft-404 oracle: hosts with a wildcard handler return 200 for
	// every path. Without this, every wordlist entry looks "found".
	soft404 := soft404Probe(ctx, client, base)

	paths := d.paths
	if len(paths) == 0 {
		paths = types.GlobalPaths
	}
	for _, p := range paths {
		full := base.ResolveReference(&url.URL{Path: "/" + p}).String()
		rsp, err := client.Get(ctx, full)
		if err != nil {
			continue
		}

		if !isDiscoveryInterestingStatus(rsp.StatusCode) {
			continue
		}
		// If the host's catch-all returns this exact response, the
		// path doesn't exist — skip unless body content positively
		// confirms (.env keywords, .git magic, etc.) below.
		isCatchAll := soft404.looksLikeSoft404(rsp.StatusCode, rsp.Body)
		if isCatchAll {
			if ok, _, _ := verifySensitiveContent(p, rsp.Body); !ok {
				continue
			}
		}
		// `discovered` still feeds downstream checks regardless of how
		// we classify for reporting — filtering here would change what
		// later checks see, which counts as detection-logic change.
		discovered = append(discovered, engine.Endpoint{URL: full})

		severity, category := classifyDiscoveryFinding(p, rsp.StatusCode)
		if severity == "" {
			// LOW / noise (.htaccess 403, icons, sorting params…) is
			// dropped entirely — the whole point of classification is
			// to keep the report focused on HIGH and MEDIUM signal.
			continue
		}

		// Passive body inspection. No extra request: rsp.Body is the
		// same byte slice we already have. When a content signature
		// matches we upgrade the finding's verification confidence,
		// relabel the category, and attach a redacted snippet so
		// operators can see WHY we flagged it.
		verifMethod := "http-status"
		verifConf := 1.0
		labelCat := categoryLabel(category)
		extraEv := types.Evidence{}
		haveExtra := false
		if rsp.StatusCode == http.StatusOK {
			if ok, signatureLabel, snippet := verifySensitiveContent(p, rsp.Body); ok {
				category = category + "-verified"
				labelCat = categoryLabel(category)
				verifMethod = "body-signature:" + signatureLabel
				verifConf = 0.99
				extraEv = types.Evidence{
					Step:       "content-match",
					Title:      labelCat,
					URL:        full,
					StatusCode: rsp.StatusCode,
					Notes:      "signature=" + signatureLabel,
					Snippet:    snippet,
				}
				haveExtra = true
			}
		}

		evidence := []types.Evidence{{
			Title:      labelCat,
			URL:        full,
			StatusCode: rsp.StatusCode,
			Notes:      "discovery category=" + category,
		}}
		if haveExtra {
			evidence = append(evidence, extraEv)
		}

		findings = append(findings, types.Finding{
			VulnerabilityID: "D-001",
			Severity:        severity,
			Description:     fmt.Sprintf("Discovered endpoint: %s (Status: %d)", full, rsp.StatusCode),
			Request:         types.ScanRequest{URL: full, Method: http.MethodGet},
			Verification:    types.Verification{Status: "verified", Confidence: verifConf, Method: verifMethod},
			Evidence:        evidence,
		})
	}

	return findings, discovered, nil
}

func isDiscoveryInterestingStatus(code int) bool {
	switch code {
	case http.StatusOK,
		http.StatusForbidden,
		http.StatusUnauthorized,
		http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect:
		return true
	}
	return false
}

// classifyDiscoveryFinding assigns severity + category to a discovered
// path. Returning severity="" drops the finding entirely. Only HIGH and
// MEDIUM paths are emitted:
//
//   - HIGH   : sensitive files (.env, .git, backups, framework configs,
//              private keys, CI/CD config, database dumps)
//   - MEDIUM : admin / management / diagnostic surfaces (admin UI,
//              login pages, phpinfo, server-status, actuator, etc.)
//   - LOW    : everything else — dropped.
//
// The HTTP probe has already happened by the time this is called; this
// function only decides whether the probe's outcome is worth surfacing.
func classifyDiscoveryFinding(path string, status int) (severity, category string) {
	lower := strings.ToLower(strings.TrimPrefix(path, "/"))

	if matchesSensitiveFile(lower) {
		switch status {
		case http.StatusOK,
			http.StatusMovedPermanently, http.StatusFound,
			http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
			return "HIGH", "sensitive-file"
		case http.StatusUnauthorized, http.StatusForbidden:
			// The server admits the file exists — still a configuration
			// leak worth flagging even if we can't read the content.
			return "HIGH", "sensitive-file-restricted"
		}
		return "", ""
	}

	if matchesAdminInterface(lower) {
		switch status {
		case http.StatusOK,
			http.StatusMovedPermanently, http.StatusFound,
			http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
			return "MEDIUM", "admin-interface"
		case http.StatusUnauthorized, http.StatusForbidden:
			return "MEDIUM", "admin-interface-restricted"
		}
		return "", ""
	}

	// Everything else is LOW / noise — dropped.
	return "", ""
}

// matchesSensitiveFile covers secrets, source-control metadata, backups,
// framework config, and private keys — anything whose mere presence is
// a meaningful information leak.
func matchesSensitiveFile(lower string) bool {
	// Source-control metadata
	if hasPathSegment(lower, ".git") ||
		hasPathSegment(lower, ".svn") ||
		hasPathSegment(lower, ".hg") ||
		hasPathSegment(lower, ".bzr") ||
		strings.Contains(lower, "cvs/entries") {
		return true
	}
	// Environment / framework config
	for _, s := range []string{
		".env", ".env.local", ".env.production", ".env.prod", ".env.dev",
		"config.php", "config.inc.php", "config.yml", "config.yaml",
		"config.json", "configuration.php", "settings.py", "local_settings.py",
		"web.config", "application.properties", "application.yml", "application.yaml",
		"appsettings.json", "parameters.yml",
		"wp-config.php", "wp-config.bak", "wp-config.old",
		"database.yml", "secrets.yml", "credentials.yml",
	} {
		if strings.HasSuffix(lower, s) || strings.HasSuffix(lower, "/"+s) {
			return true
		}
	}
	// Backup / archive / dump extensions
	for _, suf := range []string{
		".bak", ".backup", ".old", ".orig", ".swp", ".swo", ".save", ".tmp",
		".tar", ".tar.gz", ".tgz", ".tar.bz2", ".zip", ".rar", ".7z",
		".sql", ".sqlite", ".db", ".dump", ".mdb",
	} {
		if strings.HasSuffix(lower, suf) {
			return true
		}
	}
	// Trailing-tilde editor backups
	if strings.HasSuffix(lower, "~") {
		return true
	}
	// Private keys / credentials
	for _, s := range []string{
		"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
		".pem", ".key", ".ppk", ".pfx", ".p12",
		".aws/credentials", ".ssh/", ".docker/config.json",
		".npmrc", ".pypirc", ".netrc",
	} {
		if strings.Contains(lower, s) {
			return true
		}
	}
	// Container / CI config
	for _, s := range []string{
		"dockerfile", "docker-compose.yml", "docker-compose.yaml",
		".dockercfg", ".gitlab-ci.yml", ".travis.yml", "jenkinsfile",
	} {
		if strings.HasSuffix(lower, s) || strings.HasSuffix(lower, "/"+s) {
			return true
		}
	}
	return false
}

// matchesAdminInterface covers management consoles, login pages, and
// diagnostic endpoints — paths whose existence is medium-value signal
// even without content access.
func matchesAdminInterface(lower string) bool {
	prefixes := []string{
		"admin", "administrator", "wp-admin", "phpmyadmin", "pma",
		"manager", "console", "jmx-console", "dashboard", "controlpanel",
		"webadmin", "adminpanel", "admin_area",
		"login", "signin", "sign-in", "log-in",
	}
	for _, p := range prefixes {
		if lower == p || strings.HasPrefix(lower, p+"/") || strings.HasPrefix(lower, p+".") {
			return true
		}
	}
	contains := []string{
		"/admin/", "/administrator/", "/wp-admin/", "/phpmyadmin/", "/pma/",
		"/manager/", "/console/", "/jmx-console/", "/dashboard/",
		"/actuator", "/debug", "/trace", "/metrics", "/prometheus",
		"/grafana", "/kibana", "/server-status", "/server-info",
		"/status", "/healthz", "/phpinfo",
	}
	haystack := "/" + lower
	for _, c := range contains {
		if strings.Contains(haystack, c) {
			return true
		}
	}
	// phpinfo at any depth
	if strings.HasSuffix(lower, "phpinfo.php") || lower == "phpinfo.php" {
		return true
	}
	return false
}

// categoryLabel maps an internal category tag to the human-readable
// label the reporting layer surfaces. Keeps the internal tags
// machine-friendly (for dedupe / tests) while giving operators the
// richer labels the spec asks for.
func categoryLabel(cat string) string {
	switch cat {
	case "sensitive-file", "sensitive-file-restricted",
		"sensitive-file-verified", "sensitive-file-restricted-verified":
		return "Sensitive Exposure"
	case "admin-interface", "admin-interface-restricted",
		"admin-interface-verified", "admin-interface-restricted-verified":
		return "Debug Endpoint"
	default:
		return "Misconfiguration"
	}
}

// hasPathSegment returns true iff `seg` appears as a standalone
// path segment in `lower` — so ".git" matches "foo/.git/HEAD" but not
// "mygit/file".
func hasPathSegment(lower, seg string) bool {
	for _, part := range strings.Split(lower, "/") {
		if part == seg {
			return true
		}
	}
	return false
}
