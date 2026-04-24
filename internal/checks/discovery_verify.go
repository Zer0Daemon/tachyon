package checks

import (
	"strings"
)

// sensitivePattern pairs a set of path-suffix triggers with the body
// keywords that confirm the response is the real sensitive file — not
// a 200 HTML error page or a WAF decoy. Match semantics:
//
//   - trigger : ANY of these suffix matches activates this rule
//   - keywords: ANY ONE keyword present in the body confirms content
//   - binMagic: ANY ONE byte prefix present at offset 0 also confirms
//     (covers binary files like .git/index that have no readable
//     keywords)
//
// The returned (confirmed, snippet) tells the caller whether to boost
// the finding to "sensitive-file-verified" and what fragment to
// capture for evidence. Kept separate from classifyDiscoveryFinding so
// passive content inspection doesn't touch the existing status-code
// classification path.
type sensitivePattern struct {
	triggers []string
	keywords []string
	binMagic []string
	label    string
}

var sensitivePatterns = []sensitivePattern{
	{
		triggers: []string{".env", ".env.local", ".env.production", ".env.prod", ".env.dev", ".env.backup"},
		keywords: []string{"DB_PASSWORD", "DB_USER", "DATABASE_URL", "API_KEY", "SECRET_KEY", "APP_KEY", "AWS_SECRET", "AWS_ACCESS_KEY"},
		label:    "env-file",
	},
	{
		triggers: []string{".git/config"},
		keywords: []string{"[core]", "[remote ", "[branch "},
		label:    "git-config",
	},
	{
		triggers: []string{".git/head"},
		keywords: []string{"ref: refs/"},
		label:    "git-head",
	},
	{
		triggers: []string{".git/index"},
		binMagic: []string{"DIRC"},
		label:    "git-index",
	},
	{
		triggers: []string{"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"},
		keywords: []string{
			"BEGIN RSA PRIVATE KEY",
			"BEGIN OPENSSH PRIVATE KEY",
			"BEGIN EC PRIVATE KEY",
			"BEGIN DSA PRIVATE KEY",
			"BEGIN PRIVATE KEY",
		},
		label: "private-key",
	},
	{
		triggers: []string{"authorized_keys"},
		keywords: []string{"ssh-rsa ", "ssh-ed25519 ", "ecdsa-sha2-nistp"},
		label:    "authorized-keys",
	},
	{
		triggers: []string{".sql", "db.sql", "dump.sql"},
		keywords: []string{"CREATE TABLE", "INSERT INTO", "DROP TABLE", "-- PostgreSQL database dump", "-- MySQL dump"},
		label:    "sql-dump",
	},
	{
		triggers: []string{"settings.py", "local_settings.py"},
		keywords: []string{"SECRET_KEY", "DATABASES", "DEBUG = True", "ALLOWED_HOSTS"},
		label:    "django-settings",
	},
	{
		triggers: []string{"wp-config.php", "wp-config.php.bak", "wp-config.old"},
		keywords: []string{"DB_PASSWORD", "DB_NAME", "AUTH_KEY", "SECURE_AUTH_KEY"},
		label:    "wp-config",
	},
	{
		triggers: []string{"web.config"},
		keywords: []string{"<configuration", "<connectionStrings", "<appSettings"},
		label:    "web-config",
	},
	{
		triggers: []string{"phpinfo.php"},
		keywords: []string{"<title>phpinfo()</title>", "PHP Version", "phpinfo()"},
		label:    "phpinfo",
	},
	{
		triggers: []string{"server-status"},
		keywords: []string{"<title>Apache Status", "Server uptime", "<title>Nginx Status"},
		label:    "server-status",
	},
	{
		triggers: []string{"actuator/env"},
		keywords: []string{"\"propertySources\"", "\"activeProfiles\"", "\"applicationConfig\""},
		label:    "spring-actuator-env",
	},
	{
		triggers: []string{"actuator/health"},
		keywords: []string{"\"status\":\"UP\"", "\"status\":\"DOWN\"", "\"components\""},
		label:    "spring-actuator-health",
	},
	{
		triggers: []string{".zip", ".tar.gz", ".tgz", ".7z", ".rar"},
		binMagic: []string{"PK\x03\x04", "\x1f\x8b\x08", "7z\xbc\xaf\x27\x1c", "Rar!"},
		label:    "archive-exposure",
	},
}

// verifySensitiveContent inspects the response body looking for a
// signature that confirms the path actually exposes sensitive data
// (not just a generic 200 page). Returns (confirmed, label, snippet).
//
// Fully passive: does not issue any request. The body is already
// available to the caller. Snippet is bounded so evidence stays
// compact.
func verifySensitiveContent(path string, body []byte) (bool, string, string) {
	if len(body) == 0 {
		return false, "", ""
	}
	lowerPath := strings.ToLower(strings.TrimPrefix(path, "/"))
	// Work on a bounded window so pathological bodies don't spike
	// CPU. 16 KiB is plenty to catch the header/signature of any
	// config, private key, SQL dump, or actuator response.
	window := body
	if len(window) > 16*1024 {
		window = window[:16*1024]
	}
	text := string(window)

	for _, p := range sensitivePatterns {
		if !triggerMatches(lowerPath, p.triggers) {
			continue
		}
		if kw, ok := anyKeywordMatch(text, p.keywords); ok {
			return true, p.label, buildSnippet(text, kw)
		}
		if mg, ok := anyPrefixMatch(window, p.binMagic); ok {
			return true, p.label, "magic=" + mg
		}
	}
	return false, "", ""
}

func triggerMatches(lowerPath string, triggers []string) bool {
	for _, t := range triggers {
		t = strings.ToLower(t)
		if strings.HasSuffix(lowerPath, t) || strings.HasSuffix(lowerPath, "/"+t) || strings.Contains(lowerPath, "/"+t+"/") {
			return true
		}
	}
	return false
}

func anyKeywordMatch(text string, keywords []string) (string, bool) {
	for _, kw := range keywords {
		if strings.Contains(text, kw) {
			return kw, true
		}
	}
	return "", false
}

func anyPrefixMatch(body []byte, prefixes []string) (string, bool) {
	for _, p := range prefixes {
		if len(body) < len(p) {
			continue
		}
		if string(body[:len(p)]) == p {
			return p, true
		}
	}
	return "", false
}

// buildSnippet returns a compact line-level fragment around the matched
// keyword. We try to emit the line containing the keyword so the
// evidence shows something semantically meaningful ("DB_PASSWORD=…")
// rather than a random slice of the config.
func buildSnippet(text, keyword string) string {
	idx := strings.Index(text, keyword)
	if idx < 0 {
		return keyword
	}
	start := strings.LastIndexByte(text[:idx], '\n')
	if start < 0 {
		start = 0
	} else {
		start++ // skip the newline itself
	}
	end := strings.IndexByte(text[idx:], '\n')
	if end < 0 {
		end = len(text) - idx
	}
	line := text[start : idx+end]
	line = strings.TrimSpace(line)
	// Redact obvious secret values so we don't persist creds in the
	// report. Format looks like KEY=VALUE or KEY: VALUE — keep the
	// key, obscure the value past a few characters.
	return redactSecretLine(line)
}

// redactSecretLine keeps the first ~6 characters of a value so operators
// can still sanity-check the match, but replaces the rest with ellipsis.
// Applies to lines that look like KEY=VALUE or KEY: VALUE.
func redactSecretLine(line string) string {
	sep := ""
	idx := -1
	if i := strings.Index(line, "="); i >= 0 {
		sep, idx = "=", i
	} else if i := strings.Index(line, ":"); i >= 0 {
		sep, idx = ":", i
	}
	if idx < 0 {
		return truncateStr(line, 120)
	}
	key := strings.TrimSpace(line[:idx])
	value := strings.TrimSpace(line[idx+len(sep):])
	if len(value) <= 6 {
		return truncateStr(line, 120)
	}
	return truncateStr(key+sep+" "+value[:6]+"…(redacted)", 120)
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}
