// tachyon/scanner_helpers.go
package main

import (
	"strings"

	"github.com/Zer0Daemon/tachyon/internal/config"
	"github.com/Zer0Daemon/tachyon/types"
)

func dirOf(path string) string {
        i := strings.LastIndex(path, "/")
        if i <= 0 {
                return "."
        }
        return path[:i]
}

func severityRank(sev string) int {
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
        default:
                return 6
        }
}

func findingPriority(id string) int {
        // Prioritize likely-impacting vulnerabilities over discovery/noise.
        switch {
        case strings.HasPrefix(id, "S-"):
                return 1
        case strings.HasPrefix(id, "X-"):
                return 2
        case strings.HasPrefix(id, "V-"):
                return 3
        case strings.HasPrefix(id, "G-"):
                return 4
        case strings.HasPrefix(id, "H-"):
                return 5
        case strings.HasPrefix(id, "E-"):
                return 6
        case strings.HasPrefix(id, "C-"):
                return 7
        case strings.HasPrefix(id, "D-"):
                return 8
        default:
                return 9
        }
}

func plural(n int) string {
        if n == 1 {
                return ""
        }
        return "s"
}

func truncate(s string, max int) string {
        if max <= 0 || len(s) <= max {
                return s
        }
        return s[:max] + "..."
}

func safeSeverity(s string) string {
        if strings.TrimSpace(s) == "" {
                return "UNKNOWN"
        }
        return strings.ToUpper(strings.TrimSpace(s))
}

func fallback(s, def string) string {
        if strings.TrimSpace(s) == "" {
                return def
        }
        return s
}

func shouldPrintSnippet(ev types.Evidence) bool {
        step := strings.ToLower(strings.TrimSpace(ev.Step))
        title := strings.ToLower(strings.TrimSpace(ev.Title))
        // Prefer the decisive part of a PoC chain.
        if step == "aha" || strings.Contains(title, "aha") {
                return true
        }
        // Print snippet for first-class evidence without explicit chain info.
        return step == "" && title == ""
}

func capitalize(s string) string {
        if s == "" {
                return s
        }
        b := []byte(s)
        if b[0] >= 'a' && b[0] <= 'z' {
                b[0] -= 32
        }
        return string(b)
}

// mergeUnique returns dst with every name in extra appended exactly
// once, preserving insertion order. Used to fold JS-mined param names
// into types.GlobalParameters before Phase 2 begins.
func mergeUnique(dst []string, extra []string) []string {
        seen := make(map[string]struct{}, len(dst)+len(extra))
        for _, s := range dst {
                seen[s] = struct{}{}
        }
        for _, s := range extra {
                s = strings.TrimSpace(s)
                if s == "" {
                        continue
                }
                if _, ok := seen[s]; ok {
                        continue
                }
                seen[s] = struct{}{}
                dst = append(dst, s)
        }
        return dst
}

func buildCompatSeedEndpoints(cfg config.RuntimeConfig) []string {
        base := strings.TrimRight(strings.TrimSpace(cfg.Target), "/")
        if base == "" {
                return nil
        }
        var out []string

        // Cgidirs compatibility
        cg := strings.TrimSpace(strings.ToLower(cfg.Cgidirs))
        if cg == "all" {
                dirs := []string{"/cgi-bin/", "/cgi/", "/scripts/"}
                for _, d := range dirs {
                        out = append(out, base+d)
                }
        } else if cg != "" && cg != "none" {
                for _, d := range strings.Fields(cfg.Cgidirs) {
                        if !strings.HasPrefix(d, "/") {
                                d = "/" + d
                        }
                        out = append(out, base+d)
                }
        }

        // Mutate compatibility (coarse support):
        // 2=password-like files, 6=directory guesses from common names.
        m := strings.TrimSpace(cfg.Mutate)
        if strings.Contains(m, "2") {
                for _, p := range []string{"/.htpasswd", "/passwd", "/passwords.txt", "/users.txt"} {
                        out = append(out, base+p)
                }
        }
        if strings.Contains(m, "6") {
                for _, p := range []string{"/admin/", "/backup/", "/old/", "/test/"} {
                        out = append(out, base+p)
                }
        }

        return out
}
