// tachyon/scanner_textreport.go
package main

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Zer0Daemon/tachyon/internal/report"
	"github.com/Zer0Daemon/tachyon/types"
)

// ---------------------------------------------------------------------------
// Text report — the human-readable output that ships when --output=text
// (the default). Redesigned for clarity and consistency:
//
//   * Single 2-space indent inside sections
//   * Box-drawing separators (no more === rules)
//   * Auto-detected ANSI colour when stdout is a TTY and NO_COLOR is unset
//   * Severity and verification rendered with symbols (● ✓ ? ·) so they
//     remain readable when colour is disabled
//   * Section order: header → summary → actionable findings → discovery
//
// The renderer never uses ANSI when the output is going to a file or pipe.
// ---------------------------------------------------------------------------

// termStyle carries ANSI colour codes. All empty when colour is off,
// so callers can concat them unconditionally.
type termStyle struct {
        bold      string
        dim       string
        reset     string
        critical  string
        high      string
        medium    string
        low       string
        info      string
        verified  string
        suspected string
        accent    string
}

func newTermStyle(w io.Writer) termStyle {
        if !isTTYWriter(w) || os.Getenv("NO_COLOR") != "" {
                return termStyle{}
        }
        return termStyle{
                bold:      "\x1b[1m",
                dim:       "\x1b[2m",
                reset:     "\x1b[0m",
                critical:  "\x1b[1;31m", // bold red
                high:      "\x1b[31m",   // red
                medium:    "\x1b[33m",   // yellow
                low:       "\x1b[36m",   // cyan
                info:      "\x1b[90m",   // bright black
                verified:  "\x1b[32m",   // green
                suspected: "\x1b[33m",   // yellow
                accent:    "\x1b[36m",   // cyan
        }
}

func isTTYWriter(w io.Writer) bool {
        f, ok := w.(*os.File)
        if !ok {
                return false
        }
        st, err := f.Stat()
        if err != nil {
                return false
        }
        return (st.Mode() & os.ModeCharDevice) != 0
}

// severityGlyph returns the two-character glyph plus colour for a severity.
func (s termStyle) severityGlyph(sev string) (symbol, colour, reset string) {
        switch strings.ToUpper(strings.TrimSpace(sev)) {
        case "CRITICAL":
                return "● ", s.critical, s.reset
        case "HIGH":
                return "● ", s.high, s.reset
        case "MEDIUM":
                return "● ", s.medium, s.reset
        case "LOW":
                return "• ", s.low, s.reset
        case "INFO":
                return "· ", s.info, s.reset
        }
        return "· ", s.info, s.reset
}

// verifGlyph returns the verification indicator.
func (s termStyle) verifGlyph(status string) (symbol, colour, reset string) {
        switch strings.ToLower(strings.TrimSpace(status)) {
        case "verified":
                return "✓", s.verified, s.reset
        case "suspected":
                return "?", s.suspected, s.reset
        }
        return "·", s.dim, s.reset
}

func printTextReport(w io.Writer, results types.Results) {
        st := newTermStyle(w)

        total := len(results.Findings)
        sevCounts := map[string]int{
                "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0, "OTHER": 0,
        }
        verifCounts := map[string]int{
                "verified": 0, "suspected": 0, "unverified": 0, "unknown": 0,
        }

        grouped := map[string][]types.Finding{}
        for _, f := range results.Findings {
                sev := strings.ToUpper(strings.TrimSpace(f.Severity))
                if _, ok := sevCounts[sev]; ok {
                        sevCounts[sev]++
                } else {
                        sevCounts["OTHER"]++
                }

                vs := strings.ToLower(strings.TrimSpace(f.Verification.Status))
                switch vs {
                case "verified", "suspected", "unverified":
                        verifCounts[vs]++
                default:
                        verifCounts["unknown"]++
                }

                key := strings.TrimSpace(f.VulnerabilityID)
                if key == "" {
                        key = "UNKNOWN"
                }
                grouped[key] = append(grouped[key], f)
        }

        ids := make([]string, 0, len(grouped))
        discoveryIDs := make([]string, 0, len(grouped))
        for id := range grouped {
                if isDiscoveryFindingID(id) {
                        discoveryIDs = append(discoveryIDs, id)
                } else {
                        ids = append(ids, id)
                }
        }
        sort.Slice(ids, func(i, j int) bool {
                pi := findingPriority(ids[i])
                pj := findingPriority(ids[j])
                return pi < pj || (pi == pj && ids[i] < ids[j])
        })
        sort.Slice(discoveryIDs, func(i, j int) bool { return discoveryIDs[i] < discoveryIDs[j] })

        // ---- Header box ----
        fmt.Fprintln(w)
        fmt.Fprintf(w, "%s╭──── TACHYON SCAN REPORT ─────────────────────────────────────────%s\n", st.bold, st.reset)
        printHeaderField(w, st, "Target", fallback(results.ScanTarget, "unknown"))
        printHeaderField(w, st, "Run date", fallback(results.RunDate, "unknown"))
        printHeaderField(w, st, "Findings", fmt.Sprintf("%d", total))
        fmt.Fprintf(w, "%s╰──────────────────────────────────────────────────────────────────%s\n", st.bold, st.reset)

        // ---- Scan Summary (operational telemetry) ----
        // Populated by the scanner just before save. Skipped on outputs
        // that come from tooling that doesn't populate Stats (e.g. the
        // test harness using printTextReport directly).
        printScanSummary(w, st, results.Stats)

        // ---- Discovered Paths (top of report) ----
        // Surfaces the recursive D-001 → C-001 discovery output up front so
        // operators see the attack surface before scrolling. Pulls URLs
        // from any C-/D-prefixed finding (path discovery, crawl seeds).
        printDiscoveredPaths(w, st, results.Findings)

        // ---- Harvested Emails ----
        // Emails scraped out of crawled pages and JS bundles (C-003).
        // Placed alongside discovered paths so operators see recon output
        // together.
        printHarvestedEmails(w, st, results.Findings)

        // ---- Findings Summary ----
        fmt.Fprintln(w)
        printSectionTitle(w, st, "FINDINGS SUMMARY")
        printSummaryLine(w, st, sevCounts, verifCounts)

        if total == 0 {
                fmt.Fprintln(w)
                printSectionTitle(w, st, "RESULT")
                fmt.Fprintf(w, "  %sNo findings detected.%s\n", st.dim, st.reset)
                fmt.Fprintln(w)
                return
        }

        // ---- Actionable findings, grouped by severity ----
        // Top-level grouping is by severity (CRITICAL → INFO) so the
        // report's reading order matches triage order. Within each
        // severity, findings are still grouped by VulnerabilityID —
        // printFindingGroup handles collapsing multiple same-vuln
        // instances (different params, different URLs) under one
        // card with an "N instances" badge.
        if len(ids) > 0 {
                fmt.Fprintln(w)
                printSectionTitle(w, st, "FINDINGS")
                for _, sev := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"} {
                        groupsInSev := filterGroupsBySeverity(ids, grouped, sev)
                        if len(groupsInSev) == 0 {
                                continue
                        }
                        printSeverityHeading(w, st, sev, len(groupsInSev))
                        for _, id := range groupsInSev {
                                printFindingGroup(w, st, id, grouped[id])
                        }
                }
                // Any finding whose severity didn't match the
                // canonical set (misspelled, non-standard) — show
                // once at the end so it's not silently dropped.
                other := filterGroupsBySeverity(ids, grouped, "")
                if len(other) > 0 {
                        printSeverityHeading(w, st, "OTHER", len(other))
                        for _, id := range other {
                                printFindingGroup(w, st, id, grouped[id])
                        }
                }
        }

        // ---- Discovery/Recon ----
        if len(discoveryIDs) > 0 {
                fmt.Fprintln(w)
                printSectionTitle(w, st, "DISCOVERY & RECON")
                for _, id := range discoveryIDs {
                        printFindingGroup(w, st, id, grouped[id])
                }
        }

        fmt.Fprintln(w)
}

// filterGroupsBySeverity returns the subset of vuln-ID groups whose
// highest-severity finding matches `sev`. Passing "" returns groups
// whose top severity is none of the canonical levels (the "OTHER"
// bucket — rare, but we'd rather surface them than hide them).
func filterGroupsBySeverity(ids []string, grouped map[string][]types.Finding, sev string) []string {
        canonical := map[string]bool{"CRITICAL": true, "HIGH": true, "MEDIUM": true, "LOW": true, "INFO": true}
        var out []string
        for _, id := range ids {
                top := groupTopSeverity(grouped[id])
                if sev == "" {
                        if !canonical[top] {
                                out = append(out, id)
                        }
                        continue
                }
                if top == sev {
                        out = append(out, id)
                }
        }
        return out
}

// groupTopSeverity returns the highest severity found in a group of
// findings. "Highest" is the one with the lowest severityRank, which
// matches the user's intuition (CRITICAL > HIGH > MEDIUM > …).
func groupTopSeverity(items []types.Finding) string {
        if len(items) == 0 {
                return ""
        }
        best := strings.ToUpper(strings.TrimSpace(items[0].Severity))
        bestRank := severityRank(best)
        for _, f := range items[1:] {
                sev := strings.ToUpper(strings.TrimSpace(f.Severity))
                if r := severityRank(sev); r < bestRank {
                        best, bestRank = sev, r
                }
        }
        return best
}

// printSeverityHeading renders the per-severity subsection header
// inside FINDINGS: a coloured glyph + label + the count of distinct
// vuln IDs that live under it.
func printSeverityHeading(w io.Writer, st termStyle, sev string, groupCount int) {
        sym, col, reset := st.severityGlyph(sev)
        fmt.Fprintf(w, "\n  %s%s%s%s  %s%d group%s%s\n",
                col, sym, sev, reset,
                st.dim, groupCount, plural(groupCount), st.reset,
        )
}

// printScanSummary renders the operational SCAN SUMMARY block: what
// the scan ran, how long it took, and how many requests / endpoints
// went through the wire. Silently skipped when Stats is nil so tests
// that construct bare Results still render cleanly.
func printScanSummary(w io.Writer, st termStyle, stats *types.ScanStats) {
        if stats == nil {
                return
        }
        fmt.Fprintln(w)
        printSectionTitle(w, st, "SCAN SUMMARY")

        kv := func(label, value string) {
                fmt.Fprintf(w, "  %s%-14s%s %s\n", st.dim, label, st.reset, value)
        }

        if stats.Profile != "" {
                kv("Profile", stats.Profile)
        }
        if stats.Duration > 0 {
                kv("Duration", formatScanDuration(stats.Duration))
        }
        if stats.Requests > 0 {
                kv("Requests", fmt.Sprintf("%d", stats.Requests))
        }
        scanned := stats.EndpointsPhase1
        if stats.EndpointsPhase2 > 0 {
                scanned = stats.EndpointsPhase1
                kv("Endpoints", fmt.Sprintf("%d discovered · %d scanned", stats.EndpointsPhase1, stats.EndpointsPhase2))
        } else if scanned > 0 {
                kv("Endpoints", fmt.Sprintf("%d discovered", scanned))
        }
        if stats.ChainTargets > 0 {
                kv("Chain", fmt.Sprintf("+%d target%s · depth %d", stats.ChainTargets, plural(stats.ChainTargets), stats.ChainMaxDepth))
        }
        if len(stats.Features) > 0 {
                kv("Features", strings.Join(stats.Features, " · "))
        }
        if stats.AuthLabel != "" {
                kv("Auth", stats.AuthLabel)
        }
}

// formatScanDuration renders durations in the same shape the startup
// block uses ("12s", "3m 15s", "1h 2m"). Whole-second granularity.
func formatScanDuration(d time.Duration) string {
        if d < time.Second {
                return "<1s"
        }
        d = d.Round(time.Second)
        h := d / time.Hour
        d -= h * time.Hour
        m := d / time.Minute
        d -= m * time.Minute
        s := d / time.Second
        switch {
        case h > 0:
                return fmt.Sprintf("%dh %dm", h, m)
        case m > 0:
                return fmt.Sprintf("%dm %ds", m, s)
        default:
                return fmt.Sprintf("%ds", s)
        }
}

func printHeaderField(w io.Writer, st termStyle, label, value string) {
        fmt.Fprintf(w, "%s│%s %s%-10s%s %s\n", st.bold, st.reset, st.dim, label, st.reset, value)
}

func printDiscoveredPaths(w io.Writer, st termStyle, findings []types.Finding) {
        seen := map[string]struct{}{}
        var urls []string
        add := func(u string) {
                u = strings.TrimSpace(u)
                if u == "" {
                        return
                }
                if _, ok := seen[u]; ok {
                        return
                }
                seen[u] = struct{}{}
                urls = append(urls, u)
        }
        for _, f := range findings {
                if !isDiscoveryFindingID(f.VulnerabilityID) {
                        continue
                }
                add(f.Request.URL)
                for _, ev := range f.Evidence {
                        add(ev.URL)
                }
        }
        if len(urls) == 0 {
                return
        }
        sort.Strings(urls)

        fmt.Fprintln(w)
        printSectionTitle(w, st, fmt.Sprintf("DISCOVERED PATHS (%d)", len(urls)))
        for _, u := range urls {
                fmt.Fprintf(w, "  %s↳%s %s\n", st.dim, st.reset, u)
        }
}

func printHarvestedEmails(w io.Writer, st termStyle, findings []types.Finding) {
        seen := map[string]struct{}{}
        var emails []string
        for _, f := range findings {
                if strings.TrimSpace(f.VulnerabilityID) != "C-003" {
                        continue
                }
                for _, ev := range f.Evidence {
                        e := strings.TrimSpace(ev.Title)
                        if e == "" {
                                e = strings.TrimSpace(ev.Snippet)
                        }
                        if e == "" {
                                continue
                        }
                        if _, ok := seen[e]; ok {
                                continue
                        }
                        seen[e] = struct{}{}
                        emails = append(emails, e)
                }
        }
        if len(emails) == 0 {
                return
        }
        sort.Strings(emails)

        fmt.Fprintln(w)
        printSectionTitle(w, st, fmt.Sprintf("HARVESTED EMAILS (%d)", len(emails)))
        for _, e := range emails {
                fmt.Fprintf(w, "  %s✉%s %s\n", st.dim, st.reset, e)
        }
}

func printSectionTitle(w io.Writer, st termStyle, title string) {
        fmt.Fprintf(w, "  %s%s%s\n", st.bold, title, st.reset)
        fmt.Fprintf(w, "  %s%s%s\n", st.dim, strings.Repeat("─", 66), st.reset)
}

func printSummaryLine(w io.Writer, st termStyle, sev, verif map[string]int) {
        fmt.Fprintf(w, "  %sSeverity%s       ", st.dim, st.reset)
        parts := []string{}
        if sev["CRITICAL"] > 0 {
                parts = append(parts, fmt.Sprintf("%s● %d critical%s", st.critical, sev["CRITICAL"], st.reset))
        }
        if sev["HIGH"] > 0 {
                parts = append(parts, fmt.Sprintf("%s● %d high%s", st.high, sev["HIGH"], st.reset))
        }
        if sev["MEDIUM"] > 0 {
                parts = append(parts, fmt.Sprintf("%s● %d medium%s", st.medium, sev["MEDIUM"], st.reset))
        }
        if sev["LOW"] > 0 {
                parts = append(parts, fmt.Sprintf("%s• %d low%s", st.low, sev["LOW"], st.reset))
        }
        if sev["INFO"] > 0 {
                parts = append(parts, fmt.Sprintf("%s· %d info%s", st.info, sev["INFO"], st.reset))
        }
        if len(parts) == 0 {
                parts = append(parts, fmt.Sprintf("%snone%s", st.dim, st.reset))
        }
        fmt.Fprintln(w, strings.Join(parts, "   "))

        fmt.Fprintf(w, "  %sVerification%s   ", st.dim, st.reset)
        vparts := []string{}
        if verif["verified"] > 0 {
                vparts = append(vparts, fmt.Sprintf("%s✓ %d verified%s", st.verified, verif["verified"], st.reset))
        }
        if verif["suspected"] > 0 {
                vparts = append(vparts, fmt.Sprintf("%s? %d suspected%s", st.suspected, verif["suspected"], st.reset))
        }
        if verif["unverified"] > 0 {
                vparts = append(vparts, fmt.Sprintf("%s· %d unverified%s", st.dim, verif["unverified"], st.reset))
        }
        if verif["unknown"] > 0 {
                vparts = append(vparts, fmt.Sprintf("%s· %d unknown%s", st.dim, verif["unknown"], st.reset))
        }
        if len(vparts) == 0 {
                vparts = append(vparts, fmt.Sprintf("%s(no verification data)%s", st.dim, st.reset))
        }
        fmt.Fprintln(w, strings.Join(vparts, "   "))
}

func printFindingGroup(w io.Writer, st termStyle, id string, items []types.Finding) {
        sort.Slice(items, func(i, j int) bool {
                si := severityRank(items[i].Severity)
                sj := severityRank(items[j].Severity)
                if si != sj {
                        return si < sj
                }
                return items[i].Description < items[j].Description
        })

        head := items[0]
        sym, col, reset := st.severityGlyph(head.Severity)
        sev := safeSeverity(head.Severity)
        name := fallback(extractShortName(head.Description), id)

        // Group title: ● CRITICAL  S-001   SQL Injection                  2 instances
        fmt.Fprintf(w, "\n  %s%s%-8s%s  %s%-6s%s  %s  %s%d instance%s%s\n",
                col, sym, sev, reset,
                st.bold, id, st.reset,
                name,
                st.dim, len(items), plural(len(items)), st.reset,
        )

        if strings.TrimSpace(head.Description) != "" && head.Description != name {
                fmt.Fprintf(w, "    %s%s%s\n", st.dim, cleanLine(head.Description), st.reset)
        }

        // Pentest-style narrative: Summary / Impact / Fix. Rendered
        // once per group, before the per-instance evidence. Uses the
        // group's first finding so it stays representative.
        sec := report.BuildSummarySections(head)
        if sec.Summary != "" {
                fmt.Fprintf(w, "    %sSummary:%s %s\n", st.bold, st.reset, cleanLine(sec.Summary))
        }
        if sec.Impact != "" {
                fmt.Fprintf(w, "    %sImpact:%s  %s\n", st.bold, st.reset, cleanLine(sec.Impact))
        }
        if sec.Fix != "" {
                fmt.Fprintf(w, "    %sFix:%s     %s\n", st.bold, st.reset, cleanLine(sec.Fix))
        } else if strings.TrimSpace(head.Remediation) != "" {
                fmt.Fprintf(w, "    %sFix:%s     %s\n", st.dim, st.reset, cleanLine(head.Remediation))
        }

        for idx, f := range items {
                url := fallback(strings.TrimSpace(f.Request.URL), "unknown URL")
                fmt.Fprintf(w, "    %s↳%s %s\n", st.dim, st.reset, url)
                // Provenance line for chain-derived findings. Renders
                // right under the URL so triage can see at a glance
                // that this finding came from a follow-up scan, not
                // the initial attack surface.
                if f.ChainOrigin != nil {
                        co := f.ChainOrigin
                        fmt.Fprintf(w, "      %s↳ source=%s depth=%d parent=%s%s\n",
                                st.dim, co.Source, co.Depth, co.ParentID, st.reset)
                }
                if v := verificationLine(st, f.Verification); v != "" {
                        fmt.Fprintf(w, "      %s\n", v)
                }
                printEvidence(w, st, f.Evidence)

                // Round-5: show the curl PoC on the FIRST instance only
                // (avoid repeating identical reproduction lines). Hidden
                // on chains and findings without a PoC.
                if idx == 0 && f.Repro != nil && f.Repro.Curl != "" {
                        fmt.Fprintf(w, "      %sPoC:%s %s\n", st.accent, st.reset, f.Repro.Curl)
                }
        }

        // Refs shown once per group, after the last instance.
        if len(head.References) > 0 {
                var refStrs []string
                for _, ref := range head.References {
                        if ref.ID != "" {
                                refStrs = append(refStrs, ref.ID)
                        } else if ref.Source != "" {
                                refStrs = append(refStrs, ref.Source)
                        }
                }
                if len(refStrs) > 0 {
                        fmt.Fprintf(w, "    %sRef:%s %s\n", st.dim, st.reset, strings.Join(refStrs, " · "))
                }
        }
}

func verificationLine(st termStyle, v types.Verification) string {
        if strings.TrimSpace(v.Status) == "" && v.Confidence == 0 && strings.TrimSpace(v.Method) == "" {
                return ""
        }
        sym, col, reset := st.verifGlyph(v.Status)
        parts := []string{fmt.Sprintf("%s%s %s%s", col, sym, fallback(v.Status, "unknown"), reset)}
        if v.Confidence > 0 {
                parts = append(parts, fmt.Sprintf("%sconfidence %.2f%s", st.dim, v.Confidence, st.reset))
        }
        if m := strings.TrimSpace(v.Method); m != "" {
                parts = append(parts, fmt.Sprintf("%svia %s%s", st.dim, m, st.reset))
        }
        return strings.Join(parts, " · ")
}

func printEvidence(w io.Writer, st termStyle, evidence []types.Evidence) {
        if len(evidence) == 0 {
                return
        }
        for _, ev := range evidence {
                if ev.StatusCode <= 0 && strings.TrimSpace(ev.URL) == "" &&
                        strings.TrimSpace(ev.Notes) == "" && strings.TrimSpace(ev.Snippet) == "" {
                        continue
                }
                label := evidenceLabel(ev)
                head := fmt.Sprintf("%s└─ %s%s", st.dim, label, st.reset)
                if ev.StatusCode > 0 {
                        head += fmt.Sprintf(" %sHTTP %d%s", st.accent, ev.StatusCode, st.reset)
                }
                fmt.Fprintf(w, "      %s\n", head)
                if strings.TrimSpace(ev.URL) != "" {
                        fmt.Fprintf(w, "         %s%s%s\n", st.dim, strings.TrimSpace(ev.URL), st.reset)
                }
                // Redact sensitive values (cookies, bearer tokens,
                // JWTs, credential-ish key=value pairs) before
                // rendering — evidence blobs are operator-facing,
                // and they routinely get shared in bug reports /
                // screenshots where raw secrets shouldn't leak.
                if strings.TrimSpace(ev.Notes) != "" {
                        fmt.Fprintf(w, "         %s%s%s\n", st.dim, report.RedactSensitive(cleanLine(ev.Notes)), st.reset)
                }
                if strings.TrimSpace(ev.Snippet) != "" && shouldPrintSnippet(ev) {
                        fmt.Fprintf(w, "         %s%s%s\n", st.dim, report.RedactSensitive(cleanLine(ev.Snippet)), st.reset)
                }
        }
}

// extractShortName tries to pull a short, human-friendly name out of
// a long description. Uses the text before the first " at " / " via "
// / " (" if present, otherwise returns the full description.
func extractShortName(desc string) string {
        desc = cleanLine(desc)
        for _, sep := range []string{" at ", " via ", " in ", " (", ":"} {
                if i := strings.Index(desc, sep); i > 0 && i < 50 {
                        return desc[:i]
                }
        }
        if len(desc) > 40 {
                return desc[:40]
        }
        return desc
}

// ---------------------------------------------------------------------------
// Compatibility shims — keep the old helper names so nothing else breaks
// ---------------------------------------------------------------------------

// printRule / printField / printSectionHeader / printIndentedField /
// printFindingSection / verificationSummary are kept for any callers
// that may import them. They delegate to the new renderer's style.

func printRule(w io.Writer, token string) {
        fmt.Fprintln(w, strings.Repeat(token, 66))
}

func printField(w io.Writer, label string, value string) {
        fmt.Fprintf(w, "  %-14s %s\n", label+":", value)
}

func printSectionHeader(w io.Writer, title string) {
        fmt.Fprintln(w, "  "+title)
        fmt.Fprintln(w, "  "+strings.Repeat("─", len(title)))
}

func printIndentedField(w io.Writer, label string, value string, spaces int) {
        pad := strings.Repeat(" ", spaces)
        fmt.Fprintf(w, "%s%-12s %s\n", pad, label+":", value)
}

func printFindingSection(w io.Writer, title string, ids []string, grouped map[string][]types.Finding, emptyMessage string) {
        st := newTermStyle(w)
        printSectionTitle(w, st, title)
        if len(ids) == 0 {
                fmt.Fprintf(w, "  %s%s%s\n", st.dim, emptyMessage, st.reset)
                return
        }
        for _, id := range ids {
                printFindingGroup(w, st, id, grouped[id])
        }
}

func verificationSummary(v types.Verification) string {
        parts := []string{fallback(v.Status, "unknown")}
        if v.Confidence > 0 {
                parts = append(parts, fmt.Sprintf("confidence %.2f", v.Confidence))
        }
        if strings.TrimSpace(v.Method) != "" {
                parts = append(parts, "via "+strings.TrimSpace(v.Method))
        }
        return strings.Join(parts, " | ")
}

func evidenceLabel(ev types.Evidence) string {
        if strings.TrimSpace(ev.Title) != "" {
                return cleanLine(ev.Title)
        }
        if strings.TrimSpace(ev.Step) != "" {
                return capitalize(strings.TrimSpace(ev.Step))
        }
        return "Supporting detail"
}

func cleanLine(s string) string {
        return strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
}

func isDiscoveryFindingID(id string) bool {
        u := strings.ToUpper(strings.TrimSpace(id))
        return strings.HasPrefix(u, "D-") || strings.HasPrefix(u, "C-")
}
