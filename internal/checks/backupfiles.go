// tachyon/internal/checks/backupfiles.go
//
// B-001 — Backup / Swap / Temp file discovery.
//
// Two flavours run per endpoint:
//
//   1. Per-file mutation: if the endpoint path ends with a file
//      extension (e.g. /app/index.php), probe common backup suffixes
//      (.bak, .old, .orig, .save, ~, .swp, .swo, .copy, .tmp) and
//      the extension-doubling trick (index.php.bak).
//
//   2. Standalone probe (site-root only): backup.zip, site.tar.gz,
//      db.sql, dump.sql, .DS_Store, Thumbs.db — the usual leftovers.
//
// A hit requires status 200 AND non-empty body AND a soft-404 check
// against a random sibling path to ensure the server isn't returning
// a template 200 for every request under this directory.

package checks

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/Zer0Daemon/tachyon/internal/engine"
	"github.com/Zer0Daemon/tachyon/internal/httpx"
	"github.com/Zer0Daemon/tachyon/types"
)

type BackupFiles struct{}

func NewBackupFiles() *BackupFiles { return &BackupFiles{} }

func (b *BackupFiles) ID() string          { return "B-001" }
func (b *BackupFiles) Name() string        { return "Backup File Exposure" }
func (b *BackupFiles) Description() string { return "Discovers exposed backup/swap/temp files" }

// suffixes applied to the original filename: index.php -> index.php.bak
var backupSuffixes = []string{
	".bak", ".old", ".orig", ".save", ".tmp", ".copy", ".swp", ".swo",
	"~", ".backup",
}

// standalone files probed at the site root
var standaloneBackups = []string{
	"backup.zip", "backup.tar.gz", "site.zip", "site.tar.gz",
	"db.sql", "dump.sql", "database.sql",
	"www.zip", "www.tar.gz",
	".DS_Store", "Thumbs.db",
	"config.php.bak", "wp-config.php.bak", ".env.bak", ".env.old",
}

func (b *BackupFiles) Run(ctx context.Context, client *httpx.Client, ep engine.Endpoint) ([]types.Finding, []engine.Endpoint, error) {
	base, err := url.Parse(ep.URL)
	if err != nil {
		return nil, nil, nil
	}

	var findings []types.Finding
	seen := map[string]struct{}{}

	// Soft-404 oracle: hosts that return their homepage for every
	// unknown path would otherwise produce a "backup file" finding
	// for every entry in the standalone list.
	soft404 := soft404Probe(ctx, client, base)

	tryURL := func(u string) {
		if _, ok := seen[u]; ok {
			return
		}
		seen[u] = struct{}{}
		if ctx.Err() != nil {
			return
		}
		rsp, err := client.Get(ctx, u)
		if err != nil || rsp == nil {
			return
		}
		if rsp.StatusCode != http.StatusOK || len(rsp.Body) == 0 {
			return
		}
		if soft404.looksLikeSoft404(rsp.StatusCode, rsp.Body) {
			return
		}
		findings = append(findings, types.Finding{
			VulnerabilityID: "B-001",
			Severity:        severityForBackup(u),
			Description:     fmt.Sprintf("Exposed backup/temp file at %s", u),
			Remediation:     "Remove backup and editor swap files from the web root at deploy time. Configure the server to deny requests for *.bak, *.old, *~, *.swp, and common archive extensions. Rotate any credentials or keys present in exposed content.",
			HTTPResponse:    rsp.Body,
			Request:         types.ScanRequest{URL: u, Method: http.MethodGet},
			Verification: types.Verification{
				Status:     "verified",
				Confidence: 0.9,
				Method:     "http-200-nonempty",
			},
			Evidence: []types.Evidence{{
				Step:       "trigger",
				Title:      "Backup file reachable",
				URL:        u,
				StatusCode: rsp.StatusCode,
				Snippet:    snippetPrefix(string(rsp.Body), 160),
				Notes:      fmt.Sprintf("body_len=%d", len(rsp.Body)),
			}},
		})
	}

	// (1) Per-file mutation — only when the path looks like a file.
	if p := base.Path; p != "" && p != "/" {
		ext := strings.ToLower(path.Ext(p))
		if ext != "" && len(ext) <= 6 {
			for _, sfx := range backupSuffixes {
				mut := *base
				// index.php -> index.php.bak (extension-doubling)
				mut.Path = p + sfx
				mut.RawQuery = ""
				tryURL(mut.String())

				// index.php -> index.bak (extension-replace)
				stripped := strings.TrimSuffix(p, ext)
				mut2 := *base
				mut2.Path = stripped + sfx
				mut2.RawQuery = ""
				tryURL(mut2.String())
			}
		}
	}

	// (2) Standalone probes — only on the site root endpoint so we
	// don't repeat them for every discovered sub-path.
	if base.Path == "" || base.Path == "/" {
		for _, name := range standaloneBackups {
			mut := *base
			mut.Path = "/" + name
			mut.RawQuery = ""
			tryURL(mut.String())
		}
	}

	return findings, nil, nil
}

// severityForBackup — archives and DB dumps rate HIGH; editor swaps
// and .DS_Store rate MEDIUM (content-dependent).
func severityForBackup(u string) string {
	lower := strings.ToLower(u)
	for _, hi := range []string{".zip", ".tar", ".gz", ".sql", ".bak", ".backup", ".env"} {
		if strings.Contains(lower, hi) {
			return "HIGH"
		}
	}
	return "MEDIUM"
}
