// tachyon/webserver_handlers.go
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Zer0Daemon/tachyon/internal/config"
	"github.com/Zer0Daemon/tachyon/types"
)


// buildScanArgs translates a webScanRequest into the equivalent CLI
// argument list that config.ParseArgs accepts. Empty / zero values are
// skipped so the scanner falls back to its built-in defaults (and to
// per-profile defaults applied in applyProfileDefaults).
func buildScanArgs(req webScanRequest) []string {
	args := []string{"--target", req.Target}

	addStr := func(name, val string) {
		if v := strings.TrimSpace(val); v != "" {
			args = append(args, "--"+name, v)
		}
	}
	addInt := func(name string, val int) {
		if val > 0 {
			args = append(args, "--"+name, fmt.Sprintf("%d", val))
		}
	}
	addInt64 := func(name string, val int64) {
		if val > 0 {
			args = append(args, "--"+name, fmt.Sprintf("%d", val))
		}
	}
	addFloat := func(name string, val float64) {
		if val > 0 {
			args = append(args, "--"+name, fmt.Sprintf("%g", val))
		}
	}
	addBool := func(name string, val bool) {
		if val {
			args = append(args, "--"+name)
		}
	}

	addStr("profile", req.Profile)
	addInt("threads", req.Threads)
	if req.TimeoutSecs > 0 {
		args = append(args, "--timeout", fmt.Sprintf("%ds", req.TimeoutSecs))
	}
	addFloat("rps", req.RPS)
	addInt64("max-requests", req.MaxRequests)
	if req.Retries > 0 {
		args = append(args, "--retries", fmt.Sprintf("%d", req.Retries))
	}
	if req.CrawlLevel > 0 {
		args = append(args, "--crawl-level", fmt.Sprintf("%d", req.CrawlLevel))
	}

	// Detection extensions
	if req.NoSearchsploit {
		args = append(args, "--no-searchsploit")
	}
	addBool("headless", req.Headless)
	addBool("chain", req.Chain)
	addBool("js-mining", req.JSMining)
	switch strings.ToLower(strings.TrimSpace(req.Mutate)) {
	case "", "off", "false", "no":
		// leave off
	case "on", "low", "normal", "high":
		args = append(args, "--mutate", strings.ToLower(strings.TrimSpace(req.Mutate)))
	}
	switch strings.ToLower(strings.TrimSpace(req.Email)) {
	case "on":
		args = append(args, "--email")
	case "off":
		args = append(args, "--no-email")
	}
	addStr("templates", req.Templates)
	addStr("wordlist", req.Wordlist)

	// OOB
	addBool("oob", req.OOB)
	addStr("oob-domain", req.OOBDomain)
	addStr("oob-grace", req.OOBGrace)

	// Auth
	addStr("bearer-token", req.BearerToken)
	addStr("cookie", req.Cookie)
	for _, h := range strings.Split(req.AuthHeaders, "\n") {
		if v := strings.TrimSpace(h); v != "" {
			args = append(args, "--auth-header", v)
		}
	}
	addStr("auth-profile", req.AuthProfile)
	addBool("auth-required", req.AuthRequired)

	// Login
	addStr("login-url", req.LoginURL)
	addStr("login-user", req.LoginUser)
	addStr("login-pass", req.LoginPass)
	addStr("login-user-field", req.LoginUserField)
	addStr("login-pass-field", req.LoginPassField)
	addStr("login-data", req.LoginData)
	addStr("login-json", req.LoginJSON)
	switch strings.ToLower(strings.TrimSpace(req.LoginCSRF)) {
	case "on":
		args = append(args, "--login-csrf=true")
	case "off":
		args = append(args, "--login-csrf=false")
	}
	addStr("login-csrf-field", req.LoginCSRFField)
	if req.ReloginEvery > 0 {
		args = append(args, "--relogin-every", fmt.Sprintf("%d", req.ReloginEvery))
	}

	// Network
	addStr("useragent", req.UserAgent)
	addStr("useproxy", req.Proxy)
	addBool("followredirects", req.FollowRedirects)
	addBool("nocookies", req.NoCookies)
	addBool("ssl", req.ForceSSL)
	addBool("nossl", req.NoSSL)
	addBool("ipv4", req.IPv4Only)
	addBool("ipv6", req.IPv6Only)
	addStr("vhost", req.VHost)

	// Scope
	addStr("scope", req.Scope)

	// Output
	addBool("verbose", req.Verbose)

	return args
}

func handleCreateScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "use POST", http.StatusMethodNotAllowed)
		return
	}
	var req webScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request body", http.StatusBadRequest)
		return
	}
	req.Target = strings.TrimSpace(req.Target)
	if req.Target == "" {
		http.Error(w, "target is required", http.StatusBadRequest)
		return
	}
	// SSRF guard: stop the web UI from being used to scan the host's
	// own internal network or cloud metadata endpoints.
	if err := validateWebTarget(req.Target, webServerOpts.AllowPrivate); err != nil {
		http.Error(w, "target rejected: "+err.Error(), http.StatusBadRequest)
		return
	}

	args := buildScanArgs(req)

	cfg, err := config.ParseArgs(args)
	if err != nil {
		http.Error(w, "config error: "+err.Error(), http.StatusBadRequest)
		return
	}

	for _, line := range strings.Split(req.ExtraHeaders, "\n") {
		if h := strings.TrimSpace(line); h != "" {
			cfg.AddHeaders = append(cfg.AddHeaders, h)
		}
	}

	tmp, err := os.CreateTemp("", "tachyon-web-*.json")
	if err != nil {
		http.Error(w, "internal error creating temp file", http.StatusInternalServerError)
		return
	}
	_ = tmp.Close()
	cfg.Output = "json"
	cfg.OutputPath = tmp.Name()

	id := newWebJobID()
	ctx, cancel := context.WithCancel(context.Background())
	job := &webScanJob{
		cancel: cancel,
		view: jobView{
			ID:        id,
			Status:    "running",
			StartedAt: time.Now(),
			Config:    req,
		},
	}
	webJobs.Store(id, job)

	go func() {
		defer os.Remove(tmp.Name())

		runErr := RunScannerWithConfig(ctx, cfg)

		now := time.Now()
		job.mu.Lock()
		job.view.EndedAt = &now

		if ctx.Err() == context.Canceled {
			job.view.Status = "cancelled"
			job.mu.Unlock()
			return
		}
		if runErr != nil {
			job.view.Status = "error"
			job.view.Error = runErr.Error()
			job.mu.Unlock()
			return
		}

		data, readErr := os.ReadFile(tmp.Name())
		if readErr != nil || len(data) == 0 {
			job.view.Status = "error"
			job.view.Error = "could not read scan output"
			job.mu.Unlock()
			return
		}

		var results types.Results
		if jsonErr := json.Unmarshal(data, &results); jsonErr != nil {
			job.view.Status = "error"
			job.view.Error = "could not parse scan output"
			job.mu.Unlock()
			return
		}

		job.view.Results = &results
		job.view.Status = "done"
		job.mu.Unlock()
	}()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"id": id, "status": "running"})
}

func handleScanOp(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/scan/")
	parts := strings.SplitN(rest, "/", 2)
	id := parts[0]
	op := ""
	if len(parts) == 2 {
		op = parts[1]
	}

	v, ok := webJobs.Load(id)
	if !ok {
		http.Error(w, "scan not found", http.StatusNotFound)
		return
	}
	job := v.(*webScanJob)

	switch op {
	case "cancel":
		job.mu.Lock()
		if job.cancel != nil {
			job.cancel()
		}
		job.view.Status = "cancelled"
		job.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	case "":
		snap := job.snapshot()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(snap)
	default:
		http.NotFound(w, r)
	}
}

// jobListItem is the slim per-scan view served from /api/scans for the
// dashboard. It avoids shipping the full Results blob (which can be
// large) for every scan in the list.
type jobListItem struct {
	ID             string         `json:"id"`
	Status         string         `json:"status"`
	StartedAt      time.Time      `json:"started_at"`
	EndedAt        *time.Time     `json:"ended_at,omitempty"`
	Target         string         `json:"target"`
	Profile        string         `json:"profile"`
	SeverityCounts map[string]int `json:"severity_counts,omitempty"`
	FindingCount   int            `json:"finding_count"`
	Error          string         `json:"error,omitempty"`
}

func handleListScans(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "use GET", http.StatusMethodNotAllowed)
		return
	}
	items := []jobListItem{}
	webJobs.Range(func(_, v any) bool {
		job, ok := v.(*webScanJob)
		if !ok {
			return true
		}
		snap := job.snapshot()
		item := jobListItem{
			ID:        snap.ID,
			Status:    snap.Status,
			StartedAt: snap.StartedAt,
			EndedAt:   snap.EndedAt,
			Target:    snap.Config.Target,
			Profile:   snap.Config.Profile,
			Error:     snap.Error,
		}
		if snap.Results != nil && len(snap.Results.Findings) > 0 {
			counts := map[string]int{}
			for _, f := range snap.Results.Findings {
				sev := strings.ToUpper(strings.TrimSpace(f.Severity))
				if sev == "" {
					sev = "INFO"
				}
				counts[sev]++
			}
			item.SeverityCounts = counts
			item.FindingCount = len(snap.Results.Findings)
		}
		items = append(items, item)
		return true
	})
	sort.Slice(items, func(i, j int) bool {
		return items[i].StartedAt.After(items[j].StartedAt)
	})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(items)
}

// fileEntry is one discoverable bundled file surfaced in a UI
// dropdown. Path is the absolute path the scanner actually consumes.
type fileEntry struct {
	Label string `json:"label"`
	Path  string `json:"path"`
	Size  int64  `json:"size"`
}

// fileKindSpec describes where to look for a given kind of bundled
// resource and which file extensions count.
type fileKindSpec struct {
	dirs []string
	exts []string
}

var fileKinds = map[string]fileKindSpec{
	"wordlists":     {dirs: []string{"wordlist", "wordlists"}, exts: []string{".txt"}},
	"templates":     {dirs: []string{"templates", "templates/examples"}, exts: []string{".yaml", ".yml"}},
	"scopes":        {dirs: []string{"examples", "scopes"}, exts: []string{".yaml", ".yml"}},
	"auth-profiles": {dirs: []string{"auth-profiles"}, exts: []string{".yaml", ".yml"}},
}

func handleListFiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "use GET", http.StatusMethodNotAllowed)
		return
	}
	kind := r.URL.Query().Get("kind")
	spec, ok := fileKinds[kind]
	if !ok {
		http.Error(w, "unknown kind", http.StatusBadRequest)
		return
	}

	// Build the search path: project-relative dirs + same dirs anchored
	// to the executable, so a moved binary still finds its bundled files.
	dirs := append([]string{}, spec.dirs...)
	if exe, err := os.Executable(); err == nil {
		base := filepath.Dir(exe)
		for _, d := range spec.dirs {
			dirs = append(dirs, filepath.Join(base, d))
		}
	}

	seen := map[string]bool{}
	out := []fileEntry{}
	for _, d := range dirs {
		for _, ext := range spec.exts {
			matches, _ := filepath.Glob(filepath.Join(d, "*"+ext))
			for _, p := range matches {
				abs, err := filepath.Abs(p)
				if err != nil {
					abs = p
				}
				if seen[abs] {
					continue
				}
				info, statErr := os.Stat(abs)
				if statErr != nil || info.IsDir() {
					continue
				}
				seen[abs] = true
				out = append(out, fileEntry{
					Label: strings.TrimSuffix(filepath.Base(abs), ext),
					Path:  abs,
					Size:  info.Size(),
				})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
