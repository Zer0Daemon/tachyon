package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Zer0Daemon/tachyon/internal/config"
	"github.com/Zer0Daemon/tachyon/types"
)

type webScanRequest struct {
	// Core
	Target  string `json:"target"`
	Profile string `json:"profile"`

	// Performance / safety
	Threads     int     `json:"threads"`
	TimeoutSecs int     `json:"timeout"`
	RPS         float64 `json:"rps"`
	MaxRequests int64   `json:"max_requests"`
	Retries     int     `json:"retries"`

	// Crawler
	CrawlLevel int `json:"crawl_level"`

	// Detection extensions
	NoSearchsploit bool   `json:"no_searchsploit"`
	Headless       bool   `json:"headless"`
	Chain          bool   `json:"chain"`
	JSMining       bool   `json:"js_mining"`
	Mutate         string `json:"mutate"` // "", on, low, normal, high
	Email          string `json:"email"`  // "", on, off
	Templates      string `json:"templates"`
	Wordlist       string `json:"wordlist"`

	// Out-of-Band
	OOB       bool   `json:"oob"`
	OOBDomain string `json:"oob_domain"`
	OOBGrace  string `json:"oob_grace"`

	// Authentication (global)
	BearerToken  string `json:"bearer_token"`
	Cookie       string `json:"cookie"`
	AuthHeaders  string `json:"auth_headers"` // newline-separated
	AuthProfile  string `json:"auth_profile"`
	AuthRequired bool   `json:"auth_required"`

	// Login (auto-auth)
	LoginURL       string `json:"login_url"`
	LoginUser      string `json:"login_user"`
	LoginPass      string `json:"login_pass"`
	LoginUserField string `json:"login_user_field"`
	LoginPassField string `json:"login_pass_field"`
	LoginData      string `json:"login_data"`
	LoginJSON      string `json:"login_json"`
	LoginCSRF      string `json:"login_csrf"` // "", on, off
	LoginCSRFField string `json:"login_csrf_field"`
	ReloginEvery   int64  `json:"relogin_every"`

	// Network
	UserAgent       string `json:"user_agent"`
	Proxy           string `json:"proxy"`
	FollowRedirects bool   `json:"follow_redirects"`
	NoCookies       bool   `json:"no_cookies"`
	ForceSSL        bool   `json:"force_ssl"`
	NoSSL           bool   `json:"no_ssl"`
	IPv4Only        bool   `json:"ipv4_only"`
	IPv6Only        bool   `json:"ipv6_only"`
	VHost           string `json:"vhost"`

	// Scope
	Scope string `json:"scope"`

	// Output
	Verbose bool `json:"verbose"`

	// Extra ad-hoc headers (one per line, "Key: value")
	ExtraHeaders string `json:"extra_headers"`
}

type jobView struct {
	ID        string         `json:"id"`
	Status    string         `json:"status"`
	StartedAt time.Time      `json:"started_at"`
	EndedAt   *time.Time     `json:"ended_at,omitempty"`
	Config    webScanRequest `json:"config"`
	Results   *types.Results `json:"results,omitempty"`
	Error     string         `json:"error,omitempty"`
}

type webScanJob struct {
	mu     sync.RWMutex
	view   jobView
	cancel context.CancelFunc
}

func (j *webScanJob) snapshot() jobView {
	j.mu.RLock()
	defer j.mu.RUnlock()
	return j.view
}

var (
	webJobs   sync.Map
	webJobSeq uint64
)

func newWebJobID() string {
	seq := atomic.AddUint64(&webJobSeq, 1)
	return fmt.Sprintf("%d-%d", time.Now().UnixMilli(), seq)
}

// webServerOpts holds the active web server configuration for handlers
// that need to consult it (SSRF guard, etc.).
var webServerOpts WebServerOptions

func StartWebServer(opts WebServerOptions) error {
	if opts.Port <= 0 {
		opts.Port = 8080
	}
	if opts.Bind == "" {
		opts.Bind = "127.0.0.1"
	}
	webServerOpts = opts

	mux := http.NewServeMux()
	mux.HandleFunc("/", serveWebUI)
	mux.Handle("/api/scan", authMiddleware(opts, http.HandlerFunc(handleCreateScan)))
	mux.Handle("/api/scans", authMiddleware(opts, http.HandlerFunc(handleListScans)))
	mux.Handle("/api/files", authMiddleware(opts, http.HandlerFunc(handleListFiles)))
	mux.Handle("/api/scan/", authMiddleware(opts, http.HandlerFunc(handleScanOp)))

	addr := fmt.Sprintf("%s:%d", opts.Bind, opts.Port)

	// Show a friendly URL. If bound to loopback, use localhost; otherwise show the bind addr.
	displayHost := opts.Bind
	if opts.Bind == "127.0.0.1" || opts.Bind == "::1" {
		displayHost = "localhost"
	} else if opts.Bind == "0.0.0.0" || opts.Bind == "::" {
		displayHost = "localhost" // still print a usable URL for the operator
	}
	log.Printf("Tachyon Web UI → http://%s:%d", displayHost, opts.Port)

	server := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	return server.ListenAndServe()
}

func serveWebUI(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, tachyonWebUI)
}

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

const tachyonWebUI = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Tachyon · Vulnerability Scanner</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap');
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}

:root{
  --bg:#06090f;
  --sb-bg:#080c14;
  --s1:#0b1018;--s2:#101620;--s3:#141d28;
  --b1:#1a2535;--b2:#1f2e40;--b3:#2a3a52;
  --t1:#e6f0fb;--t2:#9bb1c5;--t3:#5a7088;
  --a1:#00e5b8;--a2:#0af;
  --ag1:rgba(0,229,184,.15);--ag2:rgba(0,170,255,.12);
  --c-crit:#ff3d57;--c-high:#ff6820;--c-med:#ffb020;--c-low:#38b4ff;--c-info:#6b8295;
  --r:12px;--r-sm:8px;
  --shadow:0 4px 16px rgba(0,0,0,.35);
  --shadow-lg:0 16px 40px rgba(0,0,0,.55);
  --font:'Inter',system-ui,-apple-system,'Segoe UI',sans-serif;
  --mono:'JetBrains Mono','SFMono-Regular',Consolas,monospace;
}

html,body{height:100%}
body{
  background:var(--bg);color:var(--t2);
  font-family:var(--font);font-size:14px;line-height:1.6;
  -webkit-font-smoothing:antialiased;
  overflow-x:hidden;
}
body::before{
  content:'';position:fixed;inset:0;z-index:0;pointer-events:none;
  background:
    radial-gradient(ellipse 60% 40% at 80% 0%, rgba(0,229,184,.07), transparent 60%),
    radial-gradient(ellipse 55% 35% at 5% 100%, rgba(0,170,255,.05), transparent 60%);
}
::selection{background:var(--ag1);color:var(--t1)}
::-webkit-scrollbar{width:10px;height:10px}
::-webkit-scrollbar-track{background:transparent}
::-webkit-scrollbar-thumb{background:var(--b1);border-radius:5px;border:2px solid var(--bg)}
::-webkit-scrollbar-thumb:hover{background:var(--b2)}

/* ── App shell ── */
.app{display:grid;grid-template-columns:240px 1fr;min-height:100vh;position:relative;z-index:1}

/* ── Sidebar ── */
.sidebar{
  background:var(--sb-bg);border-right:1px solid var(--b1);
  display:flex;flex-direction:column;
  position:sticky;top:0;height:100vh;
}
.sb-brand{display:flex;align-items:center;gap:11px;padding:20px 18px;border-bottom:1px solid var(--b1)}
.sb-logo{
  width:34px;height:34px;border-radius:9px;flex-shrink:0;
  background:linear-gradient(135deg,var(--a1),var(--a2));
  display:flex;align-items:center;justify-content:center;
  color:#04111e;font-weight:800;font-size:15px;
  box-shadow:0 0 18px var(--ag1);
}
.sb-name{font-size:.95rem;font-weight:800;color:var(--t1);letter-spacing:.5px;line-height:1.1}
.sb-tag{font-size:.62rem;color:var(--t3);letter-spacing:1.5px;text-transform:uppercase;margin-top:3px}

.sb-nav{flex:1;padding:14px 10px;display:flex;flex-direction:column;gap:2px}
.sb-section{font-size:.6rem;font-weight:700;letter-spacing:1.4px;text-transform:uppercase;color:var(--t3);padding:14px 10px 6px}
.sb-link{
  display:flex;align-items:center;gap:11px;
  padding:9px 12px;border-radius:7px;
  font-size:.85rem;font-weight:500;color:var(--t2);
  cursor:pointer;text-decoration:none;
  transition:background .15s, color .15s, border-color .15s;
  border:1px solid transparent;
}
.sb-link:hover{background:var(--s2);color:var(--t1)}
.sb-link.active{
  background:linear-gradient(90deg,rgba(0,229,184,.12),rgba(0,170,255,.05));
  color:var(--t1);border-color:rgba(0,229,184,.18);
}
.sb-link svg{flex-shrink:0;color:var(--t3);transition:color .15s}
.sb-link:hover svg,.sb-link.active svg{color:var(--a1)}
.sb-link .count{
  margin-left:auto;font-size:.7rem;font-family:var(--mono);
  background:var(--s2);color:var(--t3);
  padding:1px 8px;border-radius:10px;font-weight:600;
}
.sb-link.active .count{background:var(--ag1);color:var(--a1)}

.sb-foot{padding:14px 16px;border-top:1px solid var(--b1);font-size:.7rem;color:var(--t3)}
.sb-foot-row{display:flex;align-items:center;gap:8px;margin-bottom:6px}
.sb-foot-row:last-child{margin-bottom:0}
.live-dot{width:7px;height:7px;border-radius:50%;background:var(--a1);box-shadow:0 0 8px var(--a1);animation:livePulse 2s ease-in-out infinite;flex-shrink:0}
@keyframes livePulse{0%,100%{opacity:1}50%{opacity:.4}}

/* ── Content ── */
.content{display:flex;flex-direction:column;min-width:0}

.topbar{
  display:flex;align-items:center;justify-content:space-between;
  padding:18px 32px;border-bottom:1px solid var(--b1);
  background:rgba(8,12,20,.7);backdrop-filter:blur(12px);
  position:sticky;top:0;z-index:50;gap:14px;
}
.tb-title{font-size:1.18rem;font-weight:700;color:var(--t1);letter-spacing:-.2px;line-height:1.2}
.tb-sub{font-size:.78rem;color:var(--t3);margin-top:3px}
.tb-right{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.chip{
  font-size:.68rem;font-weight:600;letter-spacing:.4px;
  color:var(--a1);text-transform:uppercase;
  border:1px solid rgba(0,229,184,.3);border-radius:20px;
  padding:4px 11px;background:rgba(0,229,184,.06);
}
.tb-btn{
  display:inline-flex;align-items:center;gap:7px;
  padding:9px 16px;border-radius:8px;
  background:linear-gradient(135deg,var(--a1),var(--a2));
  color:#04111e;font-weight:700;font-size:.83rem;
  border:none;cursor:pointer;letter-spacing:.2px;
  box-shadow:0 4px 14px rgba(0,229,184,.2);
  transition:transform .12s, box-shadow .15s, opacity .15s;
  font-family:var(--font);
}
.tb-btn:hover{transform:translateY(-1px);box-shadow:0 6px 22px rgba(0,229,184,.35)}
.tb-btn:active{transform:translateY(0)}
.tb-btn.ghost{
  background:transparent;color:var(--t2);
  border:1px solid var(--b1);box-shadow:none;
}
.tb-btn.ghost:hover{background:var(--s2);color:var(--t1);border-color:var(--b2)}

main.main-area{flex:1;padding:24px 32px 40px;max-width:1380px;width:100%;margin:0 auto}
.view{animation:viewIn .25s ease-out}
@keyframes viewIn{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:translateY(0)}}

/* ── KPI cards ── */
.kpi-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:18px}
.kpi{
  background:linear-gradient(180deg,var(--s2),var(--s3));
  border:1px solid var(--b1);border-radius:var(--r);
  padding:18px 20px;position:relative;overflow:hidden;
  transition:border-color .2s, transform .15s;
}
.kpi:hover{border-color:var(--b2);transform:translateY(-2px)}
.kpi::after{
  content:'';position:absolute;left:0;right:0;top:0;height:2px;
  background:linear-gradient(90deg,var(--a1),var(--a2));opacity:.55;
}
.kpi.crit::after{background:var(--c-crit)}
.kpi-label{
  font-size:.66rem;font-weight:600;text-transform:uppercase;letter-spacing:1.1px;
  color:var(--t3);margin-bottom:10px;
}
.kpi-value{
  font-size:1.85rem;font-weight:700;color:var(--t1);
  font-family:var(--mono);letter-spacing:-.5px;line-height:1;
}
.kpi-value.accent{color:var(--a1)}
.kpi-value.crit{color:var(--c-crit)}
.kpi-foot{font-size:.74rem;color:var(--t3);margin-top:8px}

.grid-72-28{display:grid;grid-template-columns:1fr 380px;gap:14px;margin-bottom:18px}
@media(max-width:1100px){.grid-72-28{grid-template-columns:1fr}}

/* ── Card ── */
.card{
  background:var(--s2);
  border:1px solid var(--b1);border-radius:var(--r);
  padding:20px 22px;margin-bottom:14px;
  transition:border-color .2s;
}
.card:hover{border-color:var(--b2)}
.card-head{display:flex;align-items:center;justify-content:space-between;margin-bottom:16px;gap:12px;flex-wrap:wrap}
.card-title{
  font-size:.78rem;font-weight:700;text-transform:uppercase;letter-spacing:1.3px;
  color:var(--t1);display:flex;align-items:center;gap:9px;
}
.card-title::before{
  content:'';width:14px;height:2px;border-radius:2px;
  background:linear-gradient(90deg,var(--a1),var(--a2));
}
.link{background:none;border:none;color:var(--a1);cursor:pointer;font-size:.78rem;font-weight:600;font-family:var(--font);padding:0}
.link:hover{text-decoration:underline}

/* ── Scan rows ── */
.scan-row{
  display:grid;grid-template-columns:1fr 90px 100px 120px 90px;
  align-items:center;gap:12px;padding:12px 0;
  border-bottom:1px solid var(--b1);
  font-size:.83rem;cursor:pointer;
  transition:background .12s, padding .12s;
}
.scan-row:last-child{border-bottom:none}
.scan-row:hover{background:rgba(0,229,184,.03);padding-left:6px;padding-right:6px}
.scan-row .target{color:var(--t1);font-family:var(--mono);font-size:.8rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.scan-row .meta{color:var(--t3);font-size:.74rem;font-family:var(--mono);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.scan-row .findings-cell{display:flex;align-items:center;gap:8px;justify-content:flex-end}
.scan-row .findings-num{font-family:var(--mono);font-weight:700;color:var(--t1);text-align:right;min-width:22px}
.scan-row .findings-num.zero{color:var(--t3)}
.sev-mini-bar{
  display:inline-flex;height:7px;width:64px;border-radius:3px;overflow:hidden;
  background:var(--s3);border:1px solid var(--b1);flex-shrink:0;
}
.sev-mini-bar > div{height:100%;transition:width .35s}
.sev-mini-bar .sb-crit{background:var(--c-crit)}
.sev-mini-bar .sb-high{background:var(--c-high)}
.sev-mini-bar .sb-med{background:var(--c-med)}
.sev-mini-bar .sb-low{background:var(--c-low)}
.sev-mini-bar .sb-info{background:var(--c-info)}
.status-pill{
  display:inline-flex;align-items:center;gap:6px;
  padding:3px 9px;border-radius:14px;
  font-size:.64rem;font-weight:700;text-transform:uppercase;letter-spacing:.4px;
  border:1px solid;white-space:nowrap;
}
.status-pill .dot{width:5px;height:5px;border-radius:50%;background:currentColor}
.status-pill.running{color:var(--a1);border-color:rgba(0,229,184,.3);background:rgba(0,229,184,.07)}
.status-pill.running .dot{animation:livePulse 1.4s ease-in-out infinite}
.status-pill.done{color:var(--c-low);border-color:rgba(56,180,255,.3);background:rgba(56,180,255,.07)}
.status-pill.error{color:var(--c-crit);border-color:rgba(255,61,87,.3);background:rgba(255,61,87,.07)}
.status-pill.cancelled{color:var(--t3);border-color:var(--b2);background:var(--s3)}

.empty-state{text-align:center;padding:32px 16px;color:var(--t3);font-size:.85rem}
.empty-state svg{margin-bottom:10px;opacity:.5;color:var(--t3)}
.empty-state .es-title{color:var(--t1);font-weight:600;margin-bottom:5px;font-size:.9rem}

/* ── Severity bars ── */
.sev-list{display:flex;flex-direction:column;gap:11px}
.sev-row-item{display:grid;grid-template-columns:80px 1fr 38px;align-items:center;gap:12px;font-size:.78rem}
.sev-row-item .sev-name{display:flex;align-items:center;gap:7px;font-weight:600;text-transform:uppercase;font-size:.68rem;letter-spacing:.7px}
.sev-row-item .sev-name .dot{width:8px;height:8px;border-radius:50%}
.sev-bar{height:6px;background:var(--s3);border-radius:3px;overflow:hidden}
.sev-bar > div{height:100%;border-radius:3px;transition:width .5s ease}
.sev-row-item .sev-num{text-align:right;font-family:var(--mono);font-weight:700;color:var(--t1)}
.sev-row-item.critical .dot,.sev-row-item.critical .sev-bar > div{background:var(--c-crit)}
.sev-row-item.critical .sev-name{color:var(--c-crit)}
.sev-row-item.high .dot,.sev-row-item.high .sev-bar > div{background:var(--c-high)}
.sev-row-item.high .sev-name{color:var(--c-high)}
.sev-row-item.medium .dot,.sev-row-item.medium .sev-bar > div{background:var(--c-med)}
.sev-row-item.medium .sev-name{color:var(--c-med)}
.sev-row-item.low .dot,.sev-row-item.low .sev-bar > div{background:var(--c-low)}
.sev-row-item.low .sev-name{color:var(--c-low)}
.sev-row-item.info .dot,.sev-row-item.info .sev-bar > div{background:var(--c-info)}
.sev-row-item.info .sev-name{color:var(--c-info)}

/* ── Form ── */
.fg{margin-bottom:14px}
.fg:last-child{margin-bottom:0}
.fg-label{
  display:block;font-size:.7rem;font-weight:600;
  text-transform:uppercase;letter-spacing:.7px;
  color:var(--t3);margin-bottom:7px;
}
.fg-hint{font-weight:400;text-transform:none;letter-spacing:0;color:var(--t3);opacity:.85;font-size:.72rem;display:block;margin-top:5px}
input[type=text],input[type=url],input[type=number],input[type=password],input[type=search],select,textarea{
  width:100%;background:var(--s1);
  border:1px solid var(--b1);border-radius:var(--r-sm);
  color:var(--t1);font-size:.86rem;
  padding:10px 13px;outline:none;
  transition:border-color .15s, box-shadow .15s, background .15s;
  font-family:var(--font);
  -webkit-appearance:none;
}
input[type=text]:focus,input[type=url]:focus,input[type=number]:focus,
input[type=password]:focus,input[type=search]:focus,select:focus,textarea:focus{
  border-color:var(--a1);
  box-shadow:0 0 0 3px var(--ag1);
}
input::placeholder,textarea::placeholder{color:var(--t3);opacity:.55}
select{
  background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='8' viewBox='0 0 12 8'%3E%3Cpath fill='%235a7088' d='M6 8L0 0h12z'/%3E%3C/svg%3E");
  background-repeat:no-repeat;background-position:right 12px center;
  padding-right:34px;cursor:pointer;
}
select option{background:var(--s2);color:var(--t1)}
textarea{resize:vertical;min-height:78px;font-family:var(--mono);font-size:.78rem;line-height:1.7}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.grid3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:14px}

.input-icon-wrap{position:relative}
.input-icon-wrap svg{position:absolute;left:13px;top:50%;transform:translateY(-50%);pointer-events:none;color:var(--t3)}
.input-icon-wrap input{padding-left:38px}

/* Toggles */
.toggle-row{display:flex;align-items:flex-start;gap:11px;padding:5px 0}
.toggle-label{font-size:.85rem;color:var(--t1);cursor:pointer;user-select:none;line-height:1.4}
.toggle-label small{display:block;color:var(--t3);font-size:.72rem;margin-top:3px;font-weight:400;line-height:1.5}
.toggle{position:relative;width:36px;height:20px;flex-shrink:0;margin-top:1px}
.toggle input{opacity:0;width:0;height:0;position:absolute}
.toggle-track{
  position:absolute;inset:0;border-radius:20px;
  background:var(--b2);cursor:pointer;transition:background .2s;
}
.toggle input:checked+.toggle-track{background:linear-gradient(90deg,var(--a1),var(--a2))}
.toggle-thumb{
  position:absolute;top:3px;left:3px;width:14px;height:14px;
  background:#fff;border-radius:50%;transition:transform .2s;pointer-events:none;
  box-shadow:0 1px 3px rgba(0,0,0,.4);
}
.toggle input:checked~.toggle-thumb{transform:translateX(16px)}
.tog-grid{display:grid;grid-template-columns:1fr 1fr;gap:8px 18px}
@media(max-width:560px){.tog-grid{grid-template-columns:1fr}}

/* ── Collapsible sections ── */
.sec .sec-head{display:flex;align-items:center;gap:10px;cursor:pointer;user-select:none}
.sec .sec-arrow{transition:transform .25s;color:var(--t3);flex-shrink:0;margin-left:auto}
.sec.open .sec-arrow{transform:rotate(180deg);color:var(--a1)}
.sec .sec-body{display:none;margin-top:18px;padding-top:18px;border-top:1px solid var(--b1)}
.sec.open .sec-body{display:block}
.sec-summary{font-size:.72rem;color:var(--t3);font-family:var(--mono);padding:0 8px}
.sec-summary.on{color:var(--a1)}

/* ── Big buttons ── */
.btn-scan{
  width:100%;padding:14px;
  background:linear-gradient(135deg,var(--a1),var(--a2));
  color:#04111e;font-size:.95rem;font-weight:700;
  border:none;border-radius:var(--r-sm);cursor:pointer;
  letter-spacing:.3px;margin-top:10px;
  display:flex;align-items:center;justify-content:center;gap:9px;
  transition:opacity .15s, transform .12s, box-shadow .2s;
  box-shadow:0 6px 22px rgba(0,229,184,.22);
  font-family:var(--font);
}
.btn-scan:hover{box-shadow:0 8px 30px rgba(0,229,184,.4);transform:translateY(-1px)}
.btn-scan:active{transform:translateY(0)}
.btn-scan:disabled{opacity:.4;cursor:not-allowed;transform:none;box-shadow:none}

/* ── Progress ── */
.prog-card .prog-top{display:flex;align-items:center;justify-content:space-between;margin-bottom:18px;gap:14px;flex-wrap:wrap}
.prog-status{display:flex;align-items:center;gap:11px}
.pulse-ring{position:relative;width:18px;height:18px;flex-shrink:0}
.pulse-ring::before,.pulse-ring::after{content:'';position:absolute;inset:0;border-radius:50%}
.pulse-ring::before{background:rgba(0,229,184,.28);animation:pulseRing 1.4s ease-out infinite}
.pulse-ring::after{background:var(--a1);inset:4px;box-shadow:0 0 8px var(--a1)}
@keyframes pulseRing{0%{transform:scale(.7);opacity:.8}100%{transform:scale(1.7);opacity:0}}
.prog-txt{font-size:.92rem;color:var(--t1);font-weight:500}
.prog-elapsed{font-size:.78rem;color:var(--t3);font-family:var(--mono)}
.btn-cancel{
  padding:7px 15px;background:transparent;color:var(--c-crit);
  font-size:.78rem;font-weight:600;
  border:1px solid rgba(255,61,87,.35);border-radius:7px;
  cursor:pointer;transition:background .15s, border-color .15s;
  font-family:var(--font);
}
.btn-cancel:hover{background:rgba(255,61,87,.1);border-color:var(--c-crit)}
.phases{display:flex;gap:6px;margin-bottom:14px}
.phase{flex:1;height:3px;border-radius:3px;background:var(--b2);transition:background .4s}
.phase.active{background:linear-gradient(90deg,var(--a1),var(--a2))}
.phase.done{background:var(--a1)}
.phase-labels{display:flex;gap:6px;margin-bottom:18px}
.phase-lbl{flex:1;font-size:.65rem;color:var(--t3);text-align:center;letter-spacing:.4px;text-transform:uppercase;font-weight:600}
.phase-lbl.active{color:var(--a1)}
.prog-bar-wrap{background:var(--b1);border-radius:4px;height:6px;overflow:hidden;position:relative}
.prog-bar{height:100%;width:0%;background:linear-gradient(90deg,var(--a1),var(--a2));border-radius:4px;transition:width 1.2s ease;position:relative;overflow:hidden}
.prog-bar::after{content:'';position:absolute;inset:0;background:linear-gradient(90deg,transparent,rgba(255,255,255,.3),transparent);animation:shimmer 1.6s linear infinite}
@keyframes shimmer{0%{transform:translateX(-100%)}100%{transform:translateX(200%)}}

/* ── Detail / results ── */
.detail-back{
  display:inline-flex;align-items:center;gap:6px;
  background:none;border:none;color:var(--t3);
  cursor:pointer;font-size:.82rem;font-weight:500;font-family:var(--font);
  margin-bottom:14px;padding:6px 10px;border-radius:7px;
  transition:background .15s, color .15s;
}
.detail-back:hover{background:var(--s2);color:var(--t1)}

.summary{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin-bottom:20px}
.sum-card{
  background:var(--s1);border:1px solid var(--b1);border-radius:var(--r-sm);
  padding:13px 15px;
}
.sum-key{font-size:.65rem;text-transform:uppercase;letter-spacing:.8px;color:var(--t3);margin-bottom:5px}
.sum-val{font-size:1rem;font-weight:700;color:var(--t1);font-family:var(--mono);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}

.sev-bar-row{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:20px}
.sev-badge{
  display:inline-flex;align-items:center;gap:6px;
  padding:5px 12px;border-radius:18px;font-size:.74rem;font-weight:700;
  border:1px solid;cursor:pointer;font-family:var(--font);
  transition:opacity .15s, transform .12s, box-shadow .15s;
}
.sev-badge:hover{transform:translateY(-1px)}
.sev-badge.dimmed{opacity:.32}
.sev-badge.active{box-shadow:0 0 0 2px currentColor;transform:translateY(-1px)}
.sev-badge.critical{background:rgba(255,61,87,.1);border-color:rgba(255,61,87,.3);color:var(--c-crit)}
.sev-badge.high{background:rgba(255,104,32,.1);border-color:rgba(255,104,32,.3);color:var(--c-high)}
.sev-badge.medium{background:rgba(255,176,32,.1);border-color:rgba(255,176,32,.3);color:var(--c-med)}
.sev-badge.low{background:rgba(56,180,255,.1);border-color:rgba(56,180,255,.3);color:var(--c-low)}
.sev-badge.info{background:rgba(107,130,149,.15);border-color:rgba(107,130,149,.4);color:var(--c-info)}
.sev-dot{width:6px;height:6px;border-radius:50%;background:currentColor}

.findings{display:flex;flex-direction:column;gap:8px}
.fc{border:1px solid var(--b1);border-radius:9px;overflow:hidden;transition:border-color .2s}
.fc:hover{border-color:var(--b2)}
.fc.critical{border-left:3px solid var(--c-crit)}
.fc.high{border-left:3px solid var(--c-high)}
.fc.medium{border-left:3px solid var(--c-med)}
.fc.low{border-left:3px solid var(--c-low)}
.fc.info{border-left:3px solid var(--c-info)}
.fc-head{display:flex;align-items:center;gap:10px;padding:12px 16px;cursor:pointer;background:var(--s1);transition:background .15s}
.fc-head:hover{background:var(--s3)}
.fc-id{font-size:.68rem;font-family:var(--mono);color:var(--t3);min-width:54px;flex-shrink:0}
.pill{font-size:.65rem;font-weight:800;padding:3px 9px;border-radius:4px;text-transform:uppercase;letter-spacing:.5px;text-align:center;flex-shrink:0;white-space:nowrap}
.pill.critical{background:rgba(255,61,87,.18);color:var(--c-crit)}
.pill.high{background:rgba(255,104,32,.18);color:var(--c-high)}
.pill.medium{background:rgba(255,176,32,.18);color:var(--c-med)}
.pill.low{background:rgba(56,180,255,.18);color:var(--c-low)}
.pill.info{background:rgba(107,130,149,.2);color:var(--c-info)}
.fc-desc{flex:1;font-size:.84rem;color:var(--t1);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.fc-arrow{color:var(--t3);transition:transform .22s;flex-shrink:0;margin-left:4px}
.fc-arrow.open{transform:rotate(180deg)}
.fc-body{padding:16px 18px;border-top:1px solid var(--b1);background:var(--s2);display:none}
.fc-body.open{display:block}
.fl{font-size:.65rem;text-transform:uppercase;letter-spacing:.8px;color:var(--t3);margin-bottom:5px;margin-top:14px;font-weight:700}
.fl:first-child{margin-top:0}
.fv{font-size:.84rem;color:var(--t1);line-height:1.6}
.fv code{font-family:var(--mono);color:var(--a2);font-size:.8rem;background:var(--s1);padding:1px 6px;border-radius:4px}
.ev-block{margin-top:8px;background:var(--s1);border:1px solid var(--b1);border-radius:7px;padding:11px 13px}
.ev-title{font-size:.86rem;color:var(--t1);font-weight:600;font-family:var(--mono);margin-bottom:7px;word-break:break-all}
.ev-meta{font-size:.75rem;color:var(--t3);margin-bottom:0;word-break:break-all;display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.ev-meta:not(:last-child){margin-bottom:7px}
.ev-url{color:var(--a2);font-family:var(--mono);font-size:.76rem}
.ev-tag{background:var(--s3);border:1px solid var(--b1);border-radius:4px;padding:1px 6px;font-size:.7rem;color:var(--t3)}
.ev-step{
  background:rgba(0,229,184,.1);border:1px solid rgba(0,229,184,.25);
  color:var(--a1);border-radius:4px;padding:1px 7px;
  font-size:.66rem;font-weight:700;text-transform:uppercase;letter-spacing:.4px;
  font-family:var(--mono);
}
pre.snip{
  background:var(--bg);border:1px solid var(--b1);border-radius:6px;
  padding:10px 12px;font-size:.74rem;font-family:var(--mono);
  color:var(--a1);overflow-x:auto;white-space:pre-wrap;word-break:break-all;
  margin-top:8px;line-height:1.6;
}
.vbadge{
  display:inline-flex;align-items:center;gap:5px;font-size:.72rem;
  padding:3px 8px;border-radius:5px;
  background:rgba(0,229,184,.08);color:var(--a1);
  border:1px solid rgba(0,229,184,.2);font-weight:600;
}

/* CVSS badge */
.cvss-badge{
  display:inline-flex;align-items:center;font-size:.72rem;font-weight:700;
  padding:2px 8px;border-radius:5px;font-family:var(--mono);margin-right:8px;
  border:1px solid;
}
.cvss-badge.critical{background:rgba(255,61,87,.1);color:var(--c-crit);border-color:rgba(255,61,87,.3)}
.cvss-badge.high{background:rgba(255,104,32,.1);color:var(--c-high);border-color:rgba(255,104,32,.3)}
.cvss-badge.medium{background:rgba(255,176,32,.1);color:var(--c-med);border-color:rgba(255,176,32,.3)}
.cvss-badge.low{background:rgba(56,180,255,.1);color:var(--c-low);border-color:rgba(56,180,255,.3)}

/* Reproduction block */
.repro-block{margin-top:8px}
.repro-tag{font-size:.62rem;font-weight:700;text-transform:uppercase;letter-spacing:.7px;color:var(--a2);margin-bottom:4px}

/* References */
.ref-list{display:flex;flex-direction:column;gap:5px}
.ref-item{
  display:inline-flex;align-items:center;gap:6px;
  font-size:.8rem;color:var(--a2);text-decoration:none;
  padding:5px 10px;border-radius:6px;
  background:var(--s1);border:1px solid var(--b1);
  transition:background .15s, border-color .15s;
}
.ref-item:hover{background:var(--s3);border-color:var(--b2);text-decoration:underline}
.ref-src{color:var(--t3);font-size:.7rem;font-family:var(--mono)}

/* Findings toolbar (search + count) */
.findings-toolbar{
  display:flex;align-items:center;gap:12px;
  margin-bottom:10px;
}
.findings-toolbar .search-input{flex:1;width:auto}
.findings-count{font-size:.74rem;color:var(--t3);font-family:var(--mono);white-space:nowrap}

/* ── Header builder ── */
.hdr-builder{background:var(--s1);border:1px solid var(--b1);border-radius:var(--r-sm);padding:12px 13px;transition:border-color .15s}
.hdr-builder:focus-within{border-color:var(--a1)}
.hdr-row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.hdr-row select{flex:0 0 200px;min-width:0}
.hdr-row #hdr-name{flex:0 0 150px;min-width:0}
.hdr-row #hdr-val{flex:1;min-width:120px}
.btn-hdr-add{
  flex-shrink:0;padding:9px 16px;
  background:rgba(0,229,184,.1);color:var(--a1);
  border:1px solid rgba(0,229,184,.3);border-radius:7px;
  font-size:.82rem;font-weight:700;cursor:pointer;white-space:nowrap;
  transition:background .15s, border-color .15s;
  font-family:var(--font);
}
.btn-hdr-add:hover{background:rgba(0,229,184,.2);border-color:var(--a1)}
.hdr-chips{display:flex;flex-wrap:wrap;gap:7px;margin-top:10px}
.hdr-chip{display:flex;align-items:center;gap:7px;background:var(--s3);border:1px solid var(--b2);border-radius:6px;padding:5px 10px;font-size:.78rem;font-family:var(--mono);color:var(--t1);max-width:100%}
.hdr-chip-key{color:var(--a2);font-weight:600;flex-shrink:0}
.hdr-chip-val{color:var(--t2);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:260px}
.hdr-chip-rm{flex-shrink:0;width:16px;height:16px;border-radius:50%;background:rgba(255,61,87,.15);color:var(--c-crit);border:none;cursor:pointer;font-size:11px;line-height:1;display:flex;align-items:center;justify-content:center;transition:background .15s}
.hdr-chip-rm:hover{background:rgba(255,61,87,.35)}

.btn-dl{
  display:inline-flex;align-items:center;gap:6px;
  padding:7px 14px;background:rgba(0,170,255,.08);
  color:var(--a2);border:1px solid rgba(0,170,255,.25);
  border-radius:7px;cursor:pointer;font-size:.78rem;font-weight:600;
  transition:background .15s, border-color .15s;
  font-family:var(--font);
}
.btn-dl:hover{background:rgba(0,170,255,.16);border-color:rgba(0,170,255,.5)}

.empty{text-align:center;padding:40px;color:var(--t3);font-size:.88rem}
.empty svg{margin-bottom:10px;opacity:.4}
.err-box{
  background:rgba(255,61,87,.07);border:1px solid rgba(255,61,87,.2);
  border-radius:8px;padding:14px 16px;color:var(--c-crit);font-size:.87rem;
  display:flex;align-items:flex-start;gap:10px;
}

/* Search input */
.search-input{
  background:var(--s1);border:1px solid var(--b1);border-radius:var(--r-sm);
  padding:8px 12px 8px 34px;font-size:.84rem;color:var(--t1);
  width:280px;outline:none;font-family:var(--font);
  background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='14' height='14' fill='none' stroke='%235a7088' stroke-width='2' viewBox='0 0 24 24'%3E%3Ccircle cx='11' cy='11' r='8'/%3E%3Cline x1='21' y1='21' x2='16.65' y2='16.65'/%3E%3C/svg%3E");
  background-repeat:no-repeat;background-position:11px center;
  transition:border-color .15s, box-shadow .15s;
}
.search-input:focus{border-color:var(--a1);box-shadow:0 0 0 3px var(--ag1)}

/* Mobile */
.menu-btn{display:none;background:none;border:none;color:var(--t1);cursor:pointer;padding:6px}
.sb-overlay{display:none;position:fixed;inset:0;background:rgba(0,0,0,.5);z-index:150}
.sb-overlay.show{display:block}
@media(max-width:880px){
  .app{grid-template-columns:1fr}
  .sidebar{position:fixed;left:-260px;top:0;width:240px;z-index:200;transition:left .25s;height:100vh}
  .sidebar.open{left:0;box-shadow:var(--shadow-lg)}
  .menu-btn{display:block}
  .topbar{padding:14px 18px}
  main.main-area{padding:18px 16px 36px}
  .kpi-grid{grid-template-columns:1fr 1fr;gap:10px}
  .kpi-value{font-size:1.5rem}
  .grid2,.grid3{grid-template-columns:1fr}
  .scan-row{grid-template-columns:1fr 90px;gap:8px;font-size:.78rem}
  .scan-row .meta,.scan-row .findings-cell{display:none}
  .tb-btn.ghost{display:none}
  .search-input{width:100%}
}
@media(max-width:480px){
  .kpi-grid{grid-template-columns:1fr}
  .summary{grid-template-columns:1fr 1fr}
  .tb-title{font-size:1.05rem}
}

/* ── Preset picker ── */
.preset-intro{text-align:center;margin:12px 0 22px}
.preset-h{font-size:1.25rem;font-weight:700;color:var(--t1);letter-spacing:-.3px;margin-bottom:6px}
.preset-sub{font-size:.85rem;color:var(--t3)}

.preset-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:14px}
@media(max-width:1100px){.preset-grid{grid-template-columns:1fr 1fr}}
@media(max-width:560px){.preset-grid{grid-template-columns:1fr}}

.preset-card{
  text-align:left;display:flex;flex-direction:column;gap:11px;
  background:linear-gradient(180deg,var(--s2),var(--s3));
  border:1px solid var(--b1);border-radius:var(--r);
  padding:20px;cursor:pointer;color:inherit;font-family:inherit;
  transition:border-color .15s, transform .15s, box-shadow .2s;
  position:relative;overflow:hidden;min-height:178px;
}
.preset-card::after{
  content:'';position:absolute;left:0;right:0;top:0;height:2px;
  background:linear-gradient(90deg,var(--a1),var(--a2));opacity:0;transition:opacity .2s;
}
.preset-card:hover{border-color:var(--b3);transform:translateY(-3px);box-shadow:0 10px 28px rgba(0,0,0,.35)}
.preset-card:hover::after{opacity:1}
.preset-card .pc-icon{
  width:42px;height:42px;border-radius:10px;display:flex;align-items:center;justify-content:center;
  background:linear-gradient(135deg,var(--ag1),var(--ag2));color:var(--a1);
  border:1px solid rgba(0,229,184,.18);
}
.preset-card .pc-title{font-size:.98rem;font-weight:700;color:var(--t1);letter-spacing:-.2px}
.preset-card .pc-desc{font-size:.8rem;color:var(--t3);line-height:1.55;flex:1}
.preset-card .pc-tags{display:flex;flex-wrap:wrap;gap:5px;margin-top:auto}
.preset-card .pc-tag{
  font-size:.66rem;color:var(--t3);background:var(--s1);
  border:1px solid var(--b1);padding:2px 8px;border-radius:10px;
  font-family:var(--mono);letter-spacing:.2px;
}

/* ── Preset chip bar ── */
.preset-bar{
  display:flex;align-items:center;justify-content:space-between;
  padding:10px 16px;margin-bottom:12px;
  background:linear-gradient(90deg,rgba(0,229,184,.08),rgba(0,170,255,.04));
  border:1px solid rgba(0,229,184,.18);border-radius:var(--r-sm);
  font-size:.84rem;
}
.preset-bar-info{display:flex;align-items:center;gap:9px}
.preset-bar-label{
  font-size:.62rem;font-weight:700;text-transform:uppercase;letter-spacing:1.2px;
  color:var(--t3);
}
.preset-bar-name{color:var(--t1);font-weight:600}

/* ── Advanced toggle ── */
.adv-toggle{
  display:flex;align-items:center;gap:8px;
  background:none;border:none;cursor:pointer;
  color:var(--t2);font-size:.82rem;font-weight:500;font-family:var(--font);
  padding:10px 4px;margin:6px 0 4px;
  transition:color .15s;
}
.adv-toggle:hover{color:var(--a1)}
.adv-toggle svg{transition:transform .25s;color:var(--t3)}
.adv-toggle:hover svg{color:var(--a1)}
.adv-toggle svg.open{transform:rotate(180deg);color:var(--a1)}
</style>
</head>
<body>
<div class="app">

  <!-- ─── Sidebar ─── -->
  <aside class="sidebar" id="sidebar">
    <div class="sb-brand">
      <div class="sb-logo">T</div>
      <div>
        <div class="sb-name">TACHYON</div>
        <div class="sb-tag">Web Scanner</div>
      </div>
    </div>
    <nav class="sb-nav">
      <div class="sb-section">Workspace</div>
      <a class="sb-link active" data-view="dashboard" onclick="showView('dashboard')">
        <svg width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/></svg>
        <span>Dashboard</span>
      </a>
      <a class="sb-link" data-view="scan" onclick="showView('scan')">
        <svg width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><polygon points="5 3 19 12 5 21 5 3"/></svg>
        <span>New Scan</span>
      </a>
      <a class="sb-link" data-view="history" onclick="showView('history')">
        <svg width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>
        <span>History</span>
        <span class="count" id="hist-count">0</span>
      </a>
    </nav>
    <div class="sb-foot">
      <div class="sb-foot-row">
        <div class="live-dot"></div>
        <span>Authorized use only</span>
      </div>
      <div class="sb-foot-row" id="sb-token-row" style="display:none">
        <svg width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
        <span style="color:var(--a1)">Token attached</span>
      </div>
    </div>
  </aside>
  <div class="sb-overlay" id="sb-overlay" onclick="closeSidebar()"></div>

  <!-- ─── Content ─── -->
  <div class="content">

    <header class="topbar">
      <div style="display:flex;align-items:center;gap:14px;min-width:0;flex:1">
        <button class="menu-btn" onclick="toggleSidebar()" aria-label="Menu">
          <svg width="22" height="22" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="18" x2="21" y2="18"/></svg>
        </button>
        <div style="min-width:0">
          <h1 class="tb-title" id="view-title">Dashboard</h1>
          <div class="tb-sub" id="view-sub">Live overview of recent scans and findings</div>
        </div>
      </div>
      <div class="tb-right">
        <div id="nav-token" class="chip" style="display:none">Token attached</div>
        <button class="tb-btn ghost" onclick="refreshCurrent()" title="Refresh">
          <svg width="13" height="13" fill="none" stroke="currentColor" stroke-width="2.2" viewBox="0 0 24 24"><polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/></svg>
          Refresh
        </button>
        <button class="tb-btn" onclick="showView('scan')">
          <svg width="13" height="13" fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>
          New Scan
        </button>
      </div>
    </header>

    <main class="main-area">

      <!-- ═══ DASHBOARD ═══ -->
      <section class="view" id="view-dashboard">
        <div class="kpi-grid">
          <div class="kpi">
            <div class="kpi-label">Total Scans</div>
            <div class="kpi-value" id="kpi-total">0</div>
            <div class="kpi-foot" id="kpi-total-sub">No scans yet</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">Running Now</div>
            <div class="kpi-value accent" id="kpi-running">0</div>
            <div class="kpi-foot">Scans in progress</div>
          </div>
          <div class="kpi crit">
            <div class="kpi-label">Critical &amp; High</div>
            <div class="kpi-value crit" id="kpi-crit">0</div>
            <div class="kpi-foot">Findings needing attention</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">Total Findings</div>
            <div class="kpi-value" id="kpi-findings">0</div>
            <div class="kpi-foot">Across all completed scans</div>
          </div>
        </div>

        <div class="grid-72-28">
          <div class="card">
            <div class="card-head">
              <div class="card-title">Recent Scans</div>
              <button class="link" onclick="showView('history')">View all →</button>
            </div>
            <div id="recent-scans"></div>
          </div>
          <div class="card">
            <div class="card-head"><div class="card-title">Severity Distribution</div></div>
            <div id="sev-dist"></div>
          </div>
        </div>
      </section>

      <!-- ═══ NEW SCAN ═══ -->
      <section class="view" id="view-scan" style="display:none">

        <!-- Preset picker (default landing) -->
        <div id="preset-picker">
          <div class="preset-intro">
            <h2 class="preset-h">Choose a scan type</h2>
            <p class="preset-sub">Pick a preset that fits your goal — you can customize before starting.</p>
          </div>
          <div class="preset-grid">
            <button class="preset-card" type="button" onclick="pickPreset('quick')">
              <div class="pc-icon">
                <svg width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>
              </div>
              <div class="pc-title">Quick Scan</div>
              <div class="pc-desc">Passive recon and headers only. Safe to run against production.</div>
              <div class="pc-tags">
                <span class="pc-tag">stealth</span>
                <span class="pc-tag">passive</span>
                <span class="pc-tag">fast</span>
              </div>
            </button>
            <button class="preset-card" type="button" onclick="pickPreset('standard')">
              <div class="pc-icon">
                <svg width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 11 14 15 10"/></svg>
              </div>
              <div class="pc-title">Standard Audit</div>
              <div class="pc-desc">Balanced active scan with the standard vulnerability checks enabled.</div>
              <div class="pc-tags">
                <span class="pc-tag">balanced</span>
                <span class="pc-tag">recommended</span>
              </div>
            </button>
            <button class="preset-card" type="button" onclick="pickPreset('deep')">
              <div class="pc-icon">
                <svg width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/></svg>
              </div>
              <div class="pc-title">Deep Pentest</div>
              <div class="pc-desc">Maximum coverage. Aggressive checks, exploit chaining, deep crawl.</div>
              <div class="pc-tags">
                <span class="pc-tag">aggressive</span>
                <span class="pc-tag">chain</span>
                <span class="pc-tag">js-mining</span>
              </div>
            </button>
            <button class="preset-card" type="button" onclick="pickPreset('auth')">
              <div class="pc-icon">
                <svg width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
              </div>
              <div class="pc-title">Authenticated App</div>
              <div class="pc-desc">Scan behind a login. Walks you through credentials and session setup.</div>
              <div class="pc-tags">
                <span class="pc-tag">login</span>
                <span class="pc-tag">session</span>
              </div>
            </button>
          </div>
        </div>

        <!-- Scan form (after preset chosen) -->
        <div id="scan-form" style="display:none">

          <div class="preset-bar">
            <div class="preset-bar-info">
              <span class="preset-bar-label">Preset</span>
              <span class="preset-bar-name" id="preset-name">Standard Audit</span>
            </div>
            <button type="button" class="link" onclick="changePreset()">change preset</button>
          </div>

          <div class="card" id="form-card">
            <div class="fg" style="margin:0">
              <label class="fg-label" for="target">Target URL <span style="color:var(--c-crit)">*</span></label>
              <div class="input-icon-wrap">
                <svg width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>
                <input type="url" id="target" placeholder="https://example.com" autocomplete="off" spellcheck="false">
              </div>
            </div>
          </div>

          <button type="button" class="adv-toggle" onclick="toggleAdvanced()">
            <svg id="adv-toggle-icon" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24"><polyline points="6 9 12 15 18 9"/></svg>
            <span>Customize advanced options</span>
          </button>

          <div id="advanced-options" style="display:none">

            <div class="card">
              <div class="card-head"><div class="card-title">Profile &amp; Limits</div></div>
              <div class="grid3 fg">
                <div>
                  <label class="fg-label" for="profile">Scan Profile</label>
                  <select id="profile">
                    <option value="normal">Normal — balanced default</option>
                    <option value="stealth">Stealth — passive only</option>
                    <option value="polite">Polite — conservative active</option>
                    <option value="aggressive">Aggressive — all checks</option>
                  </select>
                </div>
                <div>
                  <label class="fg-label" for="threads">Threads</label>
                  <input type="number" id="threads" placeholder="profile default" min="1" max="500">
                </div>
                <div>
                  <label class="fg-label" for="timeout">Timeout (s)</label>
                  <input type="number" id="timeout" placeholder="profile default" min="5" max="3600">
                </div>
              </div>
            </div>

        <div class="card sec" id="sec-perf">
          <div class="sec-head" onclick="togSec('sec-perf')">
            <div class="card-title">Performance &amp; Limits</div>
            <span class="sec-summary" id="sum-perf"></span>
            <svg class="sec-arrow" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24"><polyline points="6 9 12 15 18 9"/></svg>
          </div>
          <div class="sec-body">
            <div class="grid3 fg">
              <div>
                <label class="fg-label" for="rps">Rate (rps)</label>
                <input type="number" id="rps" placeholder="profile default" step="0.1" min="0">
                <span class="fg-hint">Global request rate cap. 0 disables.</span>
              </div>
              <div>
                <label class="fg-label" for="max-requests">Max Requests</label>
                <input type="number" id="max-requests" placeholder="profile default" min="0">
                <span class="fg-hint">Hard request budget. 0 disables.</span>
              </div>
              <div>
                <label class="fg-label" for="retries">Retries</label>
                <input type="number" id="retries" placeholder="2" min="0" max="10">
                <span class="fg-hint">Per transient (5xx/429/timeout) failure.</span>
              </div>
            </div>
            <div class="fg">
              <label class="fg-label" for="crawl-level">Crawl Depth</label>
              <select id="crawl-level">
                <option value="0">Profile default</option>
                <option value="1">Shallow — depth 1, 10 pages</option>
                <option value="2">Standard — depth 2, 40 pages</option>
                <option value="3">Deep — depth 4, 200 pages</option>
                <option value="4">Full — exhaustive same-host crawl</option>
              </select>
            </div>
          </div>
        </div>

        <div class="card sec" id="sec-det">
          <div class="sec-head" onclick="togSec('sec-det')">
            <div class="card-title">Detection Extensions</div>
            <span class="sec-summary" id="sum-det"></span>
            <svg class="sec-arrow" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24"><polyline points="6 9 12 15 18 9"/></svg>
          </div>
          <div class="sec-body">
            <div class="fg tog-grid">
              <div class="toggle-row">
                <label class="toggle" for="chain"><input type="checkbox" id="chain"><div class="toggle-track"></div><div class="toggle-thumb"></div></label>
                <label class="toggle-label" for="chain">Attack chaining<small>+30% budget; SSRF/redirect/traversal feedback</small></label>
              </div>
              <div class="toggle-row">
                <label class="toggle" for="headless"><input type="checkbox" id="headless"><div class="toggle-track"></div><div class="toggle-thumb"></div></label>
                <label class="toggle-label" for="headless">Headless XSS verification<small>chromedp confirms reflected XSS</small></label>
              </div>
              <div class="toggle-row">
                <label class="toggle" for="js-mining"><input type="checkbox" id="js-mining"><div class="toggle-track"></div><div class="toggle-thumb"></div></label>
                <label class="toggle-label" for="js-mining">JS mining<small>extract endpoints + params from JS</small></label>
              </div>
              <div class="toggle-row">
                <label class="toggle" for="no-ss"><input type="checkbox" id="no-ss"><div class="toggle-track"></div><div class="toggle-thumb"></div></label>
                <label class="toggle-label" for="no-ss">Skip Searchsploit<small>disable local CVE enrichment</small></label>
              </div>
            </div>
            <div class="grid2 fg">
              <div>
                <label class="fg-label" for="mutate">Parameter Mutation</label>
                <select id="mutate">
                  <option value="">Off</option>
                  <option value="low">Low</option>
                  <option value="normal">Normal</option>
                  <option value="high">High</option>
                </select>
                <span class="fg-hint">Generates URL variants for broader coverage.</span>
              </div>
              <div>
                <label class="fg-label" for="email">Email Harvest</label>
                <select id="email">
                  <option value="">Profile default</option>
                  <option value="on">Force enable</option>
                  <option value="off">Force disable</option>
                </select>
                <span class="fg-hint">Regex-scrape from already-fetched HTML / JS.</span>
              </div>
            </div>
            <div class="fg">
              <label class="fg-label" for="templates-select">Templates Path <span class="fg-hint" style="display:inline">— file/dir/glob</span></label>
              <select id="templates-select" onchange="onFileSelectChange('templates-select','templates')">
                <option value="">None (built-in checks only)</option>
                <option value="__custom__">Custom path…</option>
              </select>
              <input type="text" id="templates" placeholder="/path/to/templates,/another/dir/*.yaml" spellcheck="false" style="display:none;margin-top:8px">
            </div>
            <div class="fg">
              <label class="fg-label" for="wordlist-select">Discovery Wordlist <span class="fg-hint" style="display:inline">— D-001 path corpus</span></label>
              <select id="wordlist-select" onchange="onFileSelectChange('wordlist-select','wordlist')">
                <option value="">Built-in default</option>
                <option value="__custom__">Custom path…</option>
              </select>
              <input type="text" id="wordlist" placeholder="/path/to/wordlist.txt" spellcheck="false" style="display:none;margin-top:8px">
            </div>
          </div>
        </div>

        <div class="card sec" id="sec-oob">
          <div class="sec-head" onclick="togSec('sec-oob')">
            <div class="card-title">Out-of-Band Detection</div>
            <span class="sec-summary" id="sum-oob"></span>
            <svg class="sec-arrow" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24"><polyline points="6 9 12 15 18 9"/></svg>
          </div>
          <div class="sec-body">
            <div class="toggle-row fg">
              <label class="toggle" for="oob"><input type="checkbox" id="oob"><div class="toggle-track"></div><div class="toggle-thumb"></div></label>
              <label class="toggle-label" for="oob">Enable OOB callback injection<small>requires an OOB provider — see docs</small></label>
            </div>
            <div class="grid2 fg">
              <div>
                <label class="fg-label" for="oob-domain">OOB Domain</label>
                <input type="text" id="oob-domain" placeholder="oob.example.net" spellcheck="false">
              </div>
              <div>
                <label class="fg-label" for="oob-grace">Grace Window</label>
                <input type="text" id="oob-grace" placeholder="10s" spellcheck="false">
                <span class="fg-hint">Wait for late callbacks (e.g. 10s, 30s, 2m).</span>
              </div>
            </div>
          </div>
        </div>

        <div class="card sec" id="sec-auth">
          <div class="sec-head" onclick="togSec('sec-auth')">
            <div class="card-title">Authentication</div>
            <span class="sec-summary" id="sum-auth"></span>
            <svg class="sec-arrow" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24"><polyline points="6 9 12 15 18 9"/></svg>
          </div>
          <div class="sec-body">
            <div class="grid2 fg">
              <div>
                <label class="fg-label" for="bearer-token">Bearer Token</label>
                <input type="text" id="bearer-token" placeholder="eyJhbGciOiJIUzI1NiJ9..." spellcheck="false" autocomplete="off">
              </div>
              <div>
                <label class="fg-label" for="auth-profile-select">Auth Profile</label>
                <select id="auth-profile-select" onchange="onFileSelectChange('auth-profile-select','auth-profile')">
                  <option value="">None</option>
                  <option value="api">api (built-in)</option>
                  <option value="browser-session">browser-session (built-in)</option>
                  <option value="__custom__">Custom path…</option>
                </select>
                <input type="text" id="auth-profile" placeholder="/path/to/profile.yaml" spellcheck="false" style="display:none;margin-top:8px">
              </div>
            </div>
            <div class="fg">
              <label class="fg-label" for="cookie">Cookie Header</label>
              <input type="text" id="cookie" placeholder="session=abc; token=xyz" spellcheck="false" autocomplete="off">
            </div>
            <div class="toggle-row fg">
              <label class="toggle" for="auth-required"><input type="checkbox" id="auth-required"><div class="toggle-track"></div><div class="toggle-thumb"></div></label>
              <label class="toggle-label" for="auth-required">Auth Required<small>fail-fast if no auth header/cookie configured</small></label>
            </div>
            <div class="fg">
              <label class="fg-label">Custom Headers</label>
              <div class="hdr-builder">
                <div class="hdr-row">
                  <select id="hdr-type" onchange="onHdrTypeChange()">
                    <option value="Cookie">Cookie</option>
                    <option value="Authorization: Bearer">Authorization — Bearer</option>
                    <option value="Authorization: Basic">Authorization — Basic</option>
                    <option value="X-API-Key">X-API-Key</option>
                    <option value="X-Forwarded-For">X-Forwarded-For</option>
                    <option value="User-Agent">User-Agent</option>
                    <option value="Referer">Referer</option>
                    <option value="__custom__">Custom&hellip;</option>
                  </select>
                  <input type="text" id="hdr-name" placeholder="Header name" style="display:none" spellcheck="false">
                  <input type="text" id="hdr-val" placeholder="Value" spellcheck="false" autocomplete="off" onkeydown="if(event.key==='Enter')addHeader()">
                  <button class="btn-hdr-add" onclick="addHeader()" type="button">+ Add</button>
                </div>
                <div class="hdr-chips" id="hdr-chips"></div>
              </div>
            </div>
            <div class="fg">
              <label class="fg-label" for="auth-headers">High-precedence Auth Headers <span class="fg-hint" style="display:inline">— one per line, "Key: Value"</span></label>
              <textarea id="auth-headers" placeholder="X-Custom-Auth: token123" spellcheck="false"></textarea>
            </div>
          </div>
        </div>

        <div class="card sec" id="sec-login">
          <div class="sec-head" onclick="togSec('sec-login')">
            <div class="card-title">Login (Auto-Auth)</div>
            <span class="sec-summary" id="sum-login"></span>
            <svg class="sec-arrow" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24"><polyline points="6 9 12 15 18 9"/></svg>
          </div>
          <div class="sec-body">
            <div class="fg">
              <label class="fg-label" for="login-url">Login URL</label>
              <input type="url" id="login-url" placeholder="https://example.com/login" spellcheck="false" autocomplete="off">
            </div>
            <div class="grid2 fg">
              <div>
                <label class="fg-label" for="login-user">Username</label>
                <input type="text" id="login-user" placeholder="user@example.com" spellcheck="false" autocomplete="off">
              </div>
              <div>
                <label class="fg-label" for="login-pass">Password</label>
                <input type="password" id="login-pass" placeholder="••••••••" autocomplete="off">
              </div>
            </div>
            <div class="grid2 fg">
              <div>
                <label class="fg-label" for="login-user-field">User Field</label>
                <input type="text" id="login-user-field" placeholder="username" spellcheck="false">
              </div>
              <div>
                <label class="fg-label" for="login-pass-field">Pass Field</label>
                <input type="text" id="login-pass-field" placeholder="password" spellcheck="false">
              </div>
            </div>
            <div class="fg">
              <label class="fg-label" for="login-data">Raw Form Body <span class="fg-hint" style="display:inline">— supports {{user}} {{pass}}</span></label>
              <textarea id="login-data" placeholder="email={{user}}&pw={{pass}}" spellcheck="false"></textarea>
            </div>
            <div class="fg">
              <label class="fg-label" for="login-json">Raw JSON Body <span class="fg-hint" style="display:inline">— mutually exclusive with form body</span></label>
              <textarea id="login-json" placeholder='{"email":"{{user}}","password":"{{pass}}"}' spellcheck="false"></textarea>
            </div>
            <div class="grid3 fg">
              <div>
                <label class="fg-label" for="login-csrf">CSRF Auto-Detect</label>
                <select id="login-csrf">
                  <option value="">Default (on)</option>
                  <option value="on">Enabled</option>
                  <option value="off">Disabled</option>
                </select>
              </div>
              <div>
                <label class="fg-label" for="login-csrf-field">CSRF Field Name</label>
                <input type="text" id="login-csrf-field" placeholder="authenticity_token" spellcheck="false">
              </div>
              <div>
                <label class="fg-label" for="relogin-every">Relogin Every (req)</label>
                <input type="number" id="relogin-every" placeholder="0 = reactive" min="0">
              </div>
            </div>
          </div>
        </div>

        <div class="card sec" id="sec-net">
          <div class="sec-head" onclick="togSec('sec-net')">
            <div class="card-title">Network</div>
            <span class="sec-summary" id="sum-net"></span>
            <svg class="sec-arrow" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24"><polyline points="6 9 12 15 18 9"/></svg>
          </div>
          <div class="sec-body">
            <div class="grid2 fg">
              <div>
                <label class="fg-label" for="user-agent">User-Agent</label>
                <input type="text" id="user-agent" placeholder="Tachyon/1.0 (default)" spellcheck="false">
              </div>
              <div>
                <label class="fg-label" for="proxy">Proxy</label>
                <input type="text" id="proxy" placeholder="http://127.0.0.1:8080" spellcheck="false">
              </div>
            </div>
            <div class="grid2 fg">
              <div>
                <label class="fg-label" for="vhost">Virtual Host</label>
                <input type="text" id="vhost" placeholder="override Host header" spellcheck="false">
              </div>
              <div>
                <label class="fg-label" for="scope-select">Scope File</label>
                <select id="scope-select" onchange="onFileSelectChange('scope-select','scope')">
                  <option value="">None</option>
                  <option value="__custom__">Custom path…</option>
                </select>
                <input type="text" id="scope" placeholder="/path/to/scope.yaml" spellcheck="false" style="display:none;margin-top:8px">
              </div>
            </div>
            <div class="fg tog-grid">
              <div class="toggle-row">
                <label class="toggle" for="follow-redirects"><input type="checkbox" id="follow-redirects"><div class="toggle-track"></div><div class="toggle-thumb"></div></label>
                <label class="toggle-label" for="follow-redirects">Follow redirects</label>
              </div>
              <div class="toggle-row">
                <label class="toggle" for="no-cookies"><input type="checkbox" id="no-cookies"><div class="toggle-track"></div><div class="toggle-thumb"></div></label>
                <label class="toggle-label" for="no-cookies">Disable cookie jar</label>
              </div>
              <div class="toggle-row">
                <label class="toggle" for="force-ssl"><input type="checkbox" id="force-ssl"><div class="toggle-track"></div><div class="toggle-thumb"></div></label>
                <label class="toggle-label" for="force-ssl">Force SSL</label>
              </div>
              <div class="toggle-row">
                <label class="toggle" for="no-ssl"><input type="checkbox" id="no-ssl"><div class="toggle-track"></div><div class="toggle-thumb"></div></label>
                <label class="toggle-label" for="no-ssl">Disable SSL</label>
              </div>
              <div class="toggle-row">
                <label class="toggle" for="ipv4-only"><input type="checkbox" id="ipv4-only"><div class="toggle-track"></div><div class="toggle-thumb"></div></label>
                <label class="toggle-label" for="ipv4-only">IPv4 only</label>
              </div>
              <div class="toggle-row">
                <label class="toggle" for="ipv6-only"><input type="checkbox" id="ipv6-only"><div class="toggle-track"></div><div class="toggle-thumb"></div></label>
                <label class="toggle-label" for="ipv6-only">IPv6 only</label>
              </div>
              <div class="toggle-row">
                <label class="toggle" for="verbose"><input type="checkbox" id="verbose"><div class="toggle-track"></div><div class="toggle-thumb"></div></label>
                <label class="toggle-label" for="verbose">Verbose logging</label>
              </div>
            </div>
          </div>
        </div>

          </div><!-- /advanced-options -->

          <button class="btn-scan" id="scan-btn" onclick="startScan()">
            <svg width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24"><polygon points="5 3 19 12 5 21 5 3"/></svg>
            Start Scan
          </button>

          <div class="card prog-card" id="prog-card" style="display:none;margin-top:16px">
            <div class="prog-top">
              <div class="prog-status">
                <div class="pulse-ring" id="pulse-ring"></div>
                <span class="prog-txt" id="prog-label">Initializing&hellip;</span>
              </div>
              <div style="display:flex;align-items:center;gap:12px">
                <span class="prog-elapsed" id="elapsed">0s</span>
                <button class="btn-cancel" onclick="cancelScan()">Cancel</button>
              </div>
            </div>
            <div class="phases" id="phase-bars">
              <div class="phase" id="ph0"></div>
              <div class="phase" id="ph1"></div>
              <div class="phase" id="ph2"></div>
              <div class="phase" id="ph3"></div>
            </div>
            <div class="phase-labels">
              <div class="phase-lbl" id="pl0">Recon</div>
              <div class="phase-lbl" id="pl1">Discovery</div>
              <div class="phase-lbl" id="pl2">Exploits</div>
              <div class="phase-lbl" id="pl3">Enrichment</div>
            </div>
            <div class="prog-bar-wrap"><div class="prog-bar" id="prog-bar"></div></div>
          </div>

        </div><!-- /scan-form -->
      </section>

      <!-- ═══ HISTORY ═══ -->
      <section class="view" id="view-history" style="display:none">
        <div class="card">
          <div class="card-head">
            <div class="card-title">All Scans</div>
            <input class="search-input" id="hist-filter" type="search" placeholder="Filter by target or status…" oninput="renderHistory()">
          </div>
          <div id="history-list"></div>
        </div>
      </section>

      <!-- ═══ DETAIL ═══ -->
      <section class="view" id="view-detail" style="display:none">
        <button class="detail-back" onclick="showView('dashboard')">
          <svg width="13" height="13" fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24"><polyline points="15 18 9 12 15 6"/></svg>
          Back
        </button>
        <div class="card">
          <div class="card-head">
            <div class="card-title">Scan Result</div>
            <button class="btn-dl" onclick="downloadJSON()">
              <svg width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
              JSON Report
            </button>
          </div>
          <div class="summary" id="meta-strip"></div>
          <div class="sev-bar-row" id="sev-bar"></div>
          <div class="findings" id="findings"></div>
        </div>
      </section>

    </main>
  </div>
</div>

<script>
var jobId=null,pollT=null,elapsedT=null,t0=null,lastRes=null,curPhase=0;
var headersList=[];
var allJobs=[];
var dashTimer=null;
var currentView='dashboard';

function $(id){return document.getElementById(id);}
function val(id){var e=$(id);return e?String(e.value||'').trim():'';}
function intv(id){var v=parseInt(val(id),10);return isNaN(v)?0:v;}
function floatv(id){var v=parseFloat(val(id));return isNaN(v)?0:v;}
function chk(id){var e=$(id);return !!(e&&e.checked);}
function esc(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');}

var TOKEN=(function(){try{return new URLSearchParams(location.search).get('token')||'';}catch(e){return '';}})();
if(TOKEN){
  var nt=$('nav-token');if(nt){nt.style.display='inline-flex';}
  var sr=$('sb-token-row');if(sr)sr.style.display='flex';
}

function apiHeaders(extra){
  var h={};
  if(TOKEN)h['X-Tachyon-Token']=TOKEN;
  if(extra)for(var k in extra)h[k]=extra[k];
  return h;
}

/* ─── View routing ─── */
function showView(name){
  currentView=name;
  ['dashboard','scan','history','detail'].forEach(function(v){
    var el=$('view-'+v);if(el)el.style.display=(v===name?'block':'none');
  });
  var titles={
    dashboard:['Dashboard','Live overview of recent scans and findings'],
    scan:['New Scan','Configure and launch a vulnerability assessment'],
    history:['Scan History','All scans on this server'],
    detail:['Scan Result','Detailed findings and evidence']
  };
  var t=titles[name]||titles.dashboard;
  $('view-title').textContent=t[0];
  $('view-sub').textContent=t[1];
  document.querySelectorAll('.sb-link').forEach(function(a){
    a.classList.toggle('active',a.getAttribute('data-view')===name);
  });
  if(name==='dashboard'){loadDashboard();startDashTimer();}else{stopDashTimer();}
  if(name==='history'){loadHistory();}
  if(name==='scan'&&!pollT){resetScanView();}
  if(window.innerWidth<=880){closeSidebar();}
  window.scrollTo({top:0,behavior:'smooth'});
}

/* ─── Preset picker ─── */
var PRESETS={
  quick:    {name:'Quick Scan',         profile:'stealth',    sets:{},                                              opens:[]},
  standard: {name:'Standard Audit',     profile:'normal',     sets:{},                                              opens:[]},
  deep:     {name:'Deep Pentest',       profile:'aggressive', sets:{chain:true,'js-mining':true,'crawl-level':'3'}, opens:['sec-det']},
  auth:     {name:'Authenticated App',  profile:'normal',     sets:{'auth-required':true},                          opens:['sec-auth','sec-login']}
};

function pickPreset(key){
  var p=PRESETS[key];
  if(!p)return;
  resetFormFields();
  var prof=$('profile');if(prof)prof.value=p.profile;
  Object.keys(p.sets).forEach(function(k){
    var el=$(k);if(!el)return;
    var v=p.sets[k];
    if(typeof v==='boolean')el.checked=v; else el.value=v;
  });
  $('preset-picker').style.display='none';
  $('scan-form').style.display='block';
  $('preset-name').textContent=p.name;
  if(p.opens.length){
    $('advanced-options').style.display='block';
    $('adv-toggle-icon').classList.add('open');
    p.opens.forEach(function(s){var el=$(s);if(el)el.classList.add('open');});
  }
  updateSummaries();
  setTimeout(function(){var t=$('target');if(t)t.focus();},60);
}

function changePreset(){
  $('preset-picker').style.display='block';
  $('scan-form').style.display='none';
  $('advanced-options').style.display='none';
  $('adv-toggle-icon').classList.remove('open');
}

function toggleAdvanced(){
  var ao=$('advanced-options'),ic=$('adv-toggle-icon');
  var open=ao.style.display!=='none';
  ao.style.display=open?'none':'block';
  ic.classList.toggle('open',!open);
}

function resetScanView(){
  // Don't disturb a running scan's progress card
  if($('prog-card').style.display==='block')return;
  $('preset-picker').style.display='block';
  $('scan-form').style.display='none';
  $('advanced-options').style.display='none';
  $('adv-toggle-icon').classList.remove('open');
}

function resetFormFields(){
  // Clear any stale state from a previous preset selection
  ['threads','timeout','rps','max-requests','retries','crawl-level',
   'mutate','email','templates','templates-select','wordlist','wordlist-select',
   'oob-domain','oob-grace',
   'bearer-token','cookie','auth-profile','auth-profile-select','auth-headers',
   'login-url','login-user','login-pass','login-user-field','login-pass-field',
   'login-data','login-json','login-csrf','login-csrf-field','relogin-every',
   'user-agent','proxy','vhost','scope','scope-select'].forEach(function(id){
     var el=$(id);if(el&&el.tagName==='SELECT')el.selectedIndex=0;
     else if(el)el.value='';
   });
  ['chain','headless','js-mining','no-ss','oob','auth-required',
   'follow-redirects','no-cookies','force-ssl','no-ssl','ipv4-only','ipv6-only','verbose']
    .forEach(function(id){var el=$(id);if(el)el.checked=false;});
  document.querySelectorAll('.sec.open').forEach(function(s){s.classList.remove('open');});
  headersList=[];renderChips();
  ['wordlist','templates','scope','auth-profile'].forEach(function(id){
    var el=$(id);if(el)el.style.display='none';
  });
}

function refreshCurrent(){
  if(currentView==='dashboard')loadDashboard();
  else if(currentView==='history')loadHistory();
  else if(currentView==='detail'&&jobId)openDetail(jobId);
}

function toggleSidebar(){
  var sb=$('sidebar'),ov=$('sb-overlay');
  if(sb.classList.toggle('open')){ov.classList.add('show');}else{ov.classList.remove('show');}
}
function closeSidebar(){$('sidebar').classList.remove('open');$('sb-overlay').classList.remove('show');}

/* ─── Dashboard ─── */
function startDashTimer(){stopDashTimer();dashTimer=setInterval(loadDashboard,5000);}
function stopDashTimer(){if(dashTimer){clearInterval(dashTimer);dashTimer=null;}}

function loadDashboard(){
  fetch('/api/scans',{headers:apiHeaders()})
    .then(function(r){return r.ok?r.json():[];})
    .then(function(jobs){
      allJobs=Array.isArray(jobs)?jobs:[];
      renderDashboard();
    }).catch(function(){});
}

function loadHistory(){
  fetch('/api/scans',{headers:apiHeaders()})
    .then(function(r){return r.ok?r.json():[];})
    .then(function(jobs){
      allJobs=Array.isArray(jobs)?jobs:[];
      renderHistory();
    }).catch(function(){});
}

function renderDashboard(){
  var jobs=allJobs;
  var total=jobs.length;
  var running=jobs.filter(function(j){return j.status==='running';}).length;
  var totalFindings=0,critHigh=0;
  var sevTotals={CRITICAL:0,HIGH:0,MEDIUM:0,LOW:0,INFO:0};
  jobs.forEach(function(j){
    var sc=j.severity_counts||{};
    Object.keys(sc).forEach(function(k){
      var u=k.toUpperCase();
      if(sevTotals[u]!=null){sevTotals[u]+=sc[k];totalFindings+=sc[k];}
    });
    critHigh+=(sc.CRITICAL||0)+(sc.HIGH||0);
  });

  $('kpi-total').textContent=total;
  $('kpi-total-sub').textContent=total?(running+' active · '+(total-running)+' completed'):'No scans yet';
  $('kpi-running').textContent=running;
  $('kpi-crit').textContent=critHigh;
  $('kpi-findings').textContent=totalFindings;
  $('hist-count').textContent=total;

  var recent=jobs.slice(0,6);
  if(!recent.length){
    $('recent-scans').innerHTML=emptyState('No scans yet','Click <strong>New Scan</strong> in the sidebar to start your first assessment.');
  }else{
    $('recent-scans').innerHTML=recent.map(scanRow).join('');
  }

  var maxV=Math.max(1,Object.keys(sevTotals).reduce(function(m,k){return Math.max(m,sevTotals[k]);},0));
  $('sev-dist').innerHTML='<div class="sev-list">'+['CRITICAL','HIGH','MEDIUM','LOW','INFO'].map(function(s){
    var v=sevTotals[s];
    var pct=Math.round((v/maxV)*100);
    return '<div class="sev-row-item '+s.toLowerCase()+'">'+
      '<div class="sev-name"><div class="dot"></div>'+s+'</div>'+
      '<div class="sev-bar"><div style="width:'+pct+'%"></div></div>'+
      '<div class="sev-num">'+v+'</div>'+
    '</div>';
  }).join('')+'</div>';
}

function renderHistory(){
  var q=val('hist-filter').toLowerCase();
  var jobs=allJobs.filter(function(j){
    if(!q)return true;
    return (j.target||'').toLowerCase().indexOf(q)>=0||(j.status||'').toLowerCase().indexOf(q)>=0||(j.profile||'').toLowerCase().indexOf(q)>=0;
  });
  if(!jobs.length){
    $('history-list').innerHTML=emptyState(allJobs.length?'No matching scans':'No scans yet',allJobs.length?'Try a different filter.':'Start a new scan from the sidebar.');
    return;
  }
  $('history-list').innerHTML=jobs.map(scanRow).join('');
}

function scanRow(j){
  var sev=j.severity_counts||{};
  var fcount=j.finding_count||Object.keys(sev).reduce(function(s,k){return s+sev[k];},0);
  var when=relTime(j.started_at);
  var tgt=j.target||'-';
  return '<div class="scan-row" onclick="openDetail(\''+esc(j.id)+'\')">'+
    '<div class="target" title="'+esc(tgt)+'">'+esc(tgt)+'</div>'+
    '<div class="meta">'+esc(j.profile||'normal')+'</div>'+
    '<div class="meta">'+esc(when)+'</div>'+
    '<div class="findings-cell">'+sevMiniBar(sev)+'<span class="findings-num'+(fcount?'':' zero')+'">'+fcount+'</span></div>'+
    '<div>'+statusPill(j.status)+'</div>'+
  '</div>';
}

function sevMiniBar(sev){
  var keys=['CRITICAL','HIGH','MEDIUM','LOW','INFO'];
  var clss=['sb-crit','sb-high','sb-med','sb-low','sb-info'];
  var total=0;keys.forEach(function(k){total+=sev[k]||0;});
  if(!total)return '<span class="sev-mini-bar" title="no findings"></span>';
  var html='<span class="sev-mini-bar" title="'+keys.map(function(k){return k+':'+(sev[k]||0);}).join(' · ')+'">';
  keys.forEach(function(k,i){
    var v=sev[k]||0;if(!v)return;
    html+='<div class="'+clss[i]+'" style="width:'+((v/total)*100).toFixed(1)+'%"></div>';
  });
  html+='</span>';
  return html;
}

/* Vulnerability ID → short category label, used in finding pills */
var VULN_LABELS={
  'B-001':'BACKUP','C-001':'CRAWL','C-002':'CMDI','C-003':'EMAIL','C-004':'JS-MINE',
  'CR-001':'CORS','D-001':'DISCOVERY','E-001':'CVE','G-001':'GIT','H-001':'HEADERS',
  'I-001':'SSTI','J-001':'JWT','K-001':'COOKIE','M-001':'METHOD','OOB-001':'OOB',
  'R-001':'REDIRECT','S-001':'SQLI','S-002':'BSQLI','S-003':'SSRF','SS-001':'SSRF-META',
  'T-001':'TRAVERSAL','W-001':'WAF','X-001':'XSS','X-010':'XSS',
  'CH-001':'CHAIN','CH-002':'CHAIN','CH-003':'CHAIN','CH-004':'CHAIN','CH-005':'CHAIN','CH-006':'CHAIN'
};
function vulnLabel(id){
  if(!id)return '';
  if(VULN_LABELS[id])return VULN_LABELS[id];
  if(/^CH-/.test(id))return 'CHAIN';
  if(/^CVE-/i.test(id))return 'CVE';
  return '';
}

function statusPill(s){
  s=(s||'unknown').toLowerCase();
  return '<span class="status-pill '+s+'"><span class="dot"></span>'+s+'</span>';
}

function emptyState(title,html){
  return '<div class="empty-state"><svg width="36" height="36" fill="none" stroke="currentColor" stroke-width="1.5" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg><div class="es-title">'+esc(title)+'</div><div>'+html+'</div></div>';
}

function relTime(iso){
  if(!iso)return '-';
  var t=new Date(iso).getTime();if(isNaN(t))return '-';
  var d=Date.now()-t;
  if(d<10000)return 'just now';
  if(d<60000)return Math.floor(d/1000)+'s ago';
  if(d<3600000)return Math.floor(d/60000)+'m ago';
  if(d<86400000)return Math.floor(d/3600000)+'h ago';
  return Math.floor(d/86400000)+'d ago';
}

/* ─── Detail view ─── */
function openDetail(id){
  jobId=id;
  showView('detail');
  $('meta-strip').innerHTML='';
  $('sev-bar').innerHTML='';
  $('findings').innerHTML='<div class="empty"><svg width="32" height="32" fill="none" stroke="currentColor" stroke-width="1.5" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/></svg><div>Loading scan…</div></div>';
  fetch('/api/scan/'+encodeURIComponent(id),{headers:apiHeaders()})
    .then(function(r){return r.ok?r.json():null;})
    .then(function(d){
      if(!d){showErr('Scan not found.');return;}
      lastRes=d.results||null;
      if(d.status==='error'){
        renderDetailMeta(d);
        showErr(d.error||'Scan failed');
      }else if(d.status==='running'){
        renderDetailMeta(d);
        $('findings').innerHTML='<div class="empty"><svg width="32" height="32" fill="none" stroke="currentColor" stroke-width="1.5" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg><div>Scan still running. <button class="link" onclick="openDetail(\''+esc(id)+'\')">Refresh</button></div></div>';
      }else if(lastRes){
        renderResults(lastRes,d);
      }else{
        renderDetailMeta(d);
        $('findings').innerHTML='<div class="empty"><div>No results captured for this scan.</div></div>';
      }
    });
}

function renderDetailMeta(d){
  var cfg=d.config||{};
  var dur=d.ended_at&&d.started_at?Math.round((new Date(d.ended_at)-new Date(d.started_at))/1000)+'s':'-';
  $('meta-strip').innerHTML=
    sumCard('Target',cfg.target||'-')+
    sumCard('Profile',cfg.profile||'normal')+
    sumCard('Status',d.status||'-')+
    sumCard('Duration',dur);
  $('sev-bar').innerHTML='';
}

/* ─── Form / scan ─── */
function togSec(id){
  var el=$(id);
  if(!el)return;
  el.classList.toggle('open');
}

function onHdrTypeChange(){
  var t=$('hdr-type').value;
  var ni=$('hdr-name'),vi=$('hdr-val');
  ni.style.display=(t==='__custom__')?'block':'none';
  if(t==='Cookie')vi.placeholder='session=abc123; token=xyz';
  else if(t==='Authorization: Bearer')vi.placeholder='eyJhbGciOiJIUzI1NiJ9...';
  else if(t==='Authorization: Basic')vi.placeholder='dXNlcjpwYXNz (base64)';
  else if(t==='X-API-Key')vi.placeholder='your-api-key';
  else if(t==='X-Forwarded-For')vi.placeholder='127.0.0.1';
  else if(t==='User-Agent')vi.placeholder='Mozilla/5.0 ...';
  else if(t==='Referer')vi.placeholder='https://example.com/page';
  else vi.placeholder='Value';
  if(t==='__custom__')ni.focus();else vi.focus();
}

function addHeader(){
  var t=$('hdr-type').value;
  var v=val('hdr-val');
  if(!v)return;
  var key;
  if(t==='__custom__'){
    var name=val('hdr-name');
    if(!name)return;
    key=name;
  }else{
    key=t;
  }
  headersList.push({key:key,val:v});
  $('hdr-val').value='';$('hdr-name').value='';
  renderChips();updateSummaries();
}
function removeHeader(i){headersList.splice(i,1);renderChips();updateSummaries();}
function renderChips(){
  var c=$('hdr-chips');
  if(!headersList.length){c.innerHTML='';return;}
  c.innerHTML=headersList.map(function(h,i){
    return '<div class="hdr-chip">'+
      '<span class="hdr-chip-key">'+esc(h.key)+':</span>'+
      '<span class="hdr-chip-val" title="'+esc(h.val)+'">'+esc(h.val)+'</span>'+
      '<button class="hdr-chip-rm" onclick="removeHeader('+i+')" title="Remove">&times;</button>'+
    '</div>';
  }).join('');
}
function buildHeadersString(){return headersList.map(function(h){return h.key+': '+h.val;}).join('\n');}

function updateSummaries(){
  var perf=[];
  if(intv('threads')>0)perf.push(intv('threads')+' threads');
  if(floatv('rps')>0)perf.push(floatv('rps')+' rps');
  if(intv('max-requests')>0)perf.push(intv('max-requests')+' req cap');
  if(intv('crawl-level')>0)perf.push('crawl L'+intv('crawl-level'));
  setSum('sum-perf',perf.join(' · '));

  var det=[];
  if(chk('chain'))det.push('chain');
  if(chk('headless'))det.push('headless');
  if(chk('js-mining'))det.push('js-mine');
  if(val('mutate'))det.push('mutate:'+val('mutate'));
  if(val('email'))det.push('email:'+val('email'));
  if(chk('no-ss'))det.push('no-ss');
  if(val('templates'))det.push('templates');
  if(val('wordlist'))det.push('wordlist');
  setSum('sum-det',det.join(' · '));

  var oob=[];
  if(chk('oob'))oob.push('on');
  if(val('oob-domain'))oob.push(val('oob-domain'));
  setSum('sum-oob',oob.join(' · '));

  var auth=[];
  if(val('bearer-token'))auth.push('bearer');
  if(val('cookie'))auth.push('cookie');
  if(val('auth-profile'))auth.push('profile:'+val('auth-profile'));
  if(val('auth-headers'))auth.push('auth-headers');
  if(headersList.length)auth.push(headersList.length+' header(s)');
  if(chk('auth-required'))auth.push('required');
  setSum('sum-auth',auth.join(' · '));

  var login=[];
  if(val('login-url'))login.push('url');
  if(val('login-user'))login.push('user');
  if(val('login-data'))login.push('form');
  if(val('login-json'))login.push('json');
  if(val('login-csrf')==='off')login.push('csrf:off');
  else if(val('login-csrf')==='on')login.push('csrf:on');
  if(intv('relogin-every')>0)login.push('relogin/'+intv('relogin-every'));
  setSum('sum-login',login.join(' · '));

  var net=[];
  if(val('user-agent'))net.push('UA');
  if(val('proxy'))net.push('proxy');
  if(val('vhost'))net.push('vhost');
  if(val('scope'))net.push('scope');
  if(chk('follow-redirects'))net.push('follow');
  if(chk('no-cookies'))net.push('no-cookies');
  if(chk('force-ssl'))net.push('ssl');
  if(chk('no-ssl'))net.push('no-ssl');
  if(chk('ipv4-only'))net.push('ipv4');
  if(chk('ipv6-only'))net.push('ipv6');
  if(chk('verbose'))net.push('verbose');
  setSum('sum-net',net.join(' · '));
}
function setSum(id,txt){var el=$(id);if(!el)return;el.textContent=txt;el.classList.toggle('on',!!txt);}

var PHASES=[
  {bar:'ph0',lbl:'pl0',msg:'Phase 1 — Recon & crawl…',pct:20},
  {bar:'ph1',lbl:'pl1',msg:'Phase 2 — Surface discovery…',pct:42},
  {bar:'ph2',lbl:'pl2',msg:'Phase 3 — Active exploit checks…',pct:68},
  {bar:'ph3',lbl:'pl3',msg:'Phase 4 — Searchsploit / enrichment…',pct:88}
];

function buildRequest(){
  return {
    target:val('target'),profile:val('profile'),
    threads:intv('threads'),timeout:intv('timeout'),
    rps:floatv('rps'),max_requests:intv('max-requests'),retries:intv('retries'),
    crawl_level:intv('crawl-level'),
    no_searchsploit:chk('no-ss'),headless:chk('headless'),chain:chk('chain'),js_mining:chk('js-mining'),
    mutate:val('mutate'),email:val('email'),
    templates:val('templates'),wordlist:val('wordlist'),
    oob:chk('oob'),oob_domain:val('oob-domain'),oob_grace:val('oob-grace'),
    bearer_token:val('bearer-token'),cookie:val('cookie'),
    auth_headers:val('auth-headers'),auth_profile:val('auth-profile'),auth_required:chk('auth-required'),
    login_url:val('login-url'),login_user:val('login-user'),login_pass:val('login-pass'),
    login_user_field:val('login-user-field'),login_pass_field:val('login-pass-field'),
    login_data:val('login-data'),login_json:val('login-json'),
    login_csrf:val('login-csrf'),login_csrf_field:val('login-csrf-field'),
    relogin_every:intv('relogin-every'),
    user_agent:val('user-agent'),proxy:val('proxy'),
    follow_redirects:chk('follow-redirects'),no_cookies:chk('no-cookies'),
    force_ssl:chk('force-ssl'),no_ssl:chk('no-ssl'),
    ipv4_only:chk('ipv4-only'),ipv6_only:chk('ipv6-only'),
    vhost:val('vhost'),scope:val('scope'),verbose:chk('verbose'),
    extra_headers:buildHeadersString()
  };
}

function startScan(){
  var tgt=val('target');
  if(!tgt){$('target').focus();shake('target');return;}
  var req=buildRequest();
  $('scan-btn').disabled=true;
  $('prog-card').style.display='block';
  setPhase(0);
  $('prog-label').textContent='Connecting to target…';
  $('prog-bar').style.width='4%';
  t0=Date.now();curPhase=0;
  elapsedT=setInterval(tickElapsed,1000);
  fetch('/api/scan',{
    method:'POST',
    headers:apiHeaders({'Content-Type':'application/json'}),
    body:JSON.stringify(req)
  })
    .then(function(r){
      if(!r.ok){return r.text().then(function(t){throw new Error((t||'HTTP '+r.status).trim());});}
      return r.json();
    })
    .then(function(d){
      jobId=d.id;
      setPhase(0);
      pollT=setInterval(poll,2200);
    })
    .catch(function(e){alert('Failed to start: '+e.message);resetUI();});
}

function setPhase(n){
  curPhase=n;
  for(var i=0;i<4;i++){
    var b=$('ph'+i),l=$('pl'+i);
    if(i<n){b.className='phase done';l.className='phase-lbl';}
    else if(i===n){b.className='phase active';l.className='phase-lbl active';}
    else{b.className='phase';l.className='phase-lbl';}
  }
  if(PHASES[n]){
    $('prog-label').textContent=PHASES[n].msg;
    $('prog-bar').style.width=PHASES[n].pct+'%';
  }
}

function tickElapsed(){
  if(!t0)return;
  var s=Math.floor((Date.now()-t0)/1000);
  var m=Math.floor(s/60);
  $('elapsed').textContent=m?m+'m '+(s%60)+'s':s+'s';
  if(s>8&&curPhase<1)setPhase(1);
  else if(s>20&&curPhase<2)setPhase(2);
  else if(s>35&&curPhase<3)setPhase(3);
}

function poll(){
  if(!jobId)return;
  fetch('/api/scan/'+jobId,{headers:apiHeaders()})
    .then(function(r){return r.json();})
    .then(function(d){
      if(d.status==='done'){finish(d);}
      else if(d.status==='error'){stop();alert(d.error||'Scan failed');resetUIState();}
      else if(d.status==='cancelled'){stop();$('prog-label').textContent='Scan cancelled.';$('pulse-ring').style.display='none';resetUIState();}
    }).catch(function(){});
}

function finish(d){
  stop();
  for(var i=0;i<4;i++){$('ph'+i).className='phase done';}
  $('prog-bar').style.width='100%';
  $('prog-label').textContent='Scan complete ✔';
  $('pulse-ring').style.display='none';
  lastRes=d.results||null;
  resetUIState();
  setTimeout(function(){
    $('prog-card').style.display='none';
    if(lastRes&&jobId){openDetail(jobId);}
  },800);
}

function stop(){clearInterval(pollT);clearInterval(elapsedT);pollT=null;elapsedT=null;}
function resetUI(){stop();$('scan-btn').disabled=false;$('prog-card').style.display='none';}
function resetUIState(){$('scan-btn').disabled=false;}

function cancelScan(){
  if(!jobId)return;
  fetch('/api/scan/'+jobId+'/cancel',{method:'POST',headers:apiHeaders()});
  stop();
  $('prog-label').textContent='Cancelling…';
}

function downloadJSON(){
  if(!lastRes){alert('No JSON report available.');return;}
  var b=new Blob([JSON.stringify(lastRes,null,2)],{type:'application/json'});
  var a=document.createElement('a');
  a.href=URL.createObjectURL(b);
  a.download='tachyon-report.json';a.click();
}

function showErr(msg){
  $('findings').innerHTML='<div class="err-box"><svg width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg><span>'+esc(msg)+'</span></div>';
}

function shake(id){
  var el=$(id);
  el.style.animation='none';
  el.getBoundingClientRect();
  el.style.animation='shake .35s ease';
  setTimeout(function(){el.style.animation='';},400);
}

var SEV_ORDER=['CRITICAL','HIGH','MEDIUM','LOW','INFO'];
var SEV_RANK={CRITICAL:0,HIGH:1,MEDIUM:2,LOW:3,INFO:4};

function renderResults(r,jobMeta){
  var findings=r.findings||[];
  var tgt=r.scan_target||(jobMeta&&jobMeta.config&&jobMeta.config.target)||'-';
  var dur=r.duration||(jobMeta&&jobMeta.ended_at&&jobMeta.started_at?Math.round((new Date(jobMeta.ended_at)-new Date(jobMeta.started_at))/1000)+'s':'-');

  $('meta-strip').innerHTML=
    sumCard('Target',tgt)+
    sumCard('Scanned',r.run_date?r.run_date.split('T')[0]:(jobMeta&&jobMeta.started_at?jobMeta.started_at.split('T')[0]:'-'))+
    sumCard('Findings',findings.length)+
    sumCard('Duration',dur);

  var counts={};
  findings.forEach(function(f){var s=(f.Severity||'INFO').toUpperCase();counts[s]=(counts[s]||0)+1;});

  // Reset filter state for the freshly-rendered detail
  detailFilters={sev:{},q:''};

  // Severity badges become click-to-filter chips
  $('sev-bar').innerHTML=SEV_ORDER.filter(function(s){return counts[s];}).map(function(s){
    return '<button type="button" class="sev-badge '+s.toLowerCase()+'" data-sev="'+s+'" onclick="toggleSevFilter(\''+s+'\')">'+
      '<div class="sev-dot"></div>'+s+' <strong>'+counts[s]+'</strong></button>';
  }).join('');

  if(!findings.length){
    $('findings').innerHTML='<div class="empty"><svg width="32" height="32" fill="none" stroke="currentColor" stroke-width="1.5" viewBox="0 0 24 24"><path d="M9 12l2 2 4-4m6 2a9 9 0 1 1-18 0 9 9 0 0 1 18 0z"/></svg><div>No vulnerabilities detected.</div></div>';
    return;
  }

  findings.sort(function(a,b){
    var ra=SEV_RANK[(a.Severity||'INFO').toUpperCase()];if(ra==null)ra=5;
    var rb=SEV_RANK[(b.Severity||'INFO').toUpperCase()];if(rb==null)rb=5;
    return ra-rb;
  });

  var search='<div class="findings-toolbar">'+
    '<input type="search" id="findings-q" class="search-input" placeholder="Filter findings by ID, type, or text…" oninput="onFindingSearch(this.value)">'+
    '<span class="findings-count" id="findings-count">'+findings.length+' findings</span>'+
  '</div>';
  var emptyHint='<div class="empty" id="findings-empty" style="display:none">No findings match the current filter.</div>';
  $('findings').innerHTML=search+emptyHint+findings.map(function(f,i){return buildCard(f,i);}).join('');
}

/* Detail-view filter state and handlers */
var detailFilters={sev:{},q:''};

function toggleSevFilter(s){
  if(detailFilters.sev[s])delete detailFilters.sev[s];
  else detailFilters.sev[s]=true;
  applyFindingFilters();
}

function onFindingSearch(q){
  detailFilters.q=(q||'').toLowerCase().trim();
  applyFindingFilters();
}

function applyFindingFilters(){
  var sevFilter=detailFilters.sev;
  var anySev=Object.keys(sevFilter).length>0;
  var q=detailFilters.q;
  var visible=0,total=0;
  document.querySelectorAll('#findings .fc').forEach(function(c){
    total++;
    var s=c.getAttribute('data-sev');
    var t=c.getAttribute('data-text')||'';
    var sevOK=!anySev||sevFilter[s];
    var qOK=!q||t.indexOf(q)>=0;
    var show=sevOK&&qOK;
    c.style.display=show?'':'none';
    if(show)visible++;
  });
  document.querySelectorAll('#sev-bar .sev-badge').forEach(function(b){
    var s=b.getAttribute('data-sev');
    b.classList.toggle('active',!!sevFilter[s]);
    b.classList.toggle('dimmed',anySev&&!sevFilter[s]);
  });
  var emp=$('findings-empty');if(emp)emp.style.display=visible?'none':'block';
  var cnt=$('findings-count');if(cnt)cnt.textContent=(visible===total?total+' findings':visible+' of '+total+' findings');
}

function sumCard(k,v){
  return '<div class="sum-card"><div class="sum-key">'+esc(k)+'</div><div class="sum-val" title="'+esc(String(v))+'">'+esc(String(v))+'</div></div>';
}

function buildCard(f,i){
  var sev=(f.Severity||'INFO').toUpperCase();
  var sc=sev.toLowerCase();
  var vid=f.VulnerabilityID||'';
  var label=vulnLabel(vid);
  var ev=f.evidence||[];
  var ver=f.verification||{};
  var rep=f.reproduction||null;
  var imp=f.impact||null;
  var refs=f.references||[];
  var body='';

  if(f.Description)body+='<div class="fl">Description</div><div class="fv">'+esc(f.Description)+'</div>';

  if(imp&&(imp.summary||imp.cvss_base)){
    body+='<div class="fl">Impact</div><div class="fv">';
    if(imp.cvss_base){
      var cvssClass=imp.cvss_base>=9?'critical':imp.cvss_base>=7?'high':imp.cvss_base>=4?'medium':'low';
      body+='<span class="cvss-badge '+cvssClass+'" title="CVSS base score">CVSS '+imp.cvss_base.toFixed(1)+'</span> ';
    }
    if(imp.summary)body+=esc(imp.summary);
    body+='</div>';
  }

  if(f.Remediation)body+='<div class="fl">Remediation</div><div class="fv">'+esc(f.Remediation)+'</div>';

  if(ver.status){
    var conf=ver.confidence?' ('+Math.round(ver.confidence*100)+'%)':'';
    body+='<div class="fl">Verification</div><div class="fv"><span class="vbadge">&#10003; '+esc(ver.status)+conf+'</span>';
    if(ver.method)body+=' <span style="color:var(--t3);font-size:.74rem;font-family:var(--mono)">'+esc(ver.method)+'</span>';
    body+='</div>';
  }

  if(f.Request&&f.Request.URL){
    body+='<div class="fl">Request</div><div class="fv"><code>'+esc((f.Request.Method||'GET')+' '+f.Request.URL)+'</code></div>';
  }

  if(rep&&(rep.curl||rep.raw_http||rep.expected)){
    body+='<div class="fl">Reproduction</div>';
    if(rep.curl)body+='<div class="repro-block"><div class="repro-tag">curl</div><pre class="snip">'+esc(rep.curl)+'</pre></div>';
    if(rep.raw_http)body+='<div class="repro-block"><div class="repro-tag">raw HTTP</div><pre class="snip">'+esc(rep.raw_http)+'</pre></div>';
    if(rep.expected)body+='<div class="fv" style="margin-top:6px"><span style="color:var(--t3);font-size:.74rem">expected:</span> '+esc(rep.expected)+'</div>';
  }

  if(ev.length){
    body+='<div class="fl">Evidence</div>';
    ev.forEach(function(e){
      var meta='';
      if(e.step)meta+='<span class="ev-step">'+esc(e.step)+'</span>';
      if(e.url)meta+='<span class="ev-url">'+esc(e.url)+'</span>';
      if(e.status_code)meta+='<span class="ev-tag">HTTP '+e.status_code+'</span>';
      if(e.notes)meta+='<span class="ev-tag">'+esc(e.notes)+'</span>';
      var title=e.title?'<div class="ev-title">'+esc(e.title)+'</div>':'';
      var showSnip=e.snippet&&e.snippet!==e.title;
      var snip=showSnip?'<pre class="snip">'+esc(e.snippet)+'</pre>':'';
      body+='<div class="ev-block">'+title+(meta?'<div class="ev-meta">'+meta+'</div>':'')+snip+'</div>';
    });
  }

  if(refs.length){
    body+='<div class="fl">References</div><div class="ref-list">';
    refs.forEach(function(r){
      var txt=r.title||r.id||r.url||'reference';
      var src=r.source?' <span class="ref-src">['+esc(r.source)+']</span>':'';
      if(r.url){
        body+='<a class="ref-item" href="'+esc(r.url)+'" target="_blank" rel="noopener">'+esc(txt)+src+'</a>';
      }else{
        body+='<span class="ref-item">'+esc(txt)+src+'</span>';
      }
    });
    body+='</div>';
  }

  // Build searchable text blob for the filter
  var searchBlob=(vid+' '+sev+' '+label+' '+(f.Description||'')+' '+(f.Remediation||'')).toLowerCase();
  var pillTxt=label?sev+' · '+label:sev;

  return '<div class="fc '+sc+'" id="fc'+i+'" data-sev="'+sev+'" data-text="'+esc(searchBlob)+'">'+
    '<div class="fc-head" onclick="tog('+i+')">'+
      '<span class="fc-id">'+esc(vid)+'</span>'+
      '<span class="pill '+sc+'">'+esc(pillTxt)+'</span>'+
      '<span class="fc-desc" title="'+esc(f.Description||'')+'">'+esc(f.Description||'')+'</span>'+
      '<svg class="fc-arrow" id="cv'+i+'" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24"><polyline points="6 9 12 15 18 9"/></svg>'+
    '</div>'+
    '<div class="fc-body" id="bd'+i+'">'+body+'</div>'+
  '</div>';
}

function tog(i){
  $('bd'+i).classList.toggle('open');
  $('cv'+i).classList.toggle('open');
}

document.addEventListener('input',updateSummaries);
document.addEventListener('change',updateSummaries);
updateSummaries();

var style=document.createElement('style');
style.textContent='@keyframes shake{0%,100%{transform:translateX(0)}20%{transform:translateX(-6px)}40%{transform:translateX(6px)}60%{transform:translateX(-4px)}80%{transform:translateX(4px)}}';
document.head.appendChild(style);

/* ─── Path-style dropdowns (wordlist / templates / scope / auth-profile) ─── */
function loadFileOptions(kind, selectId){
  fetch('/api/files?kind='+encodeURIComponent(kind),{headers:apiHeaders()})
    .then(function(r){return r.ok?r.json():[];})
    .then(function(list){
      var sel=$(selectId);if(!sel)return;
      // Drop any previously-injected bundled options, keep static ones
      Array.prototype.slice.call(sel.options).forEach(function(o){
        if(o.dataset&&o.dataset.bundled)sel.removeChild(o);
      });
      var customOpt=sel.querySelector('option[value="__custom__"]');
      (list||[]).forEach(function(w){
        var o=document.createElement('option');
        o.value=w.path;
        o.dataset.bundled='1';
        o.textContent=w.label+' ('+humanSize(w.size)+')';
        if(customOpt)sel.insertBefore(o,customOpt); else sel.appendChild(o);
      });
    }).catch(function(){});
}

function onFileSelectChange(selectId, inputId){
  var sel=$(selectId),inp=$(inputId);if(!sel||!inp)return;
  if(sel.value==='__custom__'){
    inp.style.display='block';inp.value='';inp.focus();
  }else{
    inp.style.display='none';inp.value=sel.value;
  }
  updateSummaries();
}

function humanSize(n){
  if(!n)return '0 B';
  if(n<1024)return n+' B';
  if(n<1048576)return (n/1024).toFixed(1)+' KB';
  return (n/1048576).toFixed(1)+' MB';
}

/* Boot */
loadFileOptions('wordlists','wordlist-select');
loadFileOptions('templates','templates-select');
loadFileOptions('scopes','scope-select');
loadFileOptions('auth-profiles','auth-profile-select');
showView('dashboard');
</script>
</body>
</html>`
