package main

import (
        "context"
        "encoding/json"
        "fmt"
        "io"
        "log"
        "net/http"
        "os"
        "strings"
        "sync"
        "sync/atomic"
        "time"

        "github.com/Zer0Daemon/tachyon/internal/config"
        "github.com/Zer0Daemon/tachyon/types"
)

type webScanRequest struct {
        Target         string `json:"target"`
        Profile        string `json:"profile"`
        Threads        int    `json:"threads"`
        TimeoutSecs    int    `json:"timeout"`
        NoSearchsploit bool   `json:"no_searchsploit"`
        ExtraHeaders   string `json:"extra_headers"`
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

        args := []string{"--target", req.Target}
        if req.Profile != "" {
                args = append(args, "--profile", req.Profile)
        }
        if req.Threads > 0 {
                args = append(args, "--threads", fmt.Sprintf("%d", req.Threads))
        }
        if req.TimeoutSecs > 0 {
                args = append(args, "--timeout", fmt.Sprintf("%ds", req.TimeoutSecs))
        }
        if req.NoSearchsploit {
                args = append(args, "--no-searchsploit")
        }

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

const tachyonWebUI = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Tachyon — Web Vulnerability Scanner</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#06090f;
  --s1:#0b1018;--s2:#101620;--s3:#141d28;
  --b1:#1a2535;--b2:#1f2e40;
  --t1:#cde4f5;--t2:#7fa8c4;--t3:#3d5a72;
  --a1:#00e5b8;--a2:#0af;
  --ag1:rgba(0,229,184,.15);--ag2:rgba(0,170,255,.12);
  --c-crit:#ff3d57;--c-high:#ff6820;--c-med:#ffb020;--c-low:#38b4ff;--c-info:#4a6075;
  --r:10px;
  --font:'Inter',system-ui,sans-serif;
  --mono:'JetBrains Mono',monospace;
}
html{scroll-behavior:smooth}
body{
  background:var(--bg);color:var(--t2);font-family:var(--font);
  min-height:100vh;font-size:14px;line-height:1.65;
  -webkit-font-smoothing:antialiased;
}

/* ── Background ── */
body::before{
  content:'';position:fixed;inset:0;
  background-image:
    linear-gradient(rgba(0,229,184,.025) 1px,transparent 1px),
    linear-gradient(90deg,rgba(0,229,184,.025) 1px,transparent 1px);
  background-size:44px 44px;
  pointer-events:none;z-index:0;
}
body::after{
  content:'';position:fixed;inset:0;
  background:
    radial-gradient(ellipse 70% 45% at 20% 0%,rgba(0,170,255,.07),transparent),
    radial-gradient(ellipse 50% 35% at 80% 100%,rgba(0,229,184,.05),transparent);
  pointer-events:none;z-index:0;
}

/* ── Layout ── */
.root{position:relative;z-index:1;display:flex;flex-direction:column;min-height:100vh}

/* ── Nav ── */
nav{
  display:flex;align-items:center;padding:0 28px;height:58px;
  background:rgba(11,16,24,.85);
  border-bottom:1px solid var(--b1);
  backdrop-filter:blur(12px);
  position:sticky;top:0;z-index:100;
}
.nav-brand{display:flex;align-items:center;gap:12px}
.nav-icon{
  width:32px;height:32px;border-radius:8px;
  background:linear-gradient(135deg,var(--a1),var(--a2));
  display:flex;align-items:center;justify-content:center;
  font-size:15px;flex-shrink:0;box-shadow:0 0 16px rgba(0,229,184,.3);
}
.nav-name{font-size:1rem;font-weight:700;color:var(--t1);letter-spacing:.5px}
.nav-sub{font-size:0.7rem;color:var(--t3);letter-spacing:1px;text-transform:uppercase;margin-top:1px}
.nav-badge{
  margin-left:auto;font-size:0.68rem;font-weight:600;letter-spacing:.5px;
  color:var(--t3);text-transform:uppercase;
  border:1px solid var(--b2);border-radius:20px;padding:3px 10px;
}

/* ── Main ── */
main{flex:1;max-width:900px;width:100%;margin:0 auto;padding:28px 20px 48px}

/* ── Hero ── */
.hero{text-align:center;padding:20px 0 36px}
.hero h1{font-size:1.6rem;font-weight:700;color:var(--t1);letter-spacing:-.3px;margin-bottom:6px}
.hero h1 span{background:linear-gradient(90deg,var(--a1),var(--a2));-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text}
.hero p{font-size:0.88rem;color:var(--t3);max-width:440px;margin:0 auto}

/* ── Card ── */
.card{
  background:rgba(16,22,32,.7);
  border:1px solid var(--b1);
  border-radius:var(--r);
  padding:24px;
  margin-bottom:18px;
  backdrop-filter:blur(8px);
  transition:border-color .2s;
}
.card:hover{border-color:var(--b2)}
.card-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:22px}
.card-title{
  font-size:0.7rem;font-weight:700;text-transform:uppercase;
  letter-spacing:1.5px;color:var(--t3);
  display:flex;align-items:center;gap:7px;
}
.card-title::before{
  content:'';width:12px;height:2px;
  background:linear-gradient(90deg,var(--a1),var(--a2));
  border-radius:2px;flex-shrink:0;
}

/* ── Form ── */
.fg{margin-bottom:16px}
.fg-label{
  display:block;font-size:0.7rem;font-weight:600;
  text-transform:uppercase;letter-spacing:.7px;
  color:var(--t3);margin-bottom:7px;
}
.fg-hint{font-weight:400;text-transform:none;letter-spacing:0;color:var(--t3);opacity:.7}
input[type=text],input[type=url],input[type=number],select,textarea{
  width:100%;background:var(--s1);
  border:1px solid var(--b1);
  border-radius:8px;
  color:var(--t1);font-size:0.88rem;
  padding:10px 13px;outline:none;
  transition:border-color .2s,box-shadow .2s;
  font-family:var(--font);
  -webkit-appearance:none;
}
input[type=text]:focus,input[type=url]:focus,input[type=number]:focus,
select:focus,textarea:focus{
  border-color:var(--a1);
  box-shadow:0 0 0 3px rgba(0,229,184,.1);
}
input::placeholder,textarea::placeholder{color:var(--t3);opacity:.6}
select{background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='8' viewBox='0 0 12 8'%3E%3Cpath fill='%233d5a72' d='M6 8L0 0h12z'/%3E%3C/svg%3E");background-repeat:no-repeat;background-position:right 12px center;padding-right:34px;cursor:pointer}
select option{background:var(--s2);color:var(--t1)}
textarea{resize:vertical;min-height:76px;font-family:var(--mono);font-size:0.78rem;line-height:1.7}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.grid3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:14px}

/* Target input with icon */
.input-icon-wrap{position:relative}
.input-icon-wrap svg{position:absolute;left:12px;top:50%;transform:translateY(-50%);pointer-events:none;color:var(--t3)}
.input-icon-wrap input{padding-left:36px}

/* Toggle */
.toggle-row{display:flex;align-items:center;gap:11px;padding:4px 0}
.toggle-label{font-size:0.85rem;color:var(--t2);cursor:pointer;user-select:none}
.toggle{position:relative;width:36px;height:20px;flex-shrink:0}
.toggle input{opacity:0;width:0;height:0;position:absolute}
.toggle-track{
  position:absolute;inset:0;border-radius:20px;
  background:var(--b2);cursor:pointer;transition:background .2s;
}
.toggle input:checked+.toggle-track{background:linear-gradient(90deg,var(--a1),var(--a2))}
.toggle-thumb{
  position:absolute;top:3px;left:3px;width:14px;height:14px;
  background:#fff;border-radius:50%;transition:transform .2s;pointer-events:none;
}
.toggle input:checked~.toggle-thumb{transform:translateX(16px)}

/* ── Scan Button ── */
.btn-scan{
  width:100%;padding:13px;
  background:linear-gradient(135deg,var(--a1),var(--a2));
  color:#04111e;font-size:0.9rem;font-weight:700;
  border:none;border-radius:8px;cursor:pointer;
  letter-spacing:.3px;margin-top:6px;
  display:flex;align-items:center;justify-content:center;gap:8px;
  transition:opacity .2s,transform .15s,box-shadow .2s;
  box-shadow:0 4px 24px rgba(0,229,184,.2);
}
.btn-scan:hover{opacity:.92;box-shadow:0 6px 32px rgba(0,229,184,.35);transform:translateY(-1px)}
.btn-scan:active{transform:translateY(0)}
.btn-scan:disabled{opacity:.35;cursor:not-allowed;transform:none;box-shadow:none}

/* ── Progress ── */
#prog-card{display:none}
.prog-top{display:flex;align-items:center;justify-content:space-between;margin-bottom:18px}
.prog-status{display:flex;align-items:center;gap:10px}
.pulse-ring{position:relative;width:18px;height:18px;flex-shrink:0}
.pulse-ring::before,.pulse-ring::after{content:'';position:absolute;inset:0;border-radius:50%}
.pulse-ring::before{background:rgba(0,229,184,.25);animation:pulseRing 1.4s ease-out infinite}
.pulse-ring::after{background:var(--a1);inset:4px;box-shadow:0 0 8px var(--a1)}
@keyframes pulseRing{0%{transform:scale(.7);opacity:.8}100%{transform:scale(1.6);opacity:0}}
.prog-txt{font-size:0.9rem;color:var(--t1);font-weight:500}
.prog-elapsed{font-size:0.78rem;color:var(--t3);font-family:var(--mono)}
.btn-cancel{
  padding:7px 15px;background:transparent;color:var(--c-crit);
  font-size:0.78rem;font-weight:600;
  border:1px solid rgba(255,61,87,.35);border-radius:7px;
  cursor:pointer;transition:background .15s,border-color .15s;
}
.btn-cancel:hover{background:rgba(255,61,87,.1);border-color:var(--c-crit)}

/* Phase steps */
.phases{display:flex;gap:6px;margin-bottom:14px}
.phase{
  flex:1;height:3px;border-radius:3px;background:var(--b2);
  transition:background .4s;
}
.phase.active{background:linear-gradient(90deg,var(--a1),var(--a2))}
.phase.done{background:var(--a1)}
.phase-labels{display:flex;gap:6px;margin-bottom:18px}
.phase-lbl{flex:1;font-size:0.65rem;color:var(--t3);text-align:center;letter-spacing:.3px;text-transform:uppercase}
.phase-lbl.active{color:var(--a1)}

/* Progress bar */
.prog-bar-wrap{background:var(--b1);border-radius:4px;height:6px;overflow:hidden;position:relative}
.prog-bar{
  height:100%;width:0%;
  background:linear-gradient(90deg,var(--a1),var(--a2));
  border-radius:4px;transition:width 1.2s ease;
  position:relative;overflow:hidden;
}
.prog-bar::after{
  content:'';position:absolute;inset:0;
  background:linear-gradient(90deg,transparent,rgba(255,255,255,.3),transparent);
  animation:shimmer 1.6s linear infinite;
}
@keyframes shimmer{0%{transform:translateX(-100%)}100%{transform:translateX(200%)}}

/* ── Results ── */
#res-card{display:none}
.res-top{display:flex;align-items:center;justify-content:space-between;margin-bottom:20px}
.btn-dl{
  display:inline-flex;align-items:center;gap:6px;
  padding:7px 14px;background:rgba(0,170,255,.08);
  color:var(--a2);border:1px solid rgba(0,170,255,.25);
  border-radius:7px;cursor:pointer;font-size:0.78rem;font-weight:600;
  transition:background .15s,border-color .15s;
}
.btn-dl:hover{background:rgba(0,170,255,.16);border-color:rgba(0,170,255,.5)}

/* Summary strip */
.summary{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-bottom:20px}
.sum-card{
  background:var(--s1);border:1px solid var(--b1);border-radius:8px;
  padding:12px 14px;
}
.sum-key{font-size:0.65rem;text-transform:uppercase;letter-spacing:.8px;color:var(--t3);margin-bottom:4px}
.sum-val{font-size:0.95rem;font-weight:700;color:var(--t1);font-family:var(--mono);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}

/* Severity badges row */
.sev-row{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:20px}
.sev-badge{
  display:flex;align-items:center;gap:6px;
  padding:5px 12px;border-radius:20px;font-size:0.75rem;font-weight:700;
  border:1px solid;
}
.sev-badge.critical{background:rgba(255,61,87,.1);border-color:rgba(255,61,87,.3);color:var(--c-crit)}
.sev-badge.high{background:rgba(255,104,32,.1);border-color:rgba(255,104,32,.3);color:var(--c-high)}
.sev-badge.medium{background:rgba(255,176,32,.1);border-color:rgba(255,176,32,.3);color:var(--c-med)}
.sev-badge.low{background:rgba(56,180,255,.1);border-color:rgba(56,180,255,.3);color:var(--c-low)}
.sev-badge.info{background:rgba(74,96,117,.15);border-color:rgba(74,96,117,.4);color:var(--c-info)}
.sev-dot{width:6px;height:6px;border-radius:50%;background:currentColor}

/* Findings */
.findings{display:flex;flex-direction:column;gap:8px}
.fc{
  border:1px solid var(--b1);border-radius:9px;overflow:hidden;
  transition:border-color .2s;
}
.fc:hover{border-color:var(--b2)}
.fc.critical{border-left:3px solid var(--c-crit)}
.fc.high{border-left:3px solid var(--c-high)}
.fc.medium{border-left:3px solid var(--c-med)}
.fc.low{border-left:3px solid var(--c-low)}
.fc.info{border-left:3px solid var(--c-info)}

.fc-head{
  display:flex;align-items:center;gap:10px;
  padding:12px 16px;cursor:pointer;
  background:rgba(16,22,32,.5);
  transition:background .15s;
}
.fc-head:hover{background:rgba(25,35,50,.7)}
.fc-id{font-size:0.68rem;font-family:var(--mono);color:var(--t3);min-width:52px;flex-shrink:0}
.pill{
  font-size:0.65rem;font-weight:800;padding:3px 8px;
  border-radius:4px;text-transform:uppercase;letter-spacing:.5px;
  min-width:72px;text-align:center;flex-shrink:0;
}
.pill.critical{background:rgba(255,61,87,.18);color:var(--c-crit)}
.pill.high{background:rgba(255,104,32,.18);color:var(--c-high)}
.pill.medium{background:rgba(255,176,32,.18);color:var(--c-med)}
.pill.low{background:rgba(56,180,255,.18);color:var(--c-low)}
.pill.info{background:rgba(74,96,117,.2);color:var(--c-info)}

.fc-desc{flex:1;font-size:0.84rem;color:var(--t1);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.fc-arrow{color:var(--t3);transition:transform .22s;flex-shrink:0;font-size:10px;margin-left:4px}
.fc-arrow.open{transform:rotate(180deg)}

.fc-body{padding:16px 18px;border-top:1px solid var(--b1);background:rgba(11,16,24,.6);display:none}
.fc-body.open{display:block}
.fl{font-size:0.65rem;text-transform:uppercase;letter-spacing:.8px;color:var(--t3);margin-bottom:4px;margin-top:14px;font-weight:700}
.fl:first-child{margin-top:0}
.fv{font-size:0.84rem;color:var(--t1);line-height:1.6}
.fv code{font-family:var(--mono);color:var(--a2);font-size:0.8rem;background:var(--s1);padding:1px 5px;border-radius:4px}

.ev-block{margin-top:8px;background:var(--s1);border:1px solid var(--b1);border-radius:7px;padding:11px 13px}
.ev-meta{font-size:0.75rem;color:var(--t3);margin-bottom:7px;word-break:break-all;display:flex;flex-wrap:wrap;gap:8px}
.ev-url{color:var(--a2);font-family:var(--mono);font-size:0.76rem}
.ev-tag{background:var(--s2);border:1px solid var(--b1);border-radius:4px;padding:1px 6px;font-size:0.7rem;color:var(--t3)}
pre.snip{
  background:var(--bg);border:1px solid var(--b1);border-radius:6px;
  padding:10px 12px;font-size:0.74rem;font-family:var(--mono);
  color:var(--a1);overflow-x:auto;white-space:pre-wrap;word-break:break-all;
  margin-top:8px;line-height:1.6;
}
.vbadge{
  display:inline-flex;align-items:center;gap:5px;font-size:0.72rem;
  padding:3px 8px;border-radius:5px;
  background:rgba(0,229,184,.08);color:var(--a1);
  border:1px solid rgba(0,229,184,.2);font-weight:600;
}

/* ── Header builder ── */
.hdr-builder{background:var(--s1);border:1px solid var(--b1);border-radius:8px;padding:12px 13px;transition:border-color .2s}
.hdr-builder:focus-within{border-color:var(--a1)}
.hdr-row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.hdr-row select{flex:0 0 200px;min-width:0}
.hdr-row #hdr-name{flex:0 0 150px;min-width:0}
.hdr-row #hdr-val{flex:1;min-width:120px}
.btn-hdr-add{
  flex-shrink:0;padding:9px 16px;
  background:rgba(0,229,184,.1);color:var(--a1);
  border:1px solid rgba(0,229,184,.3);border-radius:7px;
  font-size:0.82rem;font-weight:700;cursor:pointer;white-space:nowrap;
  transition:background .15s,border-color .15s;
}
.btn-hdr-add:hover{background:rgba(0,229,184,.2);border-color:var(--a1)}
.hdr-chips{display:flex;flex-wrap:wrap;gap:7px;margin-top:10px}
.hdr-chip{
  display:flex;align-items:center;gap:7px;
  background:var(--s2);border:1px solid var(--b2);border-radius:6px;
  padding:5px 10px;font-size:0.78rem;font-family:var(--mono);
  color:var(--t1);max-width:100%;
}
.hdr-chip-key{color:var(--a2);font-weight:600;flex-shrink:0}
.hdr-chip-val{color:var(--t2);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:260px}
.hdr-chip-rm{
  flex-shrink:0;width:16px;height:16px;border-radius:50%;
  background:rgba(255,61,87,.15);color:var(--c-crit);
  border:none;cursor:pointer;font-size:11px;line-height:1;
  display:flex;align-items:center;justify-content:center;
  transition:background .15s;
}
.hdr-chip-rm:hover{background:rgba(255,61,87,.35)}

/* Empty / Error */
.empty{text-align:center;padding:36px;color:var(--t3);font-size:0.88rem}
.empty svg{margin-bottom:10px;opacity:.4}
.err-box{
  background:rgba(255,61,87,.07);border:1px solid rgba(255,61,87,.2);
  border-radius:8px;padding:14px 16px;color:var(--c-crit);font-size:0.87rem;
  display:flex;align-items:flex-start;gap:10px;
}

/* ── Responsive ── */
@media(max-width:620px){
  .grid2,.grid3{grid-template-columns:1fr}
  nav{padding:0 16px}
  main{padding:18px 14px 36px}
  .hero h1{font-size:1.25rem}
  .phases,.phase-labels{display:none}
  .summary{grid-template-columns:1fr 1fr}
}
</style>
</head>
<body>
<div class="root">

<!-- Nav -->
<nav>
  <div class="nav-brand">
    <div>
      <div class="nav-name">TACHYON</div>
      <div class="nav-sub">Web Vulnerability Scanner</div>
    </div>
  </div>
  <div class="nav-badge">Authorized use only</div>
</nav>

<main>

  <!-- Hero -->
  <div class="hero">
    <h1>Scan. <span>Detect.</span> Remediate.</h1>
    <p>Professional-grade web vulnerability assessment in your browser. Configure a scan below to get started.</p>
  </div>

  <!-- Scan Form -->
  <div class="card" id="form-card">
    <div class="card-header">
      <div class="card-title">Scan Configuration</div>
    </div>

    <div class="fg">
      <label class="fg-label" for="target">Target URL <span style="color:var(--c-crit)">*</span></label>
      <div class="input-icon-wrap">
        <svg width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>
        <input type="url" id="target" placeholder="https://example.com" autocomplete="off" spellcheck="false">
      </div>
    </div>

    <div class="grid3 fg">
      <div>
        <label class="fg-label" for="profile">Scan Profile</label>
        <select id="profile">
          <option value="normal">Normal</option>
          <option value="safe">Safe — low noise</option>
          <option value="aggressive">Aggressive</option>
        </select>
      </div>
      <div>
        <label class="fg-label" for="threads">Threads</label>
        <input type="number" id="threads" placeholder="default" min="1" max="200">
      </div>
      <div>
        <label class="fg-label" for="timeout">Timeout (s)</label>
        <input type="number" id="timeout" placeholder="default" min="5" max="600">
      </div>
    </div>

    <div class="fg">
      <label class="fg-label">Request Headers</label>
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

    <div class="toggle-row fg">
      <label class="toggle" for="no-ss">
        <input type="checkbox" id="no-ss">
        <div class="toggle-track"></div>
        <div class="toggle-thumb"></div>
      </label>
      <label class="toggle-label" for="no-ss">Skip Searchsploit enrichment</label>
    </div>

    <button class="btn-scan" id="scan-btn" onclick="startScan()">
      <svg width="15" height="15" fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24"><polygon points="5 3 19 12 5 21 5 3"/></svg>
      Start Scan
    </button>
  </div>

  <!-- Progress -->
  <div class="card" id="prog-card">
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

  <!-- Results -->
  <div class="card" id="res-card">
    <div class="res-top">
      <div class="card-title">Scan Results</div>
      <button class="btn-dl" onclick="downloadJSON()">
        <svg width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
        JSON Report
      </button>
    </div>
    <div class="summary" id="meta-strip"></div>
    <div class="sev-row" id="sev-bar"></div>
    <div class="findings" id="findings"></div>
  </div>

</main>
</div>

<script>
var jobId=null,pollT=null,elapsedT=null,t0=null,lastRes=null,curPhase=0;
var headersList=[];

function onHdrTypeChange(){
  var t=document.getElementById('hdr-type').value;
  var ni=document.getElementById('hdr-name');
  var vi=document.getElementById('hdr-val');
  ni.style.display=(t==='__custom__')?'block':'none';
  if(t==='Cookie')vi.placeholder='session=abc123; token=xyz';
  else if(t==='Authorization: Bearer')vi.placeholder='eyJhbGciOiJIUzI1NiJ9...';
  else if(t==='Authorization: Basic')vi.placeholder='dXNlcjpwYXNz (base64)';
  else if(t==='X-API-Key')vi.placeholder='your-api-key';
  else if(t==='X-Forwarded-For')vi.placeholder='127.0.0.1';
  else if(t==='User-Agent')vi.placeholder='Mozilla/5.0 ...';
  else if(t==='Referer')vi.placeholder='https://example.com/page';
  else vi.placeholder='Value';
  if(t==='__custom__')ni.focus(); else vi.focus();
}

function addHeader(){
  var t=document.getElementById('hdr-type').value;
  var val=document.getElementById('hdr-val').value.trim();
  if(!val)return;
  var key;
  if(t==='__custom__'){
    var name=document.getElementById('hdr-name').value.trim();
    if(!name)return;
    key=name;
  } else {
    key=t;
  }
  headersList.push({key:key,val:val});
  document.getElementById('hdr-val').value='';
  document.getElementById('hdr-name').value='';
  renderChips();
}

function removeHeader(i){
  headersList.splice(i,1);
  renderChips();
}

function renderChips(){
  var c=document.getElementById('hdr-chips');
  if(!headersList.length){c.innerHTML='';return;}
  c.innerHTML=headersList.map(function(h,i){
    return '<div class="hdr-chip">'+
      '<span class="hdr-chip-key">'+esc(h.key)+':</span>'+
      '<span class="hdr-chip-val" title="'+esc(h.val)+'">'+esc(h.val)+'</span>'+
      '<button class="hdr-chip-rm" onclick="removeHeader('+i+')" title="Remove">&times;</button>'+
    '</div>';
  }).join('');
}

function buildHeadersString(){
  return headersList.map(function(h){return h.key+': '+h.val;}).join('\n');
}

var PHASES=[
  {bar:'ph0',lbl:'pl0',msg:'Phase 1 \u2014 Recon & crawl\u2026',pct:20},
  {bar:'ph1',lbl:'pl1',msg:'Phase 2 \u2014 Surface discovery\u2026',pct:42},
  {bar:'ph2',lbl:'pl2',msg:'Phase 3 \u2014 Active exploit checks\u2026',pct:68},
  {bar:'ph3',lbl:'pl3',msg:'Phase 4 \u2014 Searchsploit enrichment\u2026',pct:88},
];

function startScan(){
  var tgt=document.getElementById('target').value.trim();
  if(!tgt){document.getElementById('target').focus();shake('target');return;}
  var req={
    target:tgt,
    profile:document.getElementById('profile').value,
    threads:parseInt(document.getElementById('threads').value)||0,
    timeout:parseInt(document.getElementById('timeout').value)||0,
    no_searchsploit:document.getElementById('no-ss').checked,
    extra_headers:buildHeadersString()
  };
  document.getElementById('scan-btn').disabled=true;
  document.getElementById('prog-card').style.display='block';
  document.getElementById('res-card').style.display='none';
  setPhase(0);
  document.getElementById('prog-label').textContent='Connecting to target\u2026';
  document.getElementById('prog-bar').style.width='4%';
  t0=Date.now();curPhase=0;
  elapsedT=setInterval(tickElapsed,1000);
  fetch('/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(req)})
    .then(function(r){return r.json();})
    .then(function(d){
      jobId=d.id;
      setPhase(0);
      pollT=setInterval(poll,2200);
    })
    .catch(function(e){showErr('Failed to start: '+e.message);resetUI();});
}

function setPhase(n){
  curPhase=n;
  for(var i=0;i<4;i++){
    var b=document.getElementById('ph'+i);
    var l=document.getElementById('pl'+i);
    if(i<n){b.className='phase done';l.className='phase-lbl';}
    else if(i===n){b.className='phase active';l.className='phase-lbl active';}
    else{b.className='phase';l.className='phase-lbl';}
  }
  if(PHASES[n]){
    document.getElementById('prog-label').textContent=PHASES[n].msg;
    document.getElementById('prog-bar').style.width=PHASES[n].pct+'%';
  }
}

function tickElapsed(){
  if(!t0)return;
  var s=Math.floor((Date.now()-t0)/1000);
  var m=Math.floor(s/60);
  document.getElementById('elapsed').textContent=m?m+'m '+(s%60)+'s':s+'s';
  if(s>8&&curPhase<1)setPhase(1);
  else if(s>20&&curPhase<2)setPhase(2);
  else if(s>35&&curPhase<3)setPhase(3);
}

function poll(){
  if(!jobId)return;
  fetch('/api/scan/'+jobId)
    .then(function(r){return r.json();})
    .then(function(d){
      if(d.status==='done'){finish(d.results);}
      else if(d.status==='error'){stop();showErr(d.error||'Scan failed');resetUIState();}
      else if(d.status==='cancelled'){stop();document.getElementById('prog-label').textContent='Scan cancelled.';document.getElementById('pulse-ring').style.display='none';resetUIState();}
    }).catch(function(){});
}

function finish(results){
  stop();
  for(var i=0;i<4;i++){document.getElementById('ph'+i).className='phase done';}
  document.getElementById('prog-bar').style.width='100%';
  document.getElementById('prog-label').textContent='Scan complete \u2714';
  document.getElementById('pulse-ring').style.display='none';
  setTimeout(function(){document.getElementById('prog-card').style.display='none';},1200);
  lastRes=results;
  renderResults(results);
  resetUIState();
}

function stop(){clearInterval(pollT);clearInterval(elapsedT);pollT=null;elapsedT=null;}

function resetUI(){
  stop();
  document.getElementById('scan-btn').disabled=false;
  document.getElementById('prog-card').style.display='none';
}

function resetUIState(){document.getElementById('scan-btn').disabled=false;}

function cancelScan(){
  if(!jobId)return;
  fetch('/api/scan/'+jobId+'/cancel',{method:'POST'});
  stop();
  document.getElementById('prog-label').textContent='Cancelling\u2026';
}

function downloadJSON(){
  if(!lastRes)return;
  var b=new Blob([JSON.stringify(lastRes,null,2)],{type:'application/json'});
  var a=document.createElement('a');
  a.href=URL.createObjectURL(b);
  a.download='tachyon-report.json';a.click();
}

function showErr(msg){
  document.getElementById('res-card').style.display='block';
  document.getElementById('meta-strip').innerHTML='';
  document.getElementById('sev-bar').innerHTML='';
  document.getElementById('findings').innerHTML='<div class="err-box"><svg width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg><span>'+esc(msg)+'</span></div>';
}

function shake(id){
  var el=document.getElementById(id);
  el.style.animation='none';
  el.getBoundingClientRect();
  el.style.animation='shake .35s ease';
  setTimeout(function(){el.style.animation='';},400);
}

var SEV_ORDER=['CRITICAL','HIGH','MEDIUM','LOW','INFO'];
var SEV_RANK={CRITICAL:0,HIGH:1,MEDIUM:2,LOW:3,INFO:4};

function renderResults(r){
  document.getElementById('res-card').style.display='block';
  var findings=r.findings||[];
  var tgt=r.scan_target||'-';

  document.getElementById('meta-strip').innerHTML=
    sumCard('Target',tgt.length>28?tgt.slice(0,26)+'\u2026':tgt)+
    sumCard('Scanned',r.run_date?r.run_date.split('T')[0]:'-')+
    sumCard('Findings',findings.length)+
    sumCard('Duration',r.duration||(t0?Math.floor((Date.now()-t0)/1000)+'s':'-'));

  var counts={};
  findings.forEach(function(f){var s=(f.Severity||'INFO').toUpperCase();counts[s]=(counts[s]||0)+1;});

  document.getElementById('sev-bar').innerHTML=SEV_ORDER.filter(function(s){return counts[s];}).map(function(s){
    return '<div class="sev-badge '+s.toLowerCase()+'"><div class="sev-dot"></div>'+s+' <strong>'+counts[s]+'</strong></div>';
  }).join('');

  if(!findings.length){
    document.getElementById('findings').innerHTML='<div class="empty"><svg width="32" height="32" fill="none" stroke="currentColor" stroke-width="1.5" viewBox="0 0 24 24"><path d="M9 12l2 2 4-4m6 2a9 9 0 1 1-18 0 9 9 0 0 1 18 0z"/></svg><div>No vulnerabilities detected.</div></div>';
    return;
  }

  findings.sort(function(a,b){
    var ra=SEV_RANK[(a.Severity||'INFO').toUpperCase()]??5;
    var rb=SEV_RANK[(b.Severity||'INFO').toUpperCase()]??5;
    return ra-rb;
  });

  document.getElementById('findings').innerHTML=findings.map(function(f,i){return buildCard(f,i);}).join('');
}

function sumCard(k,v){
  return '<div class="sum-card"><div class="sum-key">'+k+'</div><div class="sum-val" title="'+esc(String(v))+'">'+esc(String(v))+'</div></div>';
}

function buildCard(f,i){
  var sev=(f.Severity||'INFO').toUpperCase();
  var sc=sev.toLowerCase();
  var ev=f.evidence||[];
  var ver=f.verification||{};
  var body='';

  if(f.Description)body+='<div class="fl">Description</div><div class="fv">'+esc(f.Description)+'</div>';
  if(f.Remediation) body+='<div class="fl">Remediation</div><div class="fv">'+esc(f.Remediation)+'</div>';

  if(ver.status){
    var conf=ver.confidence?' ('+Math.round(ver.confidence*100)+'%)':'';
    body+='<div class="fl">Verification</div><div class="fv"><span class="vbadge">&#10003; '+esc(ver.status)+conf+'</span>';
    if(ver.method)body+=' <span style="color:var(--t3);font-size:0.74rem;font-family:var(--mono)">'+esc(ver.method)+'</span>';
    body+='</div>';
  }

  if(f.Request&&f.Request.URL){
    body+='<div class="fl">Request</div><div class="fv"><code>'+esc((f.Request.Method||'GET')+' '+f.Request.URL)+'</code></div>';
  }

  if(ev.length){
    body+='<div class="fl">Evidence</div>';
    ev.forEach(function(e){
      var parts='';
      if(e.url)parts+='<span class="ev-url">'+esc(e.url)+'</span>';
      if(e.status_code)parts+='<span class="ev-tag">HTTP '+e.status_code+'</span>';
      if(e.notes)parts+='<span class="ev-tag">'+esc(e.notes)+'</span>';
      var snip=e.snippet?'<pre class="snip">'+esc(e.snippet)+'</pre>':'';
      body+='<div class="ev-block"><div class="ev-meta">'+parts+'</div>'+snip+'</div>';
    });
  }

  return '<div class="fc '+sc+'" id="fc'+i+'">' +
    '<div class="fc-head" onclick="tog('+i+')">' +
      '<span class="fc-id">'+esc(f.VulnerabilityID||'')+'</span>' +
      '<span class="pill '+sc+'">'+sev+'</span>' +
      '<span class="fc-desc" title="'+esc(f.Description||'')+'">'+esc(f.Description||'')+'</span>' +
      '<svg class="fc-arrow" id="cv'+i+'" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24"><polyline points="6 9 12 15 18 9"/></svg>' +
    '</div>' +
    '<div class="fc-body" id="bd'+i+'">'+body+'</div>' +
  '</div>';
}

function tog(i){
  document.getElementById('bd'+i).classList.toggle('open');
  document.getElementById('cv'+i).classList.toggle('open');
}

function esc(s){
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

/* Shake keyframe */
var style=document.createElement('style');
style.textContent='@keyframes shake{0%,100%{transform:translateX(0)}20%{transform:translateX(-6px)}40%{transform:translateX(6px)}60%{transform:translateX(-4px)}80%{transform:translateX(4px)}}';
document.head.appendChild(style);
</script>
</body>
</html>`