package main


import (
	"context"
	_ "embed"
	"fmt"
	"io"
	"log"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Zer0Daemon/tachyon/types"
)

//go:embed webui.html
var tachyonWebUI string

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
