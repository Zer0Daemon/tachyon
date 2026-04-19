// tachyon/main.go
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"os"

	"github.com/Zer0Daemon/tachyon/internal/config"
)

func printBanner() {
	fmt.Println(`
@@@@@@@   @@@@@@    @@@@@@@  @@@  @@@  @@@ @@@   @@@@@@   @@@  @@@  
@@@@@@@  @@@@@@@@  @@@@@@@@  @@@  @@@  @@@ @@@  @@@@@@@@  @@@@ @@@  
  @@!    @@!  @@@  !@@       @@!  @@@  @@! !@@  @@!  @@@  @@!@!@@@  
  !@!    !@!  @!@  !@!       !@!  @!@  !@! @!!  !@!  @!@  !@!!@!@!  
  @!!    @!@!@!@!  !@!       @!@!@!@!   !@!@!   @!@  !@!  @!@ !!@!  
  !!!    !!!@!!!!  !!!       !!!@!!!!    @!!!   !@!  !!!  !@!  !!!  
  !!:    !!:  !!!  :!!       !!:  !!!    !!:    !!:  !!!  !!:  !!!  
  :!:    :!:  !:!  :!:       :!:  !:!    :!:    :!:  !:!  :!:  !:!  
   ::    ::   :::   ::: :::  ::   :::     ::    ::::: ::   ::   ::  
   :      :   : :   :: :: :   :   : :     :      : :  :   ::    :  `)
}

func generateWebToken() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "tachyon-insecure-fallback-token"
	}
	return hex.EncodeToString(b)
}

func main() {
	log.SetFlags(0)

	// Check for --web mode and related flags before full CLI parsing.
	webMode := false
	webPort := 8080
	webBind := "127.0.0.1" // SAFE DEFAULT: loopback only
	webToken := ""
	webAllowPrivate := false
	webNoAuth := false

	filteredArgs := make([]string, 0, len(os.Args[1:]))
	for i := 0; i < len(os.Args[1:]); i++ {
		arg := os.Args[1:][i]
		switch {
		case arg == "--web":
			webMode = true
			continue
		case arg == "--port" && i+1 < len(os.Args[1:]):
			fmt.Sscan(os.Args[1:][i+1], &webPort)
			i++
			continue
		case arg == "--bind" && i+1 < len(os.Args[1:]):
			webBind = os.Args[1:][i+1]
			i++
			continue
		case arg == "--web-token" && i+1 < len(os.Args[1:]):
			webToken = os.Args[1:][i+1]
			i++
			continue
		case arg == "--allow-private":
			webAllowPrivate = true
			continue
		case arg == "--web-no-auth":
			webNoAuth = true
			continue
		}
		filteredArgs = append(filteredArgs, arg)
	}

	if webMode {
		// Generate a token if not supplied, unless user explicitly disabled auth.
		if webToken == "" && !webNoAuth {
			webToken = generateWebToken()
			log.Printf("[INFO] Generated web UI auth token: %s", webToken)
			log.Printf("[INFO] Send it as 'X-Tachyon-Token' header or '?token=' query param.")
		}
		if webNoAuth {
			log.Printf("[WARN] --web-no-auth set: web UI is UNAUTHENTICATED. Do not expose publicly.")
		}
		if webBind == "0.0.0.0" || webBind == "::" {
			log.Printf("[WARN] --bind %s: web UI is reachable on all interfaces.", webBind)
			log.Printf("[WARN] Ensure firewall rules and authentication are in place.")
		}

		opts := WebServerOptions{
			Bind:         webBind,
			Port:         webPort,
			Token:        webToken,
			AllowPrivate: webAllowPrivate,
			NoAuth:       webNoAuth,
		}
		if err := StartWebServer(opts); err != nil {
			log.Fatalf("Web server error: %v\n", err)
		}
		return
	}

	cfg, err := config.ParseArgs(filteredArgs)
	if err != nil {
		fmt.Printf("Error: %v\n\n", err)
		printHelp()
		os.Exit(1)
	}

	if cfg.ShowHelp {
		printHelp()
		return
	}
	if cfg.ListPlugins {
		printPluginList()
		return
	}
	if cfg.ShowVersion {
		printBanner()
		return
	}

	if cfg.Target == "" {
		fmt.Printf("Error: missing target (use --target or -host/-url)\n\n")
		printHelp()
		os.Exit(1)
	}

	printBanner()

	// 4. Verbose Initialization Logging
	if cfg.Verbose {
		log.Printf("[INFO] Starting Tachyon scan against: %s\n", cfg.Target)
		authMode := "off"
		if len(cfg.AddHeaders) > 0 {
			authMode = "on"
		}
		log.Printf("[INFO] Configuration -> Threads: %d | Timeout: %s | Output: %s | RPS: %.2f | MaxRequests: %d | Auth: %s\n", cfg.Threads, cfg.Timeout, cfg.Output, cfg.RPS, cfg.MaxRequests, authMode)
	}

	err = RunScannerWithConfig(context.Background(), cfg)
	if err != nil {
		log.Fatalf("Scan failed: %v\n", err)
	}

	if cfg.Verbose {
		log.Println("Scan completed successfully.")
	}
}

func printHelp() {
	printBanner()
	fmt.Printf(`
Usage:
  tachyon --target <url> [options]
  tachyon --web [--bind <addr>] [--port <n>] [--web-token <tok>]
                                         Start the web UI (default: 127.0.0.1:8080)

Core Options:
  --target <url>           Target URL to scan (required), e.g. http://example.com
  --profile <n>            Scan profile: normal|safe|aggressive (default: normal)
  --threads <n>            Max worker concurrency across checks/endpoints (default: 50)
  --timeout <duration>     Total scan timeout, e.g. 30s, 2m, 5m (default: 30s)
  --output <format>        Output format: text|json|xml|csv|sarif|html (default: text)
  --verbose                Enable phase/config lifecycle logging
  --version                Print Tachyon version and exit

Scan Profile Shortcuts:
  -N                       Normal profile (baseline defaults)
  -S                       Safe profile (lower noise/risk)
  -A                       Aggressive profile (higher coverage/speed, enables searchsploit)

Performance / Safety Controls:
  --rps <float>            Global request rate limit (requests/sec). 0 disables.
  --max-requests <n>       Hard cap on total requests for this scan. 0 disables.

Detection Extensions:
  --signatures <paths>     Comma-separated signature pack paths (file/dir/glob)
  --discovery-db <paths>   Extra discovery path corpus (file/dir/glob, comma-separated)
  --searchsploit           Enrich findings with local searchsploit (enabled by default)
  --no-searchsploit        Disable searchsploit enrichment for this run

Authentication (Global):
  --auth-profile <name|path>  Reusable auth profile (builtin: api,browser-session or json/yaml file)
  --auth-header <k:v>         Add authenticated header (repeatable, high precedence)
  --cookie "<k=v; ...>"       Global Cookie header shortcut
  --cookie-file <path>        Load cookies from Netscape/curl cookie file
  --bearer-token <token>      Sets Authorization: Bearer <token>
  --auth-required             Fail fast when no auth header/cookie is configured

Web UI Options:
  --web                    Launch browser-based UI instead of CLI scan
  --bind <addr>            Web UI bind address (default: 127.0.0.1; use 0.0.0.0 only if firewalled)
  --port <n>               Web UI port (default: 8080)
  --web-token <token>      Auth token required for UI (auto-generated if not set)
  --web-no-auth            DANGEROUS: disable web UI auth (localhost dev only)
  --allow-private          Allow scanning RFC1918 / loopback / metadata targets via web UI

Guidance:
  - Scan only systems you are explicitly authorized to test.
  - Start with lower RPS and moderate thread count on fragile targets.
  - The web UI defaults to loopback and requires a token for safety.

Legacy Alias Support (selected options):
  -host / -url            Alias for --target
  -maxtime                Alias for timeout budget
  -Format                 Output format mapper (txt,csv,json,xml,htm,sqld,sql)
  -Add-header             Add request headers (repeatable)
  -followredirects        Enable redirect following
  -nocookies              Disable cookie jar
  -ssl / -nossl           Force/disable SSL scheme behavior
  -ipv4 / -ipv6           Force address family preference
  -port                   Target port override
  -vhost                  Override Host header
  -output                 Output file or format token
  -list-plugins           Print built-in check list
`)
}

func printPluginList() {
	fmt.Println("Built-in checks:")
	fmt.Println("  H-001/H-002  Header fingerprint checks")
	fmt.Println("  V-*          Version audit checks")
	fmt.Println("  C-001        Crawl seed extraction")
	fmt.Println("  D-001        Path discovery")
	fmt.Println("  G-001        Git exposure")
	fmt.Println("  S-001        SQL injection (error + differential)")
	fmt.Println("  S-002        Blind SQL injection (time-based)        [-A only]")
	fmt.Println("  X-001/X-010  XSS/reflection checks")
	fmt.Println("  T-001        Path traversal / LFI")
	fmt.Println("  R-001        Open redirect")
	fmt.Println("  I-001        Server-side template injection (SSTI)")
	fmt.Println("  C-002        OS command injection (time-based)       [-A only]")
	fmt.Println("  E-001        Searchsploit enrichment")
	fmt.Println("")
	fmt.Println("Custom checks:")
	fmt.Println("  Use --signatures to load YAML checks/templates.")
	fmt.Println("  Nuclei-template compatibility: see docs/NUCLEI_COMPAT.md")
}
