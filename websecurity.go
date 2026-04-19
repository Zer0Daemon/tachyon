// tachyon/websecurity.go
//
// Security hardening for the web UI:
//   - SSRF guard: validates scan targets against private / loopback / metadata ranges
//   - Auth middleware: token check via header or query param
//   - Structured options plumbed from main.go flags
//
// Add this file alongside webserver.go. Apply the patches described in
// webserver.patch.md to StartWebServer() and handleCreateScan().

package main

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// WebServerOptions carries runtime config from main.go into the web server.
type WebServerOptions struct {
	Bind         string // interface address, e.g. "127.0.0.1" or "0.0.0.0"
	Port         int    // TCP port
	Token        string // auth token; empty + NoAuth=false disables auth with a warning
	AllowPrivate bool   // permit scanning RFC1918 / loopback / metadata via web UI
	NoAuth       bool   // explicitly disable auth (for local dev)
}

// blockedMetadataIPs are well-known cloud metadata endpoints that should
// never be scannable through an unauthenticated web UI.
var blockedMetadataIPs = map[string]string{
	"169.254.169.254": "AWS/Azure/GCP instance metadata",
	"100.100.100.200": "Alibaba Cloud metadata",
	"fd00:ec2::254":   "AWS IPv6 metadata",
}

// validateWebTarget ensures a web-submitted target URL is safe to scan.
// Returns nil if the target is acceptable, or an error describing why not.
//
// When allowPrivate is true, private / loopback ranges are permitted
// (for local testing), but cloud metadata endpoints are ALWAYS blocked.
func validateWebTarget(raw string, allowPrivate bool) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return errors.New("target is required")
	}

	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported scheme %q (only http/https allowed)", u.Scheme)
	}

	host := u.Hostname()
	if host == "" {
		return errors.New("URL missing host")
	}

	// Resolve the host. If it's already a literal IP, LookupIP returns it as-is.
	ips, err := net.LookupIP(host)
	if err != nil {
		return fmt.Errorf("DNS lookup failed for %q: %w", host, err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("no IP addresses resolved for %q", host)
	}

	for _, ip := range ips {
		// Metadata endpoints are always blocked, even with --allow-private.
		if reason, isMeta := blockedMetadataIPs[ip.String()]; isMeta {
			return fmt.Errorf("blocked: %s is a cloud metadata endpoint (%s)", ip, reason)
		}
		if isRestrictedIP(ip) && !allowPrivate {
			return fmt.Errorf(
				"blocked: %q resolves to restricted range (%s); "+
					"pass --allow-private to scan internal targets",
				host, ip,
			)
		}
	}
	return nil
}

// isRestrictedIP returns true for loopback, private, link-local,
// unspecified, or multicast IPs. These are the "surprising" targets
// an unauthenticated web UI should not reach.
func isRestrictedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	return ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() ||
		ip.IsMulticast() ||
		ip.IsInterfaceLocalMulticast()
}

// authMiddleware wraps a handler with token authentication.
// The token can be supplied via the X-Tachyon-Token header (preferred)
// or a ?token= query parameter (fallback for browser form usage).
//
// If opts.NoAuth is true, requests pass through unchecked.
func authMiddleware(opts WebServerOptions, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if opts.NoAuth {
			next.ServeHTTP(w, r)
			return
		}
		if opts.Token == "" {
			http.Error(w, "web UI is misconfigured: no token set", http.StatusInternalServerError)
			return
		}
		supplied := r.Header.Get("X-Tachyon-Token")
		if supplied == "" {
			supplied = r.URL.Query().Get("token")
		}
		if supplied == "" {
			// Allow cookie as a last resort so a signed-in browser tab works.
			if c, err := r.Cookie("tachyon_token"); err == nil {
				supplied = c.Value
			}
		}
		if !constantTimeEqual(supplied, opts.Token) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="Tachyon Web UI"`)
			http.Error(w, "unauthorized: missing or invalid token", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// constantTimeEqual compares two strings without short-circuiting on
// mismatched lengths, avoiding timing oracles.
func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		// Still do a comparison to normalize timing somewhat.
		subtle.ConstantTimeCompare([]byte(a), []byte(a))
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}