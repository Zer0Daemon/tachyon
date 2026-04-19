// Package scope provides in-scope / out-of-scope filtering for the
// scanner. A scope file is a small YAML document that lets a pentester
// declare exactly what they're authorised to test:
//
//   in_scope:
//     - "*.example.com"
//     - "api.example.net"
//   out_of_scope:
//     - "admin.example.com/billing/*"
//     - "*.example.com/logout"
//   authenticated_params:
//     - "session_token"
//     - "csrf_token"
//   auth_required_paths:
//     - "/api/*"
//
// Host patterns support a single leading wildcard ("*.example.com")
// or a bare hostname match. Path patterns use glob-style "*" at the
// end, matching any suffix. Both host and path rules combine: a URL
// is in scope iff its host matches some in_scope rule and neither
// the host nor the path+host matches any out_of_scope rule.
//
// A nil *Scope (returned when no --scope flag is passed) accepts
// every URL — callers need no special casing.
package scope

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// Scope holds a compiled scope policy. Create one with Load.
type Scope struct {
	inHosts     []hostPattern
	outHosts    []hostPattern
	outPaths    []pathPattern
	authedParams map[string]struct{}
	authPaths   []pathPattern
}

// File is the on-disk YAML shape.
type File struct {
	InScope             []string `yaml:"in_scope"`
	OutOfScope          []string `yaml:"out_of_scope"`
	AuthenticatedParams []string `yaml:"authenticated_params"`
	AuthRequiredPaths   []string `yaml:"auth_required_paths"`
}

// hostPattern is either a literal host or a *.suffix wildcard.
type hostPattern struct {
	literal  string // empty when wildcard
	suffix   string // e.g. ".example.com" for "*.example.com"
	wildcard bool
}

// pathPattern matches a host+path combination. Host part follows
// hostPattern rules; path part supports trailing "*" glob.
type pathPattern struct {
	host   hostPattern
	path   string // without trailing star
	prefix bool   // true if the pattern ended in *
}

// Load reads and compiles a scope file from disk. Returns (nil, nil)
// when path is empty — callers can treat a nil Scope as "no scoping".
func Load(path string) (*Scope, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read scope file %s: %w", path, err)
	}
	var f File
	if err := yaml.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("parse scope file %s: %w", path, err)
	}
	return Compile(f)
}

// Compile turns a parsed File into a working Scope.
func Compile(f File) (*Scope, error) {
	if len(f.InScope) == 0 && len(f.OutOfScope) == 0 {
		return nil, errors.New("scope file declares neither in_scope nor out_of_scope rules")
	}
	s := &Scope{
		authedParams: map[string]struct{}{},
	}
	for _, raw := range f.InScope {
		hp, pp, err := parsePattern(raw)
		if err != nil {
			return nil, fmt.Errorf("in_scope %q: %w", raw, err)
		}
		if pp != nil {
			// A path pattern in `in_scope` is legal but rare —
			// we just stash it as host for inclusion.
			s.inHosts = append(s.inHosts, pp.host)
			continue
		}
		s.inHosts = append(s.inHosts, *hp)
	}
	for _, raw := range f.OutOfScope {
		hp, pp, err := parsePattern(raw)
		if err != nil {
			return nil, fmt.Errorf("out_of_scope %q: %w", raw, err)
		}
		if pp != nil {
			s.outPaths = append(s.outPaths, *pp)
			continue
		}
		s.outHosts = append(s.outHosts, *hp)
	}
	for _, p := range f.AuthenticatedParams {
		p = strings.TrimSpace(p)
		if p != "" {
			s.authedParams[strings.ToLower(p)] = struct{}{}
		}
	}
	for _, raw := range f.AuthRequiredPaths {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		// These paths don't have a host portion — store with empty host.
		pat := pathPattern{host: hostPattern{}, path: strings.TrimSuffix(raw, "*"), prefix: strings.HasSuffix(raw, "*")}
		s.authPaths = append(s.authPaths, pat)
	}
	return s, nil
}

// Allowed returns true if the given URL is in scope. Nil Scope allows
// everything.
func (s *Scope) Allowed(rawURL string) bool {
	if s == nil {
		return true
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	path := u.Path
	if path == "" {
		path = "/"
	}

	// 1. Explicit host exclusion wins outright.
	for _, hp := range s.outHosts {
		if hp.matchHost(host) {
			return false
		}
	}
	// 2. Path exclusion.
	for _, pp := range s.outPaths {
		if pp.match(host, path) {
			return false
		}
	}
	// 3. Must be in at least one in_scope host.
	if len(s.inHosts) == 0 {
		// If only out_of_scope rules are defined, fall through to accept.
		return true
	}
	for _, hp := range s.inHosts {
		if hp.matchHost(host) {
			return true
		}
	}
	return false
}

// IsAuthenticatedParam reports whether a parameter name should be
// treated as authentication material (so payload-mutation checks
// avoid replacing it). Case-insensitive.
func (s *Scope) IsAuthenticatedParam(name string) bool {
	if s == nil {
		return false
	}
	_, ok := s.authedParams[strings.ToLower(strings.TrimSpace(name))]
	return ok
}

// RequiresAuth reports whether the given URL falls under an
// auth_required_paths rule. Callers use this to skip targets when
// no auth is configured, instead of scanning them anonymously.
func (s *Scope) RequiresAuth(rawURL string) bool {
	if s == nil {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	path := u.Path
	if path == "" {
		path = "/"
	}
	for _, pp := range s.authPaths {
		if pp.prefix && strings.HasPrefix(path, pp.path) {
			return true
		}
		if !pp.prefix && path == pp.path {
			return true
		}
	}
	return false
}

// Summary returns a short human-readable description of the loaded
// scope, for startup banner purposes.
func (s *Scope) Summary() string {
	if s == nil {
		return "no scope restrictions"
	}
	return fmt.Sprintf("in=%d out-host=%d out-path=%d auth-params=%d auth-paths=%d",
		len(s.inHosts), len(s.outHosts), len(s.outPaths),
		len(s.authedParams), len(s.authPaths))
}

// ---------------------------------------------------------------------------
// Pattern parsing + matching
// ---------------------------------------------------------------------------

// parsePattern splits a raw string into (hostPattern, pathPattern).
// If the pattern contains a '/', the slash and everything after it is
// treated as a path pattern (with trailing * treated as prefix).
// Otherwise the whole thing is a host pattern.
func parsePattern(raw string) (*hostPattern, *pathPattern, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil, errors.New("empty pattern")
	}
	// Strip scheme if the user accidentally included one.
	raw = strings.TrimPrefix(raw, "https://")
	raw = strings.TrimPrefix(raw, "http://")

	if i := strings.Index(raw, "/"); i >= 0 {
		hostPart := raw[:i]
		pathPart := raw[i:]
		hp, err := parseHost(hostPart)
		if err != nil {
			return nil, nil, err
		}
		pp := pathPattern{
			host:   *hp,
			path:   strings.TrimSuffix(pathPart, "*"),
			prefix: strings.HasSuffix(pathPart, "*"),
		}
		return nil, &pp, nil
	}
	hp, err := parseHost(raw)
	if err != nil {
		return nil, nil, err
	}
	return hp, nil, nil
}

func parseHost(raw string) (*hostPattern, error) {
	raw = strings.TrimSpace(strings.ToLower(raw))
	if raw == "" {
		return nil, errors.New("empty host")
	}
	if strings.HasPrefix(raw, "*.") {
		suffix := raw[1:] // keep the leading dot
		return &hostPattern{suffix: suffix, wildcard: true}, nil
	}
	if strings.Contains(raw, "*") {
		return nil, fmt.Errorf("wildcard only supported as leading label (%q)", raw)
	}
	return &hostPattern{literal: raw}, nil
}

func (hp hostPattern) matchHost(host string) bool {
	if hp.wildcard {
		// "*.example.com" matches "foo.example.com" AND "example.com".
		return strings.HasSuffix(host, hp.suffix) || host == strings.TrimPrefix(hp.suffix, ".")
	}
	return hp.literal == host
}

func (pp pathPattern) match(host, path string) bool {
	// Empty host = path-only rule (auth_required_paths case).
	if pp.host.literal == "" && !pp.host.wildcard {
		// Pure path match.
	} else if !pp.host.matchHost(host) {
		return false
	}
	if pp.prefix {
		return strings.HasPrefix(path, pp.path)
	}
	return path == pp.path
}
