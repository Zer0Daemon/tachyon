package checks

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/Zer0Daemon/tachyon/internal/engine"
	"github.com/Zer0Daemon/tachyon/internal/httpx"
	"github.com/Zer0Daemon/tachyon/types"
)

// CrawlSeeds is a lightweight SPA bootstrapper:
// - fetch the base page
// - extract obvious absolute/relative URLs from HTML
// - probe common API entrypoints used by SPAs (e.g. Juice Shop's /rest/*)
type CrawlSeeds struct {
	MaxDepth int
	MaxPages int
	// EmailHarvest enables the regex-based email scraper that runs
	// over already-fetched HTML/JS bundles. Off by default so existing
	// callers get the original crawler behavior.
	EmailHarvest bool
	// Verbose emits per-page visit, extract, and enqueue events via
	// log.Printf. Off by default to keep the scanner output quiet.
	Verbose bool
}

func NewCrawlSeeds() *CrawlSeeds {
	return &CrawlSeeds{
		MaxDepth: 2,
		MaxPages: 40,
	}
}

// NewCrawlSeedsWithLevel returns a CrawlSeeds tuned to one of the
// four documented levels. Level 0 is treated as "standard" (same as
// level 2) so callers can pass an unset config through safely.
//
//	1  shallow  depth=1   pages=10    quick look
//	2  standard depth=2   pages=40    default for most profiles
//	3  deep     depth=4   pages=200   thorough but bounded
//	4  full     depth=999 pages=10000 exhaustive same-host crawl (-A default)
func NewCrawlSeedsWithLevel(level int) *CrawlSeeds {
	switch level {
	case 1:
		return &CrawlSeeds{MaxDepth: 1, MaxPages: 10}
	case 3:
		return &CrawlSeeds{MaxDepth: 4, MaxPages: 200}
	case 4:
		return &CrawlSeeds{MaxDepth: 999, MaxPages: 10000}
	default:
		// 0 or 2
		return &CrawlSeeds{MaxDepth: 2, MaxPages: 40}
	}
}

func (c *CrawlSeeds) ID() string          { return "C-001" }
func (c *CrawlSeeds) Name() string        { return "Crawl Seeds" }
func (c *CrawlSeeds) Description() string { return "Extracts endpoints from HTML and probes common API seeds" }

var hrefLike = regexp.MustCompile(`(?i)(href|src)\s*=\s*["']([^"']+)["']`)
var formLike = regexp.MustCompile(`(?is)<form[^>]*>.*?</form>`)
var actionLike = regexp.MustCompile(`(?i)action\s*=\s*["']([^"']+)["']`)
var methodLike = regexp.MustCompile(`(?i)method\s*=\s*["']([^"']+)["']`)
var inputNameLike = regexp.MustCompile(`(?i)<(?:input|textarea|select)[^>]*name\s*=\s*["']([^"']+)["']`)
var endpointLike = regexp.MustCompile(`(?i)(/rest/[^"'\\s<>]+|/api/[^"'\\s<>]+|/graphql\\b|/swagger\\.json\\b|/openapi\\.json\\b)`)

// emailLike is deliberately permissive — we post-filter matches through
// looksLikeEmail to drop asset filenames like sprite@2x.png that slip past
// a naive regex.
var emailLike = regexp.MustCompile(`(?i)[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}`)

func (c *CrawlSeeds) Run(ctx context.Context, client *httpx.Client, ep engine.Endpoint) ([]types.Finding, []engine.Endpoint, error) {
	return c.RunSeeds(ctx, client, []engine.Endpoint{ep})
}

// RunSeeds crawls every supplied seed with a single shared queue and
// visited set. The base URL and any wordlist-derived seeds are all
// enqueued at depth 0 and crawled equally — links extracted from any
// page are globally enqueued, so crawling is not restricted to a
// single branch under the seed that introduced them.
func (c *CrawlSeeds) RunSeeds(ctx context.Context, client *httpx.Client, seeds []engine.Endpoint) ([]types.Finding, []engine.Endpoint, error) {
	if len(seeds) == 0 {
		return nil, nil, nil
	}
	base, err := url.Parse(seeds[0].URL)
	if err != nil || base == nil {
		return nil, nil, nil
	}

	discovered := make([]engine.Endpoint, 0, 128)
	scripts := make([]string, 0, 32)
	seenEndpoints := map[string]struct{}{}
	addEndpoint := func(u *url.URL) {
		if u == nil || !sameHost(base, u) {
			return
		}
		s := normalizeURL(u)
		if s == "" {
			return
		}
		if _, ok := seenEndpoints[s]; ok {
			return
		}
		seenEndpoints[s] = struct{}{}
		discovered = append(discovered, engine.Endpoint{URL: s})
		if c.Verbose {
			log.Printf("Crawl:   extract %s", s)
		}
	}

	emails := map[string]string{} // email -> first URL it was seen on
	addEmail := func(raw, source string) {
		if !c.EmailHarvest {
			return
		}
		e := strings.ToLower(strings.TrimSpace(raw))
		e = strings.TrimPrefix(e, "mailto:")
		if i := strings.IndexAny(e, "?#"); i >= 0 {
			e = e[:i]
		}
		if !looksLikeEmail(e) {
			return
		}
		if _, ok := emails[e]; !ok {
			emails[e] = source
		}
	}
	scanForEmails := func(body, source string) {
		if !c.EmailHarvest {
			return
		}
		for _, m := range emailLike.FindAllString(body, -1) {
			addEmail(m, source)
		}
	}

	type queueItem struct {
		u     string
		depth int
	}
	seenPages := map[string]struct{}{}
	queue := make([]queueItem, 0, len(seeds))
	enqueued := map[string]struct{}{}
	enqueue := func(raw string, depth int) {
		if raw == "" {
			return
		}
		if _, ok := enqueued[raw]; ok {
			return
		}
		enqueued[raw] = struct{}{}
		queue = append(queue, queueItem{u: raw, depth: depth})
		if c.Verbose {
			log.Printf("Crawl:   enqueue %s (depth=%d)", raw, depth)
		}
	}
	for _, s := range seeds {
		u, err := url.Parse(s.URL)
		if err != nil || u == nil {
			continue
		}
		if !sameHost(base, u) {
			continue
		}
		enqueue(normalizeURL(u), 0)
	}
	if len(queue) == 0 {
		return nil, nil, nil
	}
	pagesVisited := 0
	maxDepth := c.MaxDepth
	if maxDepth <= 0 {
		maxDepth = 2
	}
	maxPages := c.MaxPages
	if maxPages <= 0 {
		maxPages = 40
	}

	for len(queue) > 0 && pagesVisited < maxPages {
		item := queue[0]
		queue = queue[1:]
		if _, ok := seenPages[item.u]; ok {
			continue
		}
		seenPages[item.u] = struct{}{}

		rsp, err := client.Get(ctx, item.u)
		if err != nil || len(rsp.Body) == 0 {
			continue
		}
		pagesVisited++
		body := string(rsp.Body)
		ct := strings.ToLower(rsp.Header.Get("Content-Type"))
		isHTML := strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml")
		if c.Verbose {
			log.Printf("Crawl: visit %s (depth=%d status=%d html=%v)", item.u, item.depth, rsp.StatusCode, isHTML)
		}
		if !isHTML {
			continue
		}

		scanForEmails(body, item.u)

		// Resolve relative URLs against the page we actually fetched,
		// not the seed URL — otherwise links on deeper pages resolve
		// against the wrong directory (e.g. "foo" on /a/b/page would
		// resolve to /foo instead of /a/b/foo).
		pageBase, err := url.Parse(item.u)
		if err != nil || pageBase == nil {
			pageBase = base
		}

		// href/src extraction
		for _, m := range hrefLike.FindAllStringSubmatch(body, -1) {
			if len(m) < 3 {
				continue
			}
			raw := strings.TrimSpace(m[2])
			if raw == "" || strings.HasPrefix(raw, "javascript:") {
				continue
			}
			if strings.HasPrefix(strings.ToLower(raw), "mailto:") {
				addEmail(raw, item.u)
				continue
			}
			u, err := url.Parse(raw)
			if err != nil {
				continue
			}
			resolved := pageBase.ResolveReference(u)
			if resolved.Scheme != "http" && resolved.Scheme != "https" {
				continue
			}
			resolved.Fragment = ""
			addEndpoint(resolved)
			isHref := strings.EqualFold(m[1], "href")
			isSrc := strings.EqualFold(m[1], "src")
			if isSrc && looksLikeJS(resolved.Path) {
				scripts = append(scripts, normalizeURL(resolved))
			}
			// Only follow href-style links for crawl expansion, and
			// only when they stay on the same host. src attributes
			// point at assets/scripts, not navigation targets.
			if isHref && item.depth < maxDepth && sameHost(base, resolved) && looksLikeNavigablePath(resolved.Path) {
				enqueue(normalizeURL(resolved), item.depth+1)
			}
		}

		// Form/action extraction with parameter harvesting.
		for _, fm := range formLike.FindAllString(body, -1) {
			actionURL, method := parseFormMeta(fm)
			if actionURL == "" {
				actionURL = item.u
			}
			u, err := url.Parse(actionURL)
			if err != nil {
				continue
			}
			resolved := pageBase.ResolveReference(u)
			if resolved.Scheme != "http" && resolved.Scheme != "https" {
				continue
			}
			resolved.Fragment = ""
			params := parseFormInputNames(fm)
			if len(params) > 0 {
				q := resolved.Query()
				for _, p := range params {
					if q.Get(p) == "" {
						q.Set(p, "tachyon-seed")
					}
				}
				resolved.RawQuery = q.Encode()
			}
			addEndpoint(resolved)
			if item.depth < maxDepth && strings.EqualFold(method, "get") && sameHost(base, resolved) && looksLikeNavigablePath(resolved.Path) {
				enqueue(normalizeURL(resolved), item.depth+1)
			}
		}

		// Inline endpoint extraction for SPA bootstraps.
		for _, hit := range endpointLike.FindAllString(body, -1) {
			rel, err := url.Parse(hit)
			if err != nil {
				continue
			}
			addEndpoint(pageBase.ResolveReference(rel))
		}
	}

	// JS bundle endpoint extraction.
	for _, jsURL := range scripts {
		rsp, err := client.Get(ctx, jsURL)
		if err != nil || len(rsp.Body) == 0 {
			continue
		}
		body := string(rsp.Body)
		scanForEmails(body, jsURL)
		for _, hit := range endpointLike.FindAllString(body, -1) {
			rel, err := url.Parse(hit)
			if err != nil {
				continue
			}
			addEndpoint(base.ResolveReference(rel))
		}
	}

	// Probe common SPA/API seeds.
	apiSeeds := []string{
		"/robots.txt",
		"/sitemap.xml",
		"/api",
		"/api/",
		"/rest",
		"/rest/",
		"/rest/products/search?q=test",
		"/rest/admin/application-configuration",
		"/graphql",
		"/swagger",
		"/swagger.json",
		"/openapi.json",
	}
	for _, p := range apiSeeds {
		rel, err := url.Parse(p)
		if err != nil {
			continue
		}
		resolved := base.ResolveReference(rel)

		// keep scope: same origin
		if !sameHost(base, resolved) {
			continue
		}

		u := resolved.String()
		rsp, err := client.Get(ctx, u)
		if err != nil {
			continue
		}
		if rsp.StatusCode == http.StatusOK || rsp.StatusCode == http.StatusUnauthorized || rsp.StatusCode == http.StatusForbidden {
			discovered = append(discovered, engine.Endpoint{URL: u})
		}
	}

	findings := make([]types.Finding, 0, 2)
	if len(discovered) > 0 {
		sort.Slice(discovered, func(i, j int) bool { return discovered[i].URL < discovered[j].URL })
		findings = append(findings, types.Finding{
			VulnerabilityID: "C-001",
			Severity:        "INFO",
			Description:     fmt.Sprintf("Crawl extracted additional endpoints (pages=%d depth=%d)", pagesVisited, maxDepth),
			Request:         types.ScanRequest{URL: seeds[0].URL, Method: http.MethodGet},
			Verification:    types.Verification{Status: "verified", Confidence: 1.0, Method: "seed-extraction"},
		})
	}

	if len(emails) > 0 {
		addrs := make([]string, 0, len(emails))
		for e := range emails {
			addrs = append(addrs, e)
		}
		sort.Strings(addrs)
		evidence := make([]types.Evidence, 0, len(addrs))
		for _, e := range addrs {
			evidence = append(evidence, types.Evidence{
				Title:   e,
				URL:     emails[e],
				Snippet: e,
				Notes:   "first seen on " + emails[e],
			})
		}
		findings = append(findings, types.Finding{
			VulnerabilityID: "C-003",
			Severity:        "INFO",
			Description:     fmt.Sprintf("Harvested %d email address%s from crawled content", len(addrs), pluralS(len(addrs))),
			Request:         types.ScanRequest{URL: seeds[0].URL, Method: http.MethodGet},
			Verification:    types.Verification{Status: "verified", Confidence: 1.0, Method: "regex-scrape"},
			Evidence:        evidence,
		})
	}

	if len(findings) == 0 && len(discovered) == 0 {
		return nil, nil, nil
	}
	return findings, discovered, nil
}

// looksLikeEmail post-filters permissive regex matches. Rejects strings that
// look like versioned asset filenames (foo@2x.png), malformed addresses, and
// common non-email shapes that the regex happens to match.
func looksLikeEmail(e string) bool {
	at := strings.IndexByte(e, '@')
	if at <= 0 || at == len(e)-1 {
		return false
	}
	if strings.IndexByte(e[at+1:], '@') >= 0 {
		return false
	}
	local, domain := e[:at], e[at+1:]
	if local == "" || domain == "" {
		return false
	}
	dot := strings.LastIndexByte(domain, '.')
	if dot <= 0 || dot == len(domain)-1 {
		return false
	}
	tld := strings.ToLower(domain[dot+1:])
	if len(tld) < 2 {
		return false
	}
	for _, c := range tld {
		if c < 'a' || c > 'z' {
			return false
		}
	}
	switch tld {
	case "png", "jpg", "jpeg", "gif", "svg", "webp", "ico",
		"css", "js", "mjs", "map",
		"woff", "woff2", "ttf", "eot", "otf",
		"mp4", "webm", "mp3", "wav":
		return false
	}
	return true
}

func pluralS(n int) string {
	if n == 1 {
		return ""
	}
	return "es"
}

func sameHost(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	if !strings.EqualFold(a.Scheme, b.Scheme) {
		return false
	}
	return strings.EqualFold(hostNoDefaultPort(a), hostNoDefaultPort(b))
}

// hostNoDefaultPort returns u.Host with the scheme's default port
// stripped, so "host" and "host:80" (http) or "host:443" (https) compare
// equal. Without this, a base URL the config layer pinned to :80 would
// treat every extracted href (which inherits no explicit port from the
// resolver) as off-host and drop it.
func hostNoDefaultPort(u *url.URL) string {
	h := u.Host
	switch strings.ToLower(u.Scheme) {
	case "http":
		h = strings.TrimSuffix(h, ":80")
	case "https":
		h = strings.TrimSuffix(h, ":443")
	}
	return h
}

// normalizeURL produces a stable string form for deduplication. It strips
// fragments (which never hit the wire), lowercases scheme and host, and
// drops default ports — so /page, /page#top, HTTP://HOST/page, and
// http://host:80/page all collapse to one entry.
func normalizeURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	n := *u
	n.Fragment = ""
	n.Scheme = strings.ToLower(n.Scheme)
	host := strings.ToLower(n.Host)
	if (n.Scheme == "http" && strings.HasSuffix(host, ":80")) ||
		(n.Scheme == "https" && strings.HasSuffix(host, ":443")) {
		host = host[:strings.LastIndex(host, ":")]
	}
	n.Host = host
	return n.String()
}

func looksLikeJS(path string) bool {
	p := strings.ToLower(path)
	return strings.HasSuffix(p, ".js") || strings.Contains(p, ".js?")
}

func looksLikeNavigablePath(path string) bool {
	p := strings.ToLower(path)
	for _, ext := range []string{".css", ".jpg", ".jpeg", ".png", ".gif", ".svg", ".woff", ".woff2", ".ttf", ".ico", ".pdf", ".zip"} {
		if strings.HasSuffix(p, ext) {
			return false
		}
	}
	return true
}

func parseFormMeta(formHTML string) (action string, method string) {
	method = "get"
	if m := actionLike.FindStringSubmatch(formHTML); len(m) > 1 {
		action = strings.TrimSpace(m[1])
	}
	if m := methodLike.FindStringSubmatch(formHTML); len(m) > 1 {
		method = strings.ToLower(strings.TrimSpace(m[1]))
	}
	return action, method
}

func parseFormInputNames(formHTML string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, m := range inputNameLike.FindAllStringSubmatch(formHTML, -1) {
		if len(m) < 2 {
			continue
		}
		n := strings.TrimSpace(m[1])
		if n == "" {
			continue
		}
		if _, ok := seen[n]; ok {
			continue
		}
		seen[n] = struct{}{}
		out = append(out, n)
	}
	return out
}

