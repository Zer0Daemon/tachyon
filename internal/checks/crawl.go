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

	"golang.org/x/net/html"

	"github.com/Zer0Daemon/tachyon/internal/engine"
	"github.com/Zer0Daemon/tachyon/internal/httpx"
	"github.com/Zer0Daemon/tachyon/internal/jsmine"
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
	// JSMining enables endpoint + parameter mining from inline
	// <script> blocks and same-origin JS bundles. Discovered URLs
	// are added to the endpoint set; parameter names are seeded into
	// types.GlobalParameters so the existing mutation system picks
	// them up. Off by default. See internal/jsmine.
	JSMining bool
	// Verbose emits per-page visit, extract, and enqueue events via
	// log.Printf. Off by default to keep the scanner output quiet.
	Verbose bool

	// MinedURLs is populated during RunSeeds when JSMining is on.
	// Holds the set of endpoints discovered exclusively through JS
	// mining (not via HTML link extraction). The scanner reads this
	// after RunSeeds returns and tags downstream findings on these
	// URLs with "source=js-mining".
	MinedURLs map[string]struct{}

	// MinedParams is populated during RunSeeds when JSMining is on.
	// Holds standalone parameter names harvested from JS object
	// literals — names that didn't appear inside a URL but are
	// likely request parameters. The scanner appends these to
	// types.GlobalParameters before Phase 2 so existing fuzzers
	// pick them up.
	MinedParams []string

	// MinedForms is populated during RunSeeds with each HTML form
	// discovered (action resolved to an absolute URL, method, input
	// names). The scanner reads this after RunSeeds returns and
	// converts entries with method=POST into mutate.Form so the
	// mutation engine produces synthetic POST URLs.
	MinedForms []ExtractedForm

	// MinedJSONBodies is populated during RunSeeds when JSMining is
	// on, from JS-mined HTTP calls whose method is non-GET (POST,
	// PUT, PATCH). Each entry pairs the called URL with the param
	// names captured near the call site (typically request body
	// keys). The scanner converts these into mutate.JSONBody.
	MinedJSONBodies []ExtractedJSONBody
}

// ExtractedForm is the public crawl view of one HTML form: the
// resolved (absolute) action URL, the form's HTTP method
// (lower-case per HTML spec), and the names of nested
// <input>/<textarea>/<select> elements.
type ExtractedForm struct {
	Action string
	Method string
	Fields []string
}

// ExtractedJSONBody is the public crawl view of one JS-mined HTTP
// call that likely sends a JSON request body. URL is absolute; Keys
// are object-literal keys captured near the call site.
type ExtractedJSONBody struct {
	URL  string
	Keys []string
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

// endpointLike scans JS/HTML for common API entrypoint shapes that
// aren't expressible as HTML link attributes (e.g. `/rest/products` in
// an inline fetch() call). HTML tag extraction goes through the DOM
// tokenizer in parseHTMLLinks — regex is kept only for these
// string-literal endpoints embedded in script bodies.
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
	// scriptOrigin tracks which page first introduced a given external
	// JS URL. Used by the JS-mining pass to enforce the per-page cap
	// (jsmine.MaxJSFilesPerPage) on how many bundles we fetch + scan.
	scriptOrigin := map[string]string{}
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

	// JS mining state. Only populated when c.JSMining is on. Tracks
	// which URLs came in via mining (so the scanner can tag findings
	// with source=js-mining), the per-page count of fetched JS files
	// (capped at jsmine.MaxJSFilesPerPage), and the per-page count of
	// mined endpoints (capped at jsmine.MaxEndpointsPerPage).
	minedURLs := map[string]struct{}{}
	minedParams := map[string]struct{}{}
	jsFilesScanned := map[string]int{}    // page URL -> JS files mined
	mineResult := func(res jsmine.Result, sourcePage string) {
		added := 0
		for _, ep := range res.Endpoints {
			if added >= jsmine.MaxEndpointsPerPage {
				break
			}
			u, err := url.Parse(ep.URL)
			if err != nil || u == nil {
				continue
			}
			if !sameHost(base, u) {
				continue
			}
			n := normalizeURL(u)
			if n == "" {
				continue
			}
			// Mark as mined regardless of whether addEndpoint
			// dedupes it — the existing endpointLike regex pass
			// also walks JS bodies, so most URLs are already in
			// seenEndpoints by the time we get here. We still
			// want them tagged with source=js-mining downstream.
			addEndpoint(u)
			if _, already := minedURLs[n]; !already {
				minedURLs[n] = struct{}{}
				added++
				if c.Verbose {
					log.Printf("Crawl:   js-mine %s (from %s)", n, sourcePage)
				}
			}
			// Non-GET HTTP calls (POST/PUT/PATCH/DELETE) detected
			// via fetch/axios/XHR plumbing typically carry a JSON
			// body. Surface them so the scanner can feed them into
			// mutate.JSONBody. Drop the query string from the URL
			// since JSON parameters live in the body, not the URL.
			method := strings.ToUpper(strings.TrimSpace(ep.Method))
			if method != "" && method != "GET" && method != "HEAD" && method != "OPTIONS" && len(ep.Params) > 0 {
				bodyURL := *u
				bodyURL.RawQuery = ""
				c.MinedJSONBodies = append(c.MinedJSONBodies, ExtractedJSONBody{
					URL:  bodyURL.String(),
					Keys: append([]string(nil), ep.Params...),
				})
			}
		}
		for _, p := range res.Params {
			if _, ok := minedParams[p]; ok {
				continue
			}
			minedParams[p] = struct{}{}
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

		// HTML extraction via a DOM tokenizer. The previous regex
		// implementation missed unquoted attributes and left HTML
		// entities (&amp;) in URLs; real-world pages exercised both.
		links, forms := parseHTMLLinks(body)

		for _, l := range links {
			raw := strings.TrimSpace(l.raw)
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
			if l.kind == "src" && looksLikeJS(resolved.Path) {
				js := normalizeURL(resolved)
				scripts = append(scripts, js)
				if _, ok := scriptOrigin[js]; !ok {
					scriptOrigin[js] = item.u
				}
			}
			// Only follow href-style links for crawl expansion, and
			// only when they stay on the same host. src attributes
			// point at assets/scripts, not navigation targets.
			if l.kind == "href" && item.depth < maxDepth && sameHost(base, resolved) && looksLikeNavigablePath(resolved.Path) {
				enqueue(normalizeURL(resolved), item.depth+1)
			}
		}

		for _, f := range forms {
			actionURL := f.action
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
			if len(f.inputs) > 0 {
				q := resolved.Query()
				for _, p := range f.inputs {
					if q.Get(p) == "" {
						q.Set(p, "tachyon-seed")
					}
				}
				resolved.RawQuery = q.Encode()
			}
			addEndpoint(resolved)
			if item.depth < maxDepth && strings.EqualFold(f.method, "get") && sameHost(base, resolved) && looksLikeNavigablePath(resolved.Path) {
				enqueue(normalizeURL(resolved), item.depth+1)
			}
			// Publish the form so the scanner can feed POST forms
			// into mutate.Form. We strip the seed-value query that
			// the URL pass added above so the action URL is the
			// canonical form target.
			if sameHost(base, resolved) && len(f.inputs) > 0 {
				actionAbs := *resolved
				actionAbs.RawQuery = ""
				c.MinedForms = append(c.MinedForms, ExtractedForm{
					Action: actionAbs.String(),
					Method: strings.ToLower(strings.TrimSpace(f.method)),
					Fields: append([]string(nil), f.inputs...),
				})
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

		// JS mining: inline <script> blocks on this page. External
		// JS files are mined separately below alongside the existing
		// endpoint-regex pass so we don't fetch each script twice.
		if c.JSMining {
			for _, scriptBody := range jsmine.ExtractInlineScripts(body) {
				res := jsmine.Mine(scriptBody, jsmine.Options{PageURL: pageBase})
				mineResult(res, item.u)
			}
		}
	}

	// JS bundle endpoint extraction. When --js-mining is on we also
	// run the structured jsmine extractor over each bundle (capped
	// per-page and skipping known library URLs / oversized files).
	for _, jsURL := range scripts {
		// Per-page cap on JS files we'll scan for mining purposes.
		// The endpoint-regex pass is cheap enough that we let it run
		// over every script; only the heavier mining is capped.
		page := scriptOrigin[jsURL]
		mineThis := c.JSMining
		if mineThis && jsmine.SkipScriptURL(jsURL) {
			mineThis = false
			if c.Verbose {
				log.Printf("Crawl:   js-mine skip %s (library)", jsURL)
			}
		}
		if mineThis && page != "" && jsFilesScanned[page] >= jsmine.MaxJSFilesPerPage {
			mineThis = false
			if c.Verbose {
				log.Printf("Crawl:   js-mine skip %s (per-page cap reached for %s)", jsURL, page)
			}
		}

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

		if mineThis {
			if len(rsp.Body) > jsmine.MaxJSBytes {
				if c.Verbose {
					log.Printf("Crawl:   js-mine skip %s (size %d > %d)", jsURL, len(rsp.Body), jsmine.MaxJSBytes)
				}
			} else {
				scriptBase, err := url.Parse(jsURL)
				if err != nil || scriptBase == nil {
					scriptBase = base
				}
				res := jsmine.Mine(body, jsmine.Options{PageURL: scriptBase})
				mineResult(res, jsURL)
				if page != "" {
					jsFilesScanned[page]++
				}
			}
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
		evidence := make([]types.Evidence, 0, len(discovered))
		for _, ep := range discovered {
			evidence = append(evidence, types.Evidence{URL: ep.URL})
		}
		findings = append(findings, types.Finding{
			VulnerabilityID: "C-001",
			Severity:        "INFO",
			Description:     fmt.Sprintf("Crawl extracted %d endpoint%s (pages=%d depth=%d)", len(discovered), pluralS(len(discovered)), pagesVisited, maxDepth),
			Request:         types.ScanRequest{URL: seeds[0].URL, Method: http.MethodGet},
			Verification:    types.Verification{Status: "verified", Confidence: 1.0, Method: "seed-extraction"},
			Evidence:        evidence,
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

	// Publish JS-mining state to public fields so the scanner can
	// (a) tag downstream vuln findings on mined URLs with
	// source=js-mining, and (b) merge mined param names into
	// types.GlobalParameters before Phase 2.
	if c.JSMining {
		c.MinedURLs = minedURLs
		if len(minedParams) > 0 {
			c.MinedParams = make([]string, 0, len(minedParams))
			for p := range minedParams {
				c.MinedParams = append(c.MinedParams, p)
			}
			sort.Strings(c.MinedParams)
		}
		if len(minedURLs) > 0 || len(c.MinedParams) > 0 {
			urls := make([]string, 0, len(minedURLs))
			for u := range minedURLs {
				urls = append(urls, u)
			}
			sort.Strings(urls)
			ev := make([]types.Evidence, 0, len(urls)+1)
			for _, u := range urls {
				ev = append(ev, types.Evidence{URL: u, Notes: "endpoint mined from JS"})
			}
			if len(c.MinedParams) > 0 {
				ev = append(ev, types.Evidence{
					Title:   "params",
					Snippet: strings.Join(c.MinedParams, ", "),
					Notes:   fmt.Sprintf("%d parameter name%s harvested from JS object literals", len(c.MinedParams), pluralS(len(c.MinedParams))),
				})
			}
			findings = append(findings, types.Finding{
				VulnerabilityID: "C-004",
				Severity:        "INFO",
				Description: fmt.Sprintf(
					"JS mining extracted %d endpoint%s and %d parameter name%s",
					len(urls), pluralS(len(urls)),
					len(c.MinedParams), pluralS(len(c.MinedParams)),
				),
				Request:      types.ScanRequest{URL: seeds[0].URL, Method: http.MethodGet},
				Verification: types.Verification{Status: "verified", Confidence: 1.0, Method: "source=js-mining"},
				Evidence:     ev,
			})
		}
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

// extractedLink is an href/src attribute captured from any element.
// kind is the attribute name ("href" or "src"); raw is the decoded
// attribute value (the tokenizer handles HTML entity decoding, so
// &amp; arrives as & — unlike the previous regex path).
type extractedLink struct {
	kind string
	raw  string
}

// extractedForm bundles one <form> with the input names that appear
// inside it. method defaults to "get" if the attribute is absent, per
// HTML spec.
type extractedForm struct {
	action string
	method string
	inputs []string
}

// parseHTMLLinks tokenizes the HTML body and returns every href/src
// attribute it sees plus one entry per <form> with the form's action,
// method, and the set of <input>/<textarea>/<select> names nested
// inside it. Using the tokenizer instead of a regex fixes two real
// bugs: unquoted attribute values (valid HTML5, missed by regex) and
// HTML entities like &amp; inside attribute values (regex returned the
// literal, which the server then misinterprets).
func parseHTMLLinks(body string) (links []extractedLink, forms []extractedForm) {
	z := html.NewTokenizer(strings.NewReader(body))
	// Track the currently open form by index so nested inputs attach
	// to the right entry. Index instead of pointer because appending
	// to `forms` may reallocate the underlying array.
	curForm := -1
	seenInput := map[string]bool{}
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			return
		}
		if tt == html.TextToken || tt == html.CommentToken || tt == html.DoctypeToken {
			continue
		}
		nameBytes, hasAttr := z.TagName()
		tag := string(nameBytes)

		if tt == html.EndTagToken {
			if tag == "form" {
				curForm = -1
				seenInput = map[string]bool{}
			}
			continue
		}

		// Collect attrs once — the tokenizer advances the attr cursor
		// on each call and we need to inspect several keys per tag.
		type kv struct{ k, v string }
		var attrs []kv
		for hasAttr {
			k, v, more := z.TagAttr()
			attrs = append(attrs, kv{string(k), string(v)})
			hasAttr = more
		}

		switch tag {
		case "form":
			f := extractedForm{method: "get"}
			for _, a := range attrs {
				switch a.k {
				case "action":
					f.action = strings.TrimSpace(a.v)
				case "method":
					f.method = strings.ToLower(strings.TrimSpace(a.v))
				}
			}
			forms = append(forms, f)
			if tt == html.StartTagToken {
				curForm = len(forms) - 1
				seenInput = map[string]bool{}
			}
		case "input", "textarea", "select":
			for _, a := range attrs {
				if a.k != "name" {
					continue
				}
				n := strings.TrimSpace(a.v)
				if n == "" || seenInput[n] {
					continue
				}
				seenInput[n] = true
				if curForm >= 0 {
					forms[curForm].inputs = append(forms[curForm].inputs, n)
				}
			}
		}

		// href/src is tag-agnostic — collect from every element the
		// same way the old regex did.
		for _, a := range attrs {
			if (a.k == "href" || a.k == "src") && a.v != "" {
				links = append(links, extractedLink{kind: a.k, raw: a.v})
			}
		}
	}
}

