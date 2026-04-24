// S-003 — Server-Side Request Forgery (lightweight).
//
// Targets URL-fetcher parameters with a small, controlled payload set:
//
//   http://127.0.0.1          (loopback IP)
//   http://localhost          (loopback hostname)
//   http://169.254.169.254    (cloud metadata IP)
//   http://<oob>              (out-of-band confirmation)
//
// Detection signals (both passive on the response we already fetch):
//
//   1. OOB callback (async) — a DNS or HTTP interaction on the minted
//      OOB domain proves the backend fetcher resolved our URL. Emitted
//      by the existing OOB collector as OOB-001; S-003 itself fires
//      the payload and returns without waiting.
//
//   2. Server-side connection error fragments in the response body
//      ("connection refused", "ECONNREFUSED", "dial tcp", etc.) combined
//      with the payload's host appearing in the body. The combination
//      distinguishes a real backend fetch from simple parameter
//      reflection. One signal alone is not enough.
//
// Explicit non-goals for this first pass (per spec):
//
//   - No private RFC1918 ranges (10.x, 192.168.x, 172.16.x). "Lightweight
//     and controlled" — we only try the targets the spec names.
//   - No scheme fuzzing (gopher://, file://). Out of scope.
//   - No DNS-rebinding payloads. Out of scope.
//
// Distinct from SS-001 (cloud metadata SSRF), which looks for metadata
// response fingerprints. S-003 catches the broader "backend fetches
// arbitrary URLs" case where the response does NOT echo content — most
// commonly because the server returns an error page when the fetch
// fails. Both checks can fire on the same endpoint; chain discovery
// correlates them.

package checks

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/Zer0Daemon/tachyon/internal/engine"
	"github.com/Zer0Daemon/tachyon/internal/httpx"
	"github.com/Zer0Daemon/tachyon/internal/oob"
	"github.com/Zer0Daemon/tachyon/types"
)

type SSRF struct{}

func NewSSRF() *SSRF { return &SSRF{} }

func (s *SSRF) ID() string          { return "S-003" }
func (s *SSRF) Name() string        { return "SSRF" }
func (s *SSRF) Description() string { return "Probes URL-fetcher params for loopback and metadata SSRF" }

// ssrfTarget describes one injection probe. Host is the fragment we
// expect to see echoed in error messages when the fetch actually
// happens on the backend.
type ssrfTarget struct {
	url   string
	host  string // substring we look for alongside a connect-error fragment
	label string // surfaces in the finding description and evidence
}

var ssrfTargets = []ssrfTarget{
	{url: "http://127.0.0.1/", host: "127.0.0.1", label: "loopback-ipv4"},
	{url: "http://localhost/", host: "localhost", label: "loopback-hostname"},
	{url: "http://169.254.169.254/", host: "169.254.169.254", label: "cloud-metadata"},
}

// connectErrorFragments are the error-message substrings we accept as
// evidence that the server attempted a fetch. Kept short and specific.
// Matching is case-insensitive (we lower-case the body once at probe
// time).
var connectErrorFragments = []string{
	"connection refused",
	"econnrefused",
	"connection reset",
	"econnreset",
	"no route to host",
	"ehostunreach",
	"network is unreachable",
	"enetunreach",
	"failed to connect",
	"could not connect",
	"could not resolve",
	"getaddrinfo",
	"name or service not known",
	"name resolution",
	"dial tcp",             // Go
	"upstream connect error", // envoy / nginx-like proxies
	"curl: (7)",              // curl "couldn't connect"
	"curl: (6)",              // curl "couldn't resolve"
}

// maxFetcherParamsPerEndpoint caps the params S-003 exercises per
// endpoint so the check stays lightweight. 2 fetcher-looking params
// × 4 probes (3 targets + 1 OOB) = 8 requests per endpoint, bounded.
const maxFetcherParamsPerEndpoint = 2

func (s *SSRF) Run(ctx context.Context, client *httpx.Client, ep engine.Endpoint) ([]types.Finding, []engine.Endpoint, error) {
	base, err := url.Parse(ep.URL)
	if err != nil {
		return nil, nil, nil
	}

	// Prefer params whose names suggest URL fetching. Other params are
	// skipped — running this on every query key would balloon request
	// count without adding signal.
	all := ExtractParams(base)
	fetcherParams := make([]Param, 0, maxFetcherParamsPerEndpoint)
	for _, p := range all {
		if paramSuggestsFetcher(p.Name) {
			fetcherParams = append(fetcherParams, p)
		}
		if len(fetcherParams) >= maxFetcherParamsPerEndpoint {
			break
		}
	}
	if len(fetcherParams) == 0 {
		return nil, nil, nil
	}

	var findings []types.Finding
	for _, p := range fetcherParams {
		if ctx.Err() != nil {
			return findings, nil, nil
		}
		// Fire OOB first — callbacks land asynchronously as OOB-001.
		s.fireOOB(ctx, client, base, p.Name)

		// Probe each loopback / metadata target. Stop at the first hit
		// per param to keep the request count bounded.
		for _, tgt := range ssrfTargets {
			if ctx.Err() != nil {
				return findings, nil, nil
			}
			if f, hit := s.probeTarget(ctx, client, base, p.Name, tgt); hit {
				findings = append(findings, f)
				break
			}
		}
	}
	return findings, nil, nil
}

func (s *SSRF) fireOOB(ctx context.Context, client *httpx.Client, base *url.URL, param string) {
	provider := client.OOB()
	if provider == nil || !provider.Enabled() {
		return
	}
	payload, ok := oob.MintFor(provider, oob.Context{
		CheckID: "S-003",
		URL:     base.String(),
		Method:  http.MethodGet,
		Param:   param,
	})
	if !ok {
		return
	}
	u := *base
	q := u.Query()
	q.Set(param, payload.URL)
	q.Set("_tachyon", randomHex(6))
	u.RawQuery = q.Encode()
	_, _ = client.Get(ctx, u.String())
}

// probeTarget sends one injected request and evaluates the response for
// backend-fetch signals. Returns (finding, true) only when we have
// evidence — host mentioned alongside a connect error — that the
// server-side fetcher attempted to reach our payload host.
func (s *SSRF) probeTarget(ctx context.Context, client *httpx.Client, base *url.URL, param string, tgt ssrfTarget) (types.Finding, bool) {
	u := *base
	q := u.Query()
	q.Set(param, tgt.url)
	q.Set("_tachyon", randomHex(6))
	u.RawQuery = q.Encode()

	rsp, err := client.Get(ctx, u.String())
	if err != nil || rsp == nil {
		return types.Finding{}, false
	}

	body := string(rsp.Body)
	lower := strings.ToLower(body)

	// The host substring alone is not enough — parameters are often
	// reflected unchanged onto error pages. Requiring a connection-error
	// fragment alongside the host eliminates the common reflection case.
	hostEchoed := strings.Contains(lower, strings.ToLower(tgt.host))
	var fragmentHit string
	for _, frag := range connectErrorFragments {
		if strings.Contains(lower, frag) {
			fragmentHit = frag
			break
		}
	}
	if !hostEchoed || fragmentHit == "" {
		return types.Finding{}, false
	}

	return types.Finding{
		VulnerabilityID: "S-003",
		Severity:        "HIGH",
		Description:     fmt.Sprintf("SSRF via %s: server-side fetcher reached %s (param=%s)", tgt.label, tgt.host, param),
		Remediation: "Validate URLs supplied to server-side fetchers against an allow-list of " +
			"approved hosts. Reject loopback (127.0.0.0/8, ::1) and link-local (169.254.0.0/16) " +
			"destinations at the app layer, and run fetchers inside a network namespace that has " +
			"no route to internal services. Disable redirect-following or re-validate the final " +
			"destination after each redirect.",
		Request:      types.ScanRequest{URL: u.String(), Method: http.MethodGet, InjectedParam: param},
		HTTPResponse: rsp.Body,
		Verification: types.Verification{
			Status:     "verified",
			Confidence: 0.85,
			Method:     "connect-error-echo",
		},
		Evidence: []types.Evidence{{
			Step:       "trigger",
			Title:      "SSRF",
			URL:        u.String(),
			StatusCode: rsp.StatusCode,
			Snippet:    snippetPrefix(body, 200),
			Notes:      fmt.Sprintf("target=%s host=%s matched_fragment=%q", tgt.label, tgt.host, fragmentHit),
		}},
	}, true
}
