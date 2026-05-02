// tachyon/internal/checks/soft404.go
//
// Soft-404 / catch-all oracle.
//
// Many sites map every unknown path to the same handler — a catch-all
// homepage, a SPA shell, a custom 404 served as 200, etc. Without a
// detector for that, every wordlist probe returning HTTP 200 looks
// like a discovered file: D-001 fires, B-001 fires, M-001 fires. The
// 200 means the request was answered, not that the file exists.
//
// At first contact with a host we issue a few requests to deliberately
// nonexistent paths. If those responses agree on (status, body shape),
// we treat that signature as the host's "nothing here" response and
// suppress findings whose response matches it.
//
// Per-host cache: probes fire at most once per Host, results re-used
// by every check on every endpoint of that host.

package checks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"sync"

	"github.com/Zer0Daemon/tachyon/internal/httpx"
)

// soft404Profile holds what we learned from probing nonexistent paths
// for a single host. triggered=false means the host returned varying
// status or varying bodies — i.e. the catch-all heuristic doesn't
// apply and findings should not be suppressed.
type soft404Profile struct {
	triggered  bool
	statusCode int
	bodyHashes map[string]struct{}
	bodyLens   []int
}

var (
	soft404Mu    sync.Mutex
	soft404Cache = map[string]*soft404Profile{}
)

// soft404Probe issues 3 requests to random nonexistent paths under
// base.Host and returns the host's catch-all profile. Cached per host
// for the lifetime of the process — the second call is free.
//
// A profile is "triggered" only when all probes returned the same
// non-error status (2xx/3xx) AND the same body hash. That's tight on
// purpose: false suppression is worse than a few extra discovery
// findings.
func soft404Probe(ctx context.Context, client *httpx.Client, base *url.URL) *soft404Profile {
	host := base.Host
	soft404Mu.Lock()
	if cached, ok := soft404Cache[host]; ok {
		soft404Mu.Unlock()
		return cached
	}
	soft404Mu.Unlock()

	const probes = 3
	profile := &soft404Profile{bodyHashes: map[string]struct{}{}}
	statusSeen := -1
	stableStatus := true
	collected := 0

	for i := 0; i < probes; i++ {
		if ctx.Err() != nil {
			break
		}
		u := *base
		u.Path = "/tachyon-soft404-" + randomHex(8) + "/" + randomHex(6)
		u.RawQuery = ""

		rsp, err := client.Get(ctx, u.String())
		if err != nil || rsp == nil {
			continue
		}
		collected++
		if statusSeen < 0 {
			statusSeen = rsp.StatusCode
		} else if rsp.StatusCode != statusSeen {
			stableStatus = false
		}
		h := sha256.Sum256(rsp.Body)
		profile.bodyHashes[hex.EncodeToString(h[:])] = struct{}{}
		profile.bodyLens = append(profile.bodyLens, len(rsp.Body))
	}

	// Trigger only on stable, non-error status with a single body
	// hash. Multiple hashes = host varies its 404 page (timestamps,
	// CSRF tokens, ad markup) — we can't reliably suppress.
	if collected >= 2 && stableStatus && statusSeen >= 200 && statusSeen < 400 && len(profile.bodyHashes) == 1 {
		profile.triggered = true
		profile.statusCode = statusSeen
	}

	soft404Mu.Lock()
	soft404Cache[host] = profile
	soft404Mu.Unlock()
	return profile
}

// looksLikeSoft404 reports whether a candidate response matches the
// host's catch-all profile. Only meaningful when the profile triggered.
//
// Match rule: same status AND same body hash. Length-only matching is
// deliberately not used — too easy to false-positive on tiny variant
// bodies.
func (p *soft404Profile) looksLikeSoft404(status int, body []byte) bool {
	if p == nil || !p.triggered {
		return false
	}
	if status != p.statusCode {
		return false
	}
	h := sha256.Sum256(body)
	_, ok := p.bodyHashes[hex.EncodeToString(h[:])]
	return ok
}

// resetSoft404Cache is for tests — the production cache lives the
// lifetime of the process.
func resetSoft404Cache() {
	soft404Mu.Lock()
	soft404Cache = map[string]*soft404Profile{}
	soft404Mu.Unlock()
}
