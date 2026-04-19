package oob

import "strings"

// DefaultProvider selects an OOB Provider based on user configuration.
// When OOB is disabled (or no domain was supplied) it returns the
// NoopProvider, which compiles out of every check path at runtime.
//
// When OOB is enabled, the default implementation is the in-process
// TestProvider bound to the user's domain. It mints real subdomain
// payloads (so callbacks hit the operator's own listener) but does
// not itself observe the wire — correlated findings require an
// external adapter that satisfies Provider and calls Fire() on an
// incoming interaction.
//
// Swap this function (or pass a Provider directly into httpx.Options)
// to wire a real adapter without touching the scanner or any check.
func DefaultProvider(enabled bool, domain string) Provider {
	if !enabled {
		return NoopProvider()
	}
	if strings.TrimSpace(domain) == "" {
		return NoopProvider()
	}
	return NewTestProvider(domain)
}
