// Package oob defines the Out-of-Band interaction detection
// interface and the correlation machinery that maps inbound
// interactions back to the probe that triggered them.
//
// The package is deliberately provider-agnostic. Tachyon does not
// embed interactsh, Burp Collaborator, or any specific OOB
// infrastructure. Instead, callers supply a Provider implementation
// that mints payloads and streams Interaction events; this package
// handles correlation and hands structured results to the scanner.
//
// To plug in interactsh, write a thin adapter in a sibling file that
// satisfies oob.Provider — mint fresh subdomains via the interactsh
// client, register a handler that converts *server.Interaction
// values into oob.Interaction, and push them onto the provider's
// outbound channel. See docs/oob.md (TODO) for the canonical
// adapter template.
package oob

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

// Payload is what a check receives when it mints an OOB callback.
// URL is the value the check injects into the target parameter;
// Domain is the bare hostname (for DNS-only payloads); ID is the
// correlation identifier stored against the probe context.
type Payload struct {
	ID     string
	URL    string
	Domain string
}

// Context describes the probe that minted a payload. Stored verbatim
// against the payload's ID; returned unchanged when the matching
// interaction arrives. All string fields are optional but the caller
// should populate at least CheckID, URL, and Param for the scanner
// to emit a useful OOB-001 finding.
type Context struct {
	CheckID string
	URL     string
	Method  string
	Param   string
	Payload string
	Extra   map[string]string
}

// Interaction is one inbound event delivered by the provider.
// Context is whatever was registered against ID via Payload.
// RawEvent is provider-specific text preserved for evidence.
type Interaction struct {
	ID        string
	Context   Context
	Protocol  string
	Source    string
	Timestamp time.Time
	RawEvent  string
}

// Provider is the pluggable OOB backend.
//
// Implementations must be safe for concurrent use.
// NewPayload may be called from many goroutines while Start is
// running. Close may be called at most once.
//
// Enabled reports whether the provider is actively minting and
// correlating callbacks. A Provider returned by NoopProvider()
// reports Enabled() = false and its NewPayload returns a payload
// whose URL is the literal string "oob:disabled" — checks should
// not inject that value.
type Provider interface {
	Enabled() bool
	NewPayload(ctx Context) (Payload, error)
	Interactions() <-chan Interaction
	Start(ctx context.Context) error
	Close() error
	Domain() string
}

// NewID returns a short, url-safe random identifier suitable as a
// subdomain label. 12 hex chars = 48 bits of entropy — plenty to
// avoid cross-probe collisions within a single scan while staying
// under the 63-char label limit.
func NewID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Correlator maps payload IDs to the Context that minted them.
// It is safe for concurrent use and does not leak memory — Take
// removes the entry once an interaction arrives. A periodic Prune
// evicts entries older than ttl, which the scanner uses to release
// contexts for payloads that never fired.
type Correlator struct {
	mu      sync.RWMutex
	entries map[string]correlatorEntry
}

type correlatorEntry struct {
	ctx       Context
	createdAt time.Time
}

// NewCorrelator returns an empty Correlator ready for use.
func NewCorrelator() *Correlator {
	return &Correlator{entries: make(map[string]correlatorEntry)}
}

// Register stores ctx against id. Overwrites any existing entry for
// the same id — provider implementations must use unique ids per
// payload.
func (c *Correlator) Register(id string, ctx Context) {
	if id == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[id] = correlatorEntry{ctx: ctx, createdAt: time.Now()}
}

// Take returns the stored Context for id and removes the entry.
// The boolean reports whether an entry was found; a Take on an
// unknown id returns a zero Context and false.
//
// Take is intentionally destructive — a single payload shouldn't
// correlate to multiple findings even if the interactsh server
// redelivers the event. If a provider expects duplicates, it should
// deduplicate before calling Take.
func (c *Correlator) Take(id string) (Context, bool) {
	if id == "" {
		return Context{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[id]
	if !ok {
		return Context{}, false
	}
	delete(c.entries, id)
	return e.ctx, true
}

// Peek returns the stored Context without removing it. Primarily for
// diagnostics and tests; the scanner uses Take.
func (c *Correlator) Peek(id string) (Context, bool) {
	if id == "" {
		return Context{}, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	e, ok := c.entries[id]
	if !ok {
		return Context{}, false
	}
	return e.ctx, true
}

// Len reports the number of outstanding (unfired) payloads.
func (c *Correlator) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}

// Prune removes entries older than ttl. Returns the number removed.
// Useful for long scans where most payloads will never fire.
func (c *Correlator) Prune(ttl time.Duration) int {
	cut := time.Now().Add(-ttl)
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for k, e := range c.entries {
		if e.createdAt.Before(cut) {
			delete(c.entries, k)
			n++
		}
	}
	return n
}

// ErrDisabled is returned by NewPayload on a disabled provider.
// Callers typically guard with Enabled() first, but the error allows
// code paths that still need to react (tests, dry-runs).
var ErrDisabled = errors.New("oob: provider disabled")
