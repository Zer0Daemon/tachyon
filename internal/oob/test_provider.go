package oob

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// TestProvider is an in-process Provider for tests and for plumbing
// integration work without an external OOB server. Fire() injects
// an interaction as if it had arrived over the wire.
//
// Exported fields and methods:
//
//	NewPayload  — returns Payload{URL: "http://<id>.<Base>"}
//	Fire        — delivers an Interaction for a given id on the
//	              Interactions() channel; the provided context is
//	              either taken from the correlator (if Register was
//	              called through NewPayload) or used verbatim.
//	MintedIDs   — returns the ids that have been minted so far.
type TestProvider struct {
	Base       string
	correlator *Correlator
	ch         chan Interaction
	started    bool
	mu         sync.Mutex
	minted     []string
}

// NewTestProvider constructs a TestProvider with the given base
// domain (defaulting to "oob.test"). The provider is Enabled by
// default so checks will inject its payloads.
func NewTestProvider(base string) *TestProvider {
	if base == "" {
		base = "oob.test"
	}
	return &TestProvider{
		Base:       base,
		correlator: NewCorrelator(),
		ch:         make(chan Interaction, 64),
	}
}

func (t *TestProvider) Enabled() bool { return true }

func (t *TestProvider) Domain() string { return t.Base }

func (t *TestProvider) NewPayload(ctx Context) (Payload, error) {
	id := NewID()
	t.correlator.Register(id, ctx)
	t.mu.Lock()
	t.minted = append(t.minted, id)
	t.mu.Unlock()
	return Payload{
		ID:     id,
		Domain: id + "." + t.Base,
		URL:    fmt.Sprintf("http://%s.%s", id, t.Base),
	}, nil
}

func (t *TestProvider) Interactions() <-chan Interaction { return t.ch }

func (t *TestProvider) Start(ctx context.Context) error {
	t.mu.Lock()
	t.started = true
	t.mu.Unlock()
	return nil
}

func (t *TestProvider) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ch != nil {
		close(t.ch)
		t.ch = nil
	}
	return nil
}

// Fire simulates an inbound interaction for id. The correlator is
// consulted to populate Context; if id was not minted here, the
// event is delivered with an empty context (the scanner will still
// surface it as an un-attributed callback).
func (t *TestProvider) Fire(id, protocol, source string) {
	c, _ := t.correlator.Take(id)
	ev := Interaction{
		ID:        id,
		Context:   c,
		Protocol:  protocol,
		Source:    source,
		Timestamp: time.Now(),
		RawEvent:  fmt.Sprintf("%s from %s", protocol, source),
	}
	t.mu.Lock()
	ch := t.ch
	t.mu.Unlock()
	if ch == nil {
		return
	}
	ch <- ev
}

// MintedIDs returns the ids that NewPayload has handed out so far.
func (t *TestProvider) MintedIDs() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]string, len(t.minted))
	copy(out, t.minted)
	return out
}

// Correlator exposes the internal correlator for tests that need
// to inspect it directly.
func (t *TestProvider) Correlator() *Correlator { return t.correlator }
