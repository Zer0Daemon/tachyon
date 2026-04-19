package oob

import (
	"context"
	"sync"
)

// NoopProvider returns a Provider that neither mints usable payloads
// nor delivers interactions. Used as the default when OOB is
// disabled so check code can call Enabled() without a nil check.
//
// The returned Interactions() channel is pre-closed so consumers that
// `range` over it exit immediately — important for the scanner's
// drain goroutine, which would otherwise block forever.
func NoopProvider() Provider {
	ch := make(chan Interaction)
	close(ch)
	return &noopProvider{ch: ch}
}

type noopProvider struct {
	mu     sync.Mutex
	ch     chan Interaction
	closed bool
}

func (n *noopProvider) Enabled() bool { return false }

func (n *noopProvider) NewPayload(Context) (Payload, error) {
	return Payload{}, ErrDisabled
}

func (n *noopProvider) Interactions() <-chan Interaction { return n.ch }

func (n *noopProvider) Start(context.Context) error { return nil }

func (n *noopProvider) Close() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.closed = true
	return nil
}

func (n *noopProvider) Domain() string { return "" }
