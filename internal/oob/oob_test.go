package oob

import (
	"context"
	"testing"
	"time"
)

func TestCorrelator_RegisterTake(t *testing.T) {
	c := NewCorrelator()
	c.Register("abc", Context{CheckID: "C-002", URL: "http://x/y", Param: "cmd"})

	ctx, ok := c.Take("abc")
	if !ok {
		t.Fatal("expected Take to return true for registered id")
	}
	if ctx.CheckID != "C-002" || ctx.Param != "cmd" {
		t.Fatalf("got unexpected context: %+v", ctx)
	}
	// Second Take must miss — Take is destructive.
	if _, ok := c.Take("abc"); ok {
		t.Fatal("expected second Take to miss")
	}
}

func TestCorrelator_UnknownID(t *testing.T) {
	c := NewCorrelator()
	if _, ok := c.Take("missing"); ok {
		t.Fatal("expected Take on unknown id to return false")
	}
	if _, ok := c.Take(""); ok {
		t.Fatal("empty id must return false")
	}
}

func TestCorrelator_Prune(t *testing.T) {
	c := NewCorrelator()
	c.Register("old", Context{CheckID: "X"})
	// Force the old entry's timestamp into the past.
	c.mu.Lock()
	e := c.entries["old"]
	e.createdAt = time.Now().Add(-time.Hour)
	c.entries["old"] = e
	c.mu.Unlock()
	c.Register("fresh", Context{CheckID: "Y"})

	n := c.Prune(time.Minute)
	if n != 1 {
		t.Fatalf("expected 1 pruned, got %d", n)
	}
	if _, ok := c.Peek("fresh"); !ok {
		t.Fatal("fresh entry must survive pruning")
	}
	if _, ok := c.Peek("old"); ok {
		t.Fatal("old entry must be pruned")
	}
}

func TestNoopProvider_Disabled(t *testing.T) {
	n := NoopProvider()
	if n.Enabled() {
		t.Fatal("noop provider must report disabled")
	}
	if _, err := n.NewPayload(Context{}); err != ErrDisabled {
		t.Fatalf("noop NewPayload must return ErrDisabled, got %v", err)
	}
	_, ok := MintFor(n, Context{})
	if ok {
		t.Fatal("MintFor on disabled provider must return ok=false")
	}
}

func TestMintFor_NilSafe(t *testing.T) {
	_, ok := MintFor(nil, Context{})
	if ok {
		t.Fatal("MintFor(nil) must return ok=false")
	}
}

func TestTestProvider_EndToEnd(t *testing.T) {
	p := NewTestProvider("oob.test")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := p.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	payload, ok := MintFor(p, Context{CheckID: "C-002", URL: "http://t/exec", Param: "q", Payload: "; curl X"})
	if !ok {
		t.Fatal("MintFor must succeed on enabled provider")
	}
	if payload.URL == "" || payload.Domain == "" || payload.ID == "" {
		t.Fatalf("payload missing fields: %+v", payload)
	}

	// Fire a simulated DNS callback for the minted id.
	go p.Fire(payload.ID, "dns", "198.51.100.9")

	select {
	case ev := <-p.Interactions():
		if ev.ID != payload.ID {
			t.Fatalf("interaction id mismatch: got %q want %q", ev.ID, payload.ID)
		}
		if ev.Context.CheckID != "C-002" {
			t.Fatalf("expected correlated context, got %+v", ev.Context)
		}
		if ev.Protocol != "dns" {
			t.Fatalf("expected dns protocol, got %q", ev.Protocol)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for interaction")
	}
}

func TestTestProvider_UnattributedInteraction(t *testing.T) {
	p := NewTestProvider("oob.test")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = p.Start(ctx)

	go p.Fire("unknown-id", "http", "203.0.113.1")

	select {
	case ev := <-p.Interactions():
		if ev.Context.CheckID != "" {
			t.Fatalf("unattributed event must have empty context; got %+v", ev.Context)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout")
	}
}
