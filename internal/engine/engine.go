package engine

import (
	"context"
	"sync"

	"github.com/Zer0Daemon/tachyon/internal/httpx"
	"github.com/Zer0Daemon/tachyon/types"
)

type Check interface {
	ID() string
	Name() string
	Description() string

	// Run executes this check against a single endpoint.
	// It may emit additional endpoints for later phases (discovery/crawl).
	Run(ctx context.Context, client *httpx.Client, ep Endpoint) (findings []types.Finding, discovered []Endpoint, err error)
}

type Options struct {
	Threads int
}

type Engine struct {
	client *httpx.Client
	opts   Options
}

func New(client *httpx.Client, opts Options) *Engine {
	if opts.Threads <= 0 {
		opts.Threads = 20
	}
	return &Engine{client: client, opts: opts}
}

type job struct {
	check Check
	ep    Endpoint
}

type PhaseResult struct {
	Findings   []types.Finding
	Discovered []Endpoint
}

func (e *Engine) RunPhase(ctx context.Context, checks []Check, endpoints []Endpoint) (PhaseResult, error) {
	jobs := make(chan job)
	out := make(chan PhaseResult)

	var wg sync.WaitGroup
	worker := func() {
		defer wg.Done()
		for j := range jobs {
			f, d, _ := j.check.Run(ctx, e.client, j.ep)
			if len(f) == 0 && len(d) == 0 {
				continue
			}
			out <- PhaseResult{Findings: f, Discovered: d}
		}
	}

	wg.Add(e.opts.Threads)
	for i := 0; i < e.opts.Threads; i++ {
		go worker()
	}

	go func() {
		defer close(jobs)
		for _, ep := range endpoints {
			for _, c := range checks {
				select {
				case <-ctx.Done():
					return
				case jobs <- job{check: c, ep: ep}:
				}
			}
		}
	}()

	go func() {
		wg.Wait()
		close(out)
	}()

	var res PhaseResult
	for pr := range out {
		res.Findings = append(res.Findings, pr.Findings...)
		res.Discovered = append(res.Discovered, pr.Discovered...)
	}
	return res, ctx.Err()
}

