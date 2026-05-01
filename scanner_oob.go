// tachyon/scanner_oob.go
package main

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/Zer0Daemon/tachyon/internal/oob"
	"github.com/Zer0Daemon/tachyon/types"
)

// oobSink collects OOB-001 findings produced by the collector
// goroutine. Accessing findings is safe from any goroutine as long as
// callers observe the happens-before imposed by Close/wait.
type oobSink struct {
	mu       sync.Mutex
	findings []types.Finding
	done     chan struct{}
}

// drain blocks until the collector goroutine exits, then returns all
// findings it accumulated. Call exactly once, after Close on the
// provider, so the range loop over Interactions() terminates.
func (o *oobSink) drain() []types.Finding {
	<-o.done
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.findings
}

// startOOBCollector launches a goroutine that ranges over the
// provider's Interactions channel and builds an OOB-001 finding for
// every event. Returns a sink the scanner drains after closing the
// provider at end of scan. Safe to call with NoopProvider — the noop
// channel never delivers, the goroutine idles until Close.
func startOOBCollector(ctx context.Context, provider oob.Provider) *oobSink {
	_ = ctx // reserved for future cancellation; provider close is the current shutdown signal
	sink := &oobSink{done: make(chan struct{})}
	go func() {
		defer close(sink.done)
		for ev := range provider.Interactions() {
			f := buildOOBFinding(ev)
			sink.mu.Lock()
			sink.findings = append(sink.findings, f)
			sink.mu.Unlock()
		}
	}()
	return sink
}

// buildOOBFinding converts one provider Interaction into a Finding.
// The correlated Context, if any, carries the (check, URL, param)
// that minted the payload — that's what elevates the callback from
// "something touched our listener" to "this specific probe landed".
func buildOOBFinding(ev oob.Interaction) types.Finding {
	origin := strings.TrimSpace(ev.Context.URL)
	param := strings.TrimSpace(ev.Context.Param)
	checkID := strings.TrimSpace(ev.Context.CheckID)

	desc := fmt.Sprintf("OOB interaction confirmed via %s callback (source=%s)", ev.Protocol, ev.Source)
	if origin != "" {
		desc = fmt.Sprintf("OOB interaction confirmed at %s via %s callback", origin, ev.Protocol)
		if param != "" {
			desc += fmt.Sprintf(" (param=%s, check=%s)", param, checkID)
		}
	}

	method := ev.Context.Method
	if method == "" {
		method = "GET"
	}

	return types.Finding{
		VulnerabilityID: "OOB-001",
		Severity:        "CRITICAL",
		Description:     desc,
		Remediation:     "Block outbound network egress from the application server to untrusted destinations, validate and sanitise all user input that reaches system calls, template engines, URL fetchers, or SQL drivers, and audit the code path that emitted this callback.",
		Request:         types.ScanRequest{URL: origin, Method: method, InjectedParam: param},
		Verification: types.Verification{
			Status:     "verified",
			Confidence: 0.98,
			Method:     "oob-callback",
		},
		Evidence: []types.Evidence{{
			Step:    "trigger",
			Title:   fmt.Sprintf("OOB %s callback", ev.Protocol),
			URL:     origin,
			Notes:   fmt.Sprintf("origin_check=%s param=%s protocol=%s source=%s id=%s", checkID, param, ev.Protocol, ev.Source, ev.ID),
			Snippet: ev.RawEvent,
		}},
	}
}
