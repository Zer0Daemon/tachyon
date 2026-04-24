// Package browser provides a headless-Chrome backed verifier used by
// X-001 to confirm reflected XSS by observing real JavaScript execution
// rather than inferring it from response-body heuristics alone.
//
// The verifier is intentionally minimal: a single long-lived browser
// allocator is spun up on first use and shared across every Verify
// call, while each call gets its own tab-scoped context so concurrent
// runs don't see each other's dialog or DOM state.
package browser

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

// Verifier loads URLs in a real browser and reports whether a
// per-request marker ended up actually executing — either through an
// alert(marker) dialog or by mutating the DOM (document.title /
// <body>.innerHTML) to contain the marker.
type Verifier struct {
	initOnce   sync.Once
	initErr    error
	allocCtx   context.Context
	allocClose context.CancelFunc

	// Default per-Verify ceiling for how long we'll wait for a page
	// to navigate and fire its handlers before giving up. Keeps
	// misbehaving targets from blocking the whole scan.
	loadTimeout time.Duration
}

// Signal captures what the headless run observed. Any of AlertFired,
// TitleContains, or BodyContains being true means the injected marker
// actually reached an execution sink.
type Signal struct {
	AlertFired    bool
	AlertText     string
	TitleContains bool
	BodyContains  bool
	Title         string
	Err           error
}

// Executed reports whether any execution signal was observed.
func (s Signal) Executed() bool {
	return s.AlertFired || s.TitleContains || s.BodyContains
}

// New returns a Verifier configured with a sensible default page-load
// ceiling. Browser startup is deferred until the first Verify call.
func New() *Verifier {
	return &Verifier{loadTimeout: 8 * time.Second}
}

func (v *Verifier) ensureAllocator(parent context.Context) error {
	v.initOnce.Do(func() {
		opts := append(chromedp.DefaultExecAllocatorOptions[:],
			chromedp.Flag("headless", true),
			chromedp.Flag("disable-gpu", true),
			chromedp.Flag("no-sandbox", true),
			chromedp.Flag("disable-dev-shm-usage", true),
			chromedp.Flag("ignore-certificate-errors", true),
			chromedp.Flag("disable-web-security", true),
			chromedp.Flag("mute-audio", true),
		)
		// The allocator outlives individual Verify calls; its
		// context is detached from the caller so a cancelled
		// scan-level context doesn't tear the browser down
		// mid-run. Close() is responsible for cleanup.
		v.allocCtx, v.allocClose = chromedp.NewExecAllocator(context.Background(), opts...)
	})
	if v.allocCtx == nil {
		return errors.New("browser: allocator not initialized")
	}
	return v.initErr
}

// Close releases the shared browser allocator. Safe to call even if
// Verify was never invoked.
func (v *Verifier) Close() {
	if v.allocClose != nil {
		v.allocClose()
	}
}

// Verify loads the target URL in a fresh browser tab and reports
// whether the marker actually executed. The parent context bounds the
// total time we're willing to spend on this one verification.
func (v *Verifier) Verify(ctx context.Context, targetURL, marker string) Signal {
	if err := v.ensureAllocator(ctx); err != nil {
		return Signal{Err: err}
	}

	// Bound this verification — never honour an unbounded parent.
	runCtx, cancelRun := context.WithTimeout(ctx, v.loadTimeout)
	defer cancelRun()

	// New tab scoped to the shared allocator.
	tabCtx, cancelTab := chromedp.NewContext(v.allocCtx)
	defer cancelTab()

	sig := Signal{}

	// Intercept JavaScript dialogs (alert/confirm/prompt) before they
	// block navigation. alert(marker) is the classical XSS PoC sink,
	// so catching it is the single strongest execution signal.
	chromedp.ListenTarget(tabCtx, func(ev any) {
		switch e := ev.(type) {
		case *page.EventJavascriptDialogOpening:
			if strings.Contains(e.Message, marker) {
				sig.AlertFired = true
				sig.AlertText = e.Message
			}
			// Dismiss the dialog in a background goroutine so
			// it doesn't stall navigation. Errors here are
			// inconsequential — the tab is torn down shortly.
			go func() {
				_ = chromedp.Run(tabCtx, page.HandleJavaScriptDialog(true))
			}()
		}
	})

	var title, bodyHTML string
	err := chromedp.Run(runCtx,
		chromedp.ActionFunc(func(ctx context.Context) error {
			// Scoped to the tab context so dialog events above
			// are observed on the same target.
			return chromedp.Run(tabCtx,
				page.Enable(),
				chromedp.Navigate(targetURL),
			)
		}),
		// Give the page a brief beat to fire load handlers and any
		// resulting alert(). chromedp.Sleep is fine here — we
		// aren't polling, just letting synchronous handlers run.
		chromedp.ActionFunc(func(ctx context.Context) error {
			sleepCtx, cancelSleep := context.WithTimeout(tabCtx, 1500*time.Millisecond)
			defer cancelSleep()
			return chromedp.Run(sleepCtx, chromedp.Sleep(1200*time.Millisecond))
		}),
		chromedp.ActionFunc(func(ctx context.Context) error {
			return chromedp.Run(tabCtx,
				chromedp.Title(&title),
				chromedp.OuterHTML("body", &bodyHTML, chromedp.ByQuery),
			)
		}),
	)
	if err != nil && !sig.AlertFired {
		// A navigation that produced an alert races against the
		// dialog dismissal — we treat AlertFired as ground truth
		// regardless of the subsequent evaluate error.
		sig.Err = err
		return sig
	}

	sig.Title = title
	if strings.Contains(title, marker) {
		sig.TitleContains = true
	}
	if strings.Contains(bodyHTML, marker) {
		// Reflection into the serialised DOM is weaker than an
		// alert, but still evidence that the payload landed in
		// an execution-adjacent context (document.title and
		// innerHTML-set nodes both show up here).
		sig.BodyContains = true
	}
	return sig
}
