package checks

import (
	"sort"
	"testing"
)

func TestContextPriorityOrder(t *testing.T) {
	// script beats every attribute context, attributes beat plain text.
	cases := []struct {
		a, b string
	}{
		{"script", "url-attribute"},
		{"script", "attribute-double-quote"},
		{"script", "text"},
		{"url-attribute", "attribute-double-quote"},
		{"attribute-double-quote", "text"},
		{"attribute-single-quote", "text"},
		{"attribute-unquoted", "text"},
		{"text", "unknown"},
	}
	for _, c := range cases {
		if contextPriority(c.a) >= contextPriority(c.b) {
			t.Fatalf("expected %q to rank above %q, got %d vs %d", c.a, c.b, contextPriority(c.a), contextPriority(c.b))
		}
	}
}

func TestXSSCandidateSortAndDedup(t *testing.T) {
	// Mirrors verifyCandidates' prep step: stable-sort by context
	// priority, dedup by (param, method, bodyType, ctxKind).
	cands := []xssCandidate{
		{param: "q", method: "GET", ctxKind: "text"},
		{param: "q", method: "GET", ctxKind: "script"},
		{param: "q", method: "GET", ctxKind: "script"}, // dup
		{param: "q", method: "GET", ctxKind: "attribute-double-quote"},
	}

	seen := map[string]bool{}
	uniq := cands[:0]
	for _, c := range cands {
		key := c.param + "|" + c.method + "|" + c.bodyType + "|" + c.ctxKind
		if seen[key] {
			continue
		}
		seen[key] = true
		uniq = append(uniq, c)
	}
	cands = uniq
	sort.SliceStable(cands, func(i, j int) bool {
		return contextPriority(cands[i].ctxKind) < contextPriority(cands[j].ctxKind)
	})

	if len(cands) != 3 {
		t.Fatalf("dedup failed: expected 3 candidates, got %d", len(cands))
	}
	if cands[0].ctxKind != "script" {
		t.Fatalf("expected script context first, got %q", cands[0].ctxKind)
	}
	if cands[len(cands)-1].ctxKind != "text" {
		t.Fatalf("expected text context last, got %q", cands[len(cands)-1].ctxKind)
	}
}

func TestXSSCheckDefaultsToNoVerifier(t *testing.T) {
	x := NewXSS()
	if x.Verifier != nil {
		t.Fatalf("NewXSS should leave Verifier nil (headless off by default)")
	}
}
