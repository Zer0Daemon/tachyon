package checks

import (
	"net/url"
	"testing"
)

func TestAttackParams_IncludesURLQueryKeys(t *testing.T) {
	u, err := url.Parse("https://example.com/search?q=test&sort=asc")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	params := attackParams(u)
	set := map[string]bool{}
	for _, p := range params {
		set[p] = true
	}
	for _, k := range []string{"q", "sort"} {
		if !set[k] {
			t.Fatalf("expected param %q in %#v", k, params)
		}
	}
}

func TestExtractParams_PreservesURLValuesAndOrder(t *testing.T) {
	u, err := url.Parse("https://example.com/x?q=hello&id=42&sort=asc")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	params := ExtractParams(u)
	// First three entries must be URL-sourced, in query order.
	want := []struct {
		name, value string
	}{
		{"q", "hello"},
		{"id", "42"},
		{"sort", "asc"},
	}
	for i, w := range want {
		if i >= len(params) {
			t.Fatalf("missing param at %d: %#v", i, params)
		}
		got := params[i]
		if got.Name != w.name || got.Value != w.value || got.Source != ParamSourceURL {
			t.Fatalf("params[%d] = %#v, want name=%q value=%q source=URL", i, got, w.name, w.value)
		}
	}
}

func TestExtractParams_ScrubsCrawlSeedSentinel(t *testing.T) {
	u, err := url.Parse("https://example.com/form?username=tachyon-seed&password=tachyon-seed")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	params := ExtractParams(u)
	for _, p := range params {
		if p.Name == "username" || p.Name == "password" {
			if p.Value != "" {
				t.Fatalf("param %q should have sentinel scrubbed, got %q", p.Name, p.Value)
			}
			if p.Source != ParamSourceURL {
				t.Fatalf("param %q should keep URL source after scrub, got %v", p.Name, p.Source)
			}
		}
	}
}

func TestExtractParams_AppendsDefaults(t *testing.T) {
	u, err := url.Parse("https://example.com/x?q=hello")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	params := ExtractParams(u)
	var qSeen, idSeen bool
	var idSource ParamSource
	for _, p := range params {
		if p.Name == "q" {
			qSeen = true
			if p.Source != ParamSourceURL {
				t.Fatalf("q should be URL-sourced, got %v", p.Source)
			}
		}
		if p.Name == "id" {
			idSeen = true
			idSource = p.Source
		}
	}
	if !qSeen {
		t.Fatalf("expected URL param q in %#v", params)
	}
	if !idSeen || idSource != ParamSourceDefault {
		t.Fatalf("expected default-sourced id, got seen=%v source=%v", idSeen, idSource)
	}
}

func TestExtractParams_URLKeyShadowsDefault(t *testing.T) {
	u, err := url.Parse("https://example.com/x?id=42")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	params := ExtractParams(u)
	idCount := 0
	for _, p := range params {
		if p.Name == "id" {
			idCount++
			if p.Source != ParamSourceURL || p.Value != "42" {
				t.Fatalf("id should be URL-sourced with value 42, got %#v", p)
			}
		}
	}
	if idCount != 1 {
		t.Fatalf("id should appear exactly once, got %d", idCount)
	}
}

func TestDefaultValue_TypeHints(t *testing.T) {
	cases := map[string]string{
		"id":         "1",
		"user_id":    "1",
		"page":       "1",
		"email":      "test@example.com",
		"user_email": "test@example.com",
		"redirect":   "http://example.com",
		"next_url":   "http://example.com",
		"file":       "index.html",
		"filepath":   "index.html",
		"token":      "tachyon-token",
		"api_key":    "tachyon-token",
		"username":   "tachyon",
		"q":          "tachyon",
		"search":     "tachyon",
		"unknown":    "tachyon",
	}
	for name, want := range cases {
		if got := DefaultValue(name); got != want {
			t.Fatalf("DefaultValue(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestBaselineValue_PrefersObservedValue(t *testing.T) {
	p := Param{Name: "id", Value: "42", Source: ParamSourceURL}
	if got := BaselineValue(p); got != "42" {
		t.Fatalf("BaselineValue(%#v) = %q, want %q", p, got, "42")
	}
}

func TestBaselineValue_FallsBackOnSentinelOrEmpty(t *testing.T) {
	cases := []Param{
		{Name: "id", Value: "", Source: ParamSourceDefault},
		{Name: "id", Value: "tachyon-seed", Source: ParamSourceURL},
	}
	for _, p := range cases {
		if got := BaselineValue(p); got != "1" {
			t.Fatalf("BaselineValue(%#v) = %q, want %q", p, got, "1")
		}
	}
}
