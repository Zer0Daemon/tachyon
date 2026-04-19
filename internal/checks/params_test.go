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
