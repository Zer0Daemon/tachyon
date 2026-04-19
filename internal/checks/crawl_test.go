package checks

import "testing"

func TestParseFormInputNames(t *testing.T) {
	form := `<form action="/search" method="GET"><input name="q"><input name="page"><textarea name="note"></textarea></form>`
	names := parseFormInputNames(form)
	set := map[string]bool{}
	for _, n := range names {
		set[n] = true
	}
	for _, want := range []string{"q", "page", "note"} {
		if !set[want] {
			t.Fatalf("missing %q in %#v", want, names)
		}
	}
}
