package scope

import "testing"

func compileT(t *testing.T, f File) *Scope {
	t.Helper()
	s, err := Compile(f)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return s
}

func TestAllowed_WildcardHostInScope(t *testing.T) {
	s := compileT(t, File{InScope: []string{"*.example.com"}})
	cases := map[string]bool{
		"https://api.example.com/":         true,
		"https://deep.nested.example.com/": true,
		"https://example.com/":             true, // bare also matches wildcard
		"https://notexample.com/":          false,
		"https://attacker.com/":            false,
	}
	for u, want := range cases {
		if got := s.Allowed(u); got != want {
			t.Errorf("Allowed(%s) = %v, want %v", u, got, want)
		}
	}
}

func TestAllowed_OutOfScopePathBeatsInScopeHost(t *testing.T) {
	s := compileT(t, File{
		InScope:    []string{"*.example.com"},
		OutOfScope: []string{"admin.example.com/billing/*", "*.example.com/logout"},
	})
	cases := map[string]bool{
		"https://api.example.com/":                 true,
		"https://admin.example.com/billing/report": false,
		"https://admin.example.com/home":           true,
		"https://api.example.com/logout":           false,
	}
	for u, want := range cases {
		if got := s.Allowed(u); got != want {
			t.Errorf("Allowed(%s) = %v, want %v", u, got, want)
		}
	}
}

func TestAllowed_OnlyOutOfScope(t *testing.T) {
	// With only out_of_scope rules, everything else is allowed.
	s := compileT(t, File{OutOfScope: []string{"secret.example.com"}})
	if !s.Allowed("https://anywhere.org/") {
		t.Error("expected allowed when only out_of_scope rules exist")
	}
	if s.Allowed("https://secret.example.com/") {
		t.Error("expected denied for explicitly excluded host")
	}
}

func TestNilScope(t *testing.T) {
	var s *Scope
	if !s.Allowed("https://anything.com/whatever") {
		t.Error("nil scope must allow everything")
	}
	if s.IsAuthenticatedParam("token") {
		t.Error("nil scope must not mark any param authed")
	}
	if s.RequiresAuth("https://anything.com/api/x") {
		t.Error("nil scope must not require auth")
	}
}

func TestAuthenticatedParams(t *testing.T) {
	s := compileT(t, File{
		InScope:             []string{"example.com"},
		AuthenticatedParams: []string{"session_token", "CSRF"},
	})
	if !s.IsAuthenticatedParam("session_token") {
		t.Error("expected session_token to be marked authed")
	}
	if !s.IsAuthenticatedParam("csrf") {
		t.Error("expected csrf (case-insensitive) to be marked authed")
	}
	if s.IsAuthenticatedParam("q") {
		t.Error("expected q to NOT be marked authed")
	}
}

func TestRequiresAuth(t *testing.T) {
	s := compileT(t, File{
		InScope:           []string{"example.com"},
		AuthRequiredPaths: []string{"/api/*", "/admin/dashboard"},
	})
	cases := map[string]bool{
		"https://example.com/api/v1/users":       true,
		"https://example.com/admin/dashboard":    true,
		"https://example.com/admin/dashboard/x":  false, // not prefix, exact match
		"https://example.com/":                   false,
		"https://example.com/public/health":      false,
	}
	for u, want := range cases {
		if got := s.RequiresAuth(u); got != want {
			t.Errorf("RequiresAuth(%s) = %v, want %v", u, got, want)
		}
	}
}

func TestMalformedPattern(t *testing.T) {
	_, err := Compile(File{InScope: []string{"sub.*.example.com"}})
	if err == nil {
		t.Error("expected error on middle-wildcard pattern")
	}
	_, err = Compile(File{})
	if err == nil {
		t.Error("expected error on empty scope file")
	}
}
