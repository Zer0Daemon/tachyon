package main

import "testing"

func TestIsAttackSurfaceURL(t *testing.T) {
	tests := []struct {
		url  string
		want bool
	}{
		{"http://example.com/", true},
		{"http://example.com/api/users", true},
		{"http://example.com/rest/products/search?q=test", true},
		{"http://example.com/assets/main.js", false},
		{"http://example.com/assets/main.js?v=123", true}, // query keeps it in scope
		{"http://example.com/static/site.css", false},
		{"http://example.com/img/logo.png", false},
		{"http://example.com/download/report.pdf", false},
	}

	for _, tc := range tests {
		got := isAttackSurfaceURL(tc.url)
		if got != tc.want {
			t.Fatalf("isAttackSurfaceURL(%q) = %v, want %v", tc.url, got, tc.want)
		}
	}
}

