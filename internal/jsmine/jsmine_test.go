package jsmine

import (
	"net/url"
	"sort"
	"strings"
	"testing"
)

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return u
}

func TestSkipScriptURL(t *testing.T) {
	cases := map[string]bool{
		"https://example.com/static/jquery.min.js":   true,
		"https://example.com/static/react.js":        true,
		"https://example.com/static/react-dom.js":    true,
		"https://example.com/static/vendor-abc.js":   true,
		"https://example.com/dist/chunk-vendors.js":  true,
		"https://example.com/static/app.js":          false,
		"https://example.com/static/dashboard.js":    false,
		"https://example.com/dist/runtime~main.js":   true, // runtime hint in basename
		"https://example.com/api/runtime/main.js":    false, // hint is in path dir, not basename — keep
		"":                                           false,
	}
	for in, want := range cases {
		if got := SkipScriptURL(in); got != want {
			t.Errorf("SkipScriptURL(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestMineFetchAndAxios(t *testing.T) {
	src := `
		fetch("/api/users?id=1");
		fetch('/api/posts');
		axios.get("/api/search?q=hello&token=abc");
		axios.post("/api/login");
		axios.put("/api/users/42");
	`
	pageURL := mustURL(t, "https://app.example.com/")
	r := Mine(src, Options{PageURL: pageURL})

	if len(r.Endpoints) == 0 {
		t.Fatalf("expected endpoints, got none")
	}
	want := map[string]string{
		"https://app.example.com/api/users?id=1":                "GET",
		"https://app.example.com/api/posts":                     "GET",
		"https://app.example.com/api/search?q=hello&token=abc":  "GET",
		"https://app.example.com/api/login":                     "POST",
		"https://app.example.com/api/users/42":                  "PUT",
	}
	got := map[string]string{}
	for _, e := range r.Endpoints {
		got[e.URL] = e.Method
	}
	for u, method := range want {
		if got[u] != method {
			t.Errorf("expected %s %s, got %s", method, u, got[u])
		}
	}
}

func TestMineXHROpen(t *testing.T) {
	src := `
		var xhr = new XMLHttpRequest();
		xhr.open("DELETE", "/api/sessions/abc");
		xhr.send();
	`
	pageURL := mustURL(t, "https://app.example.com/dashboard")
	r := Mine(src, Options{PageURL: pageURL})
	found := false
	for _, e := range r.Endpoints {
		if e.URL == "https://app.example.com/api/sessions/abc" && e.Method == "DELETE" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected DELETE /api/sessions/abc, got %#v", r.Endpoints)
	}
}

func TestMineBareLiterals(t *testing.T) {
	src := `
		const ROUTES = {
			users: "/api/users",
			admin: "/internal/admin/control",
			files: "/v1/files/list?dir=root",
		};
	`
	pageURL := mustURL(t, "https://app.example.com/")
	r := Mine(src, Options{PageURL: pageURL})
	urls := map[string]bool{}
	for _, e := range r.Endpoints {
		urls[e.URL] = true
	}
	for _, want := range []string{
		"https://app.example.com/api/users",
		"https://app.example.com/internal/admin/control",
		"https://app.example.com/v1/files/list?dir=root",
	} {
		if !urls[want] {
			t.Errorf("expected %s in mined endpoints, got %v", want, keys(urls))
		}
	}
}

func TestMineDedupByPathAndParamNames(t *testing.T) {
	src := `
		fetch("/api/search?q=a&page=1");
		fetch("/api/search?q=b&page=2");
		fetch("/api/search?page=3&q=c");
	`
	pageURL := mustURL(t, "https://app.example.com/")
	r := Mine(src, Options{PageURL: pageURL})
	count := 0
	for _, e := range r.Endpoints {
		if strings.HasPrefix(e.URL, "https://app.example.com/api/search") {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected dedup by (path+sorted params); got %d entries: %#v", count, r.Endpoints)
	}
}

func TestMineScopeFilter(t *testing.T) {
	src := `
		fetch("https://attacker.example/api/leak");
		fetch("/api/users");
	`
	pageURL := mustURL(t, "https://app.example.com/")
	r := Mine(src, Options{PageURL: pageURL})
	for _, e := range r.Endpoints {
		if strings.Contains(e.URL, "attacker.example") {
			t.Errorf("off-host URL leaked through scope filter: %s", e.URL)
		}
	}
	if len(r.Endpoints) != 1 {
		t.Errorf("expected exactly one same-host endpoint, got %d", len(r.Endpoints))
	}
}

func TestMineParamHarvest(t *testing.T) {
	src := `
		const body = { id: 1, token: "xyz", debug: true, isAdmin: false };
		fetch("/api/login", { method: "POST", body: JSON.stringify(body) });
	`
	r := Mine(src, Options{PageURL: mustURL(t, "https://app.example.com/")})
	got := map[string]bool{}
	for _, p := range r.Params {
		got[p] = true
	}
	for _, want := range []string{"id", "token", "debug", "isAdmin"} {
		if !got[want] {
			t.Errorf("expected param %q in harvest, got %v", want, r.Params)
		}
	}
}

func TestMineParamSkipsKeywords(t *testing.T) {
	src := `function f() { return { return: 1, function: 2, valid_param: 3 }; }`
	r := Mine(src, Options{PageURL: mustURL(t, "https://h/")})
	for _, p := range r.Params {
		switch p {
		case "return", "function":
			t.Errorf("JS keyword %q should not be harvested as param", p)
		}
	}
}

func TestMineTemplateLiteralsDropped(t *testing.T) {
	src := "fetch(`/api/users/${id}`);" // contains ${id}
	r := Mine(src, Options{PageURL: mustURL(t, "https://h/")})
	for _, e := range r.Endpoints {
		if strings.Contains(e.URL, "${") || strings.Contains(e.URL, "}") {
			t.Errorf("template-literal placeholder leaked: %s", e.URL)
		}
	}
}

func TestExtractInlineScriptsAndSrcs(t *testing.T) {
	html := `<html><head>
		<script src="/static/app.js"></script>
		<script src='/static/vendor.js' defer></script>
		<script>
			var inline = "/api/inline";
			fetch("/api/from-inline");
		</script>
		<script type="application/json">{"not":"js"}</script>
	</head></html>`

	srcs := ExtractScriptSrcs(html)
	if len(srcs) != 2 {
		t.Errorf("expected 2 script srcs, got %v", srcs)
	}
	inline := ExtractInlineScripts(html)
	if len(inline) < 1 {
		t.Errorf("expected at least one inline script, got %d", len(inline))
	}
	joined := strings.Join(inline, "\n")
	if !strings.Contains(joined, "/api/from-inline") {
		t.Errorf("inline body missing expected text: %q", joined)
	}
}

func TestMineEndpointCap(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 200; i++ {
		b.WriteString(`fetch("/api/`)
		b.WriteString(string(rune('a' + (i % 26))))
		b.WriteString(string(rune('a' + ((i / 26) % 26))))
		b.WriteString(`");`)
	}
	r := Mine(b.String(), Options{
		PageURL:      mustURL(t, "https://h/"),
		MaxEndpoints: 10,
	})
	if len(r.Endpoints) > 10 {
		t.Errorf("MaxEndpoints not honored, got %d", len(r.Endpoints))
	}
}

func TestMineQueryParamsExtracted(t *testing.T) {
	src := `fetch("/api/search?q=test&token=abc&page=1");`
	r := Mine(src, Options{PageURL: mustURL(t, "https://h/")})
	if len(r.Endpoints) != 1 {
		t.Fatalf("expected 1 endpoint, got %d", len(r.Endpoints))
	}
	got := append([]string{}, r.Endpoints[0].Params...)
	sort.Strings(got)
	want := []string{"page", "q", "token"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("expected params %v, got %v", want, got)
	}
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
