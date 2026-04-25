package httpx

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// loginTestServer simulates a site with form login where the server
// can rotate ("expire") the valid session token at any time. Protected
// endpoints 302 to /login whenever the caller's cookie doesn't match.
type loginTestServer struct {
	mu          sync.Mutex
	validToken  string
	loginCount  atomic.Int64
	protectedCount atomic.Int64
}

func (s *loginTestServer) currentToken() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.validToken
}

func (s *loginTestServer) rotate() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.validToken = fmt.Sprintf("tok-%d", s.loginCount.Load())
}

func (s *loginTestServer) expire() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.validToken = ""
}

func newLoginTestServer(t *testing.T) (*httptest.Server, *loginTestServer) {
	t.Helper()
	st := &loginTestServer{}
	mux := http.NewServeMux()
	mux.HandleFunc("/login.php", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			_, _ = w.Write([]byte("<form>login</form>"))
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.Form.Get("username") != "admin" || r.Form.Get("password") != "hunter2" {
			http.Error(w, "bad creds", http.StatusUnauthorized)
			return
		}
		st.loginCount.Add(1)
		st.rotate()
		http.SetCookie(w, &http.Cookie{Name: "SESSION", Value: st.currentToken(), Path: "/"})
		http.Redirect(w, r, "/", http.StatusFound)
	})
	protected := func(w http.ResponseWriter, r *http.Request) {
		st.protectedCount.Add(1)
		c, err := r.Cookie("SESSION")
		if err != nil || c.Value == "" || c.Value != st.currentToken() {
			http.Redirect(w, r, "/login.php", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}
	mux.HandleFunc("/", protected)
	mux.HandleFunc("/private", protected)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, st
}

func newAuthenticatedClient(t *testing.T, target string) *Client {
	t.Helper()
	c, err := New(Options{
		Timeout:         5 * time.Second,
		FollowRedirects: false,
		BaseURL:         target,
		Login: &LoginConfig{
			URL:      "/login.php",
			Username: "admin",
			Password: "hunter2",
		},
	})
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	return c
}

func TestReauth_InitialLoginSeedsJar(t *testing.T) {
	srv, st := newLoginTestServer(t)
	client := newAuthenticatedClient(t, srv.URL)

	if err := client.Login(context.Background()); err != nil {
		t.Fatalf("initial login: %v", err)
	}
	if got := st.loginCount.Load(); got != 1 {
		t.Fatalf("expected 1 login, got %d", got)
	}

	rsp, err := client.Get(context.Background(), srv.URL+"/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	if rsp.StatusCode != 200 || string(rsp.Body) != "ok" {
		t.Fatalf("want 200 ok, got %d %q", rsp.StatusCode, string(rsp.Body))
	}
}

func TestReauth_RetriesAfterSessionExpiry(t *testing.T) {
	srv, st := newLoginTestServer(t)
	client := newAuthenticatedClient(t, srv.URL)

	if err := client.Login(context.Background()); err != nil {
		t.Fatalf("initial login: %v", err)
	}
	st.expire() // server-side session rotated out from under us

	rsp, err := client.Get(context.Background(), srv.URL+"/private")
	if err != nil {
		t.Fatalf("GET /private: %v", err)
	}
	if rsp.StatusCode != 200 || string(rsp.Body) != "ok" {
		t.Fatalf("expected re-auth + retry to yield 200 ok, got %d %q", rsp.StatusCode, string(rsp.Body))
	}
	if got := st.loginCount.Load(); got != 2 {
		t.Fatalf("expected exactly 2 logins (initial + 1 reauth), got %d", got)
	}
}

func TestReauth_ThunderingHerdIsSerialized(t *testing.T) {
	srv, st := newLoginTestServer(t)
	client := newAuthenticatedClient(t, srv.URL)

	if err := client.Login(context.Background()); err != nil {
		t.Fatalf("initial login: %v", err)
	}
	st.expire() // all N goroutines will race into the re-auth path

	const N = 30
	var wg sync.WaitGroup
	errs := make(chan error, N)
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rsp, err := client.Get(context.Background(), srv.URL+"/private")
			if err != nil {
				errs <- err
				return
			}
			if rsp.StatusCode != 200 {
				errs <- fmt.Errorf("status=%d body=%q", rsp.StatusCode, string(rsp.Body))
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent request: %v", err)
	}
	// initial + exactly 1 re-auth. The generation counter should have
	// turned every other "I saw a logged-out response" into a no-op.
	if got := st.loginCount.Load(); got != 2 {
		t.Fatalf("expected 2 total logins under thundering herd, got %d", got)
	}
}

func TestReauth_DetectsLoggedOut(t *testing.T) {
	r := &reauthenticator{loginURL: mustURL(t, "https://example.com/auth/login")}

	cases := []struct {
		name   string
		status int
		loc    string
		want   bool
	}{
		{"401 always triggers", 401, "", true},
		{"302 to login path", 302, "/auth/login", true},
		{"302 to login with query", 302, "/auth/login?reason=expired", true},
		{"302 to unrelated path", 302, "/dashboard", false},
		{"200 no trigger", 200, "", false},
		{"500 no trigger", 500, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rsp := &http.Response{StatusCode: tc.status, Header: http.Header{}}
			if tc.loc != "" {
				rsp.Header.Set("Location", tc.loc)
			}
			if got := r.isLoggedOut(rsp); got != tc.want {
				t.Fatalf("status=%d loc=%q: got %v want %v", tc.status, tc.loc, got, tc.want)
			}
		})
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return u
}

// csrfTestServer simulates a site that requires a per-page CSRF token:
// GET /login.php returns an HTML form with a hidden input + sets a
// session cookie binding the rendered token to that session. POST
// /login.php only succeeds if the form body echoes that token back.
type csrfTestServer struct {
	mu          sync.Mutex
	pairs       map[string]string // session -> expected token
	getCount    atomic.Int64
	postCount   atomic.Int64
	loginCount  atomic.Int64
}

func newCSRFTestServer(t *testing.T) (*httptest.Server, *csrfTestServer) {
	t.Helper()
	st := &csrfTestServer{pairs: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/login.php", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			st.getCount.Add(1)
			session := fmt.Sprintf("sess-%d", st.getCount.Load())
			token := fmt.Sprintf("tok-%d", st.getCount.Load())
			st.mu.Lock()
			st.pairs[session] = token
			st.mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "SESSION", Value: session, Path: "/"})
			fmt.Fprintf(w, `<html><body><form method=POST>
				<input type="hidden" name="csrf_token" value="%s">
				<input type="hidden" name="form_id" value="login_form">
				<input type="text" name="username">
				<input type="password" name="password">
			</form></body></html>`, token)
			return
		}
		st.postCount.Add(1)
		c, err := r.Cookie("SESSION")
		if err != nil {
			http.Error(w, "no session", http.StatusBadRequest)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		st.mu.Lock()
		expect := st.pairs[c.Value]
		st.mu.Unlock()
		if expect == "" || r.Form.Get("csrf_token") != expect {
			http.Error(w, "csrf invalid", http.StatusForbidden)
			return
		}
		if r.Form.Get("username") != "admin" || r.Form.Get("password") != "hunter2" {
			http.Error(w, "bad creds", http.StatusUnauthorized)
			return
		}
		st.loginCount.Add(1)
		http.SetCookie(w, &http.Cookie{Name: "AUTH", Value: "ok", Path: "/"})
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, st
}

func TestReauth_CSRFFormFlow(t *testing.T) {
	srv, st := newCSRFTestServer(t)
	c, err := New(Options{
		Timeout:         5 * time.Second,
		FollowRedirects: false,
		BaseURL:         srv.URL,
		Login: &LoginConfig{
			URL:      "/login.php",
			Username: "admin",
			Password: "hunter2",
			CSRF:     true,
		},
	})
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	if err := c.Login(context.Background()); err != nil {
		t.Fatalf("login: %v", err)
	}
	if got := st.loginCount.Load(); got != 1 {
		t.Fatalf("want 1 successful login, got %d", got)
	}
	if got := st.getCount.Load(); got != 1 {
		t.Fatalf("want exactly 1 CSRF pre-fetch, got %d", got)
	}
	if got := st.postCount.Load(); got != 1 {
		t.Fatalf("want exactly 1 login POST (no retry loop), got %d", got)
	}
}

func TestReauth_CSRFFieldOverridePicksOnlyNamed(t *testing.T) {
	// Server insists on csrf_token being correct, but ALSO rejects any
	// POST that sets form_id (the override should suppress non-target
	// hidden inputs).
	srv, st := newCSRFTestServerStrict(t)
	c, err := New(Options{
		Timeout:         5 * time.Second,
		FollowRedirects: false,
		BaseURL:         srv.URL,
		Login: &LoginConfig{
			URL:       "/login.php",
			Username:  "admin",
			Password:  "hunter2",
			CSRF:      true,
			CSRFField: "csrf_token",
		},
	})
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	if err := c.Login(context.Background()); err != nil {
		t.Fatalf("login: %v", err)
	}
	if got := st.loginCount.Load(); got != 1 {
		t.Fatalf("want 1 successful login, got %d", got)
	}
}

// Same as csrfTestServer but rejects requests carrying form_id, so the
// CSRFField override is the only path through.
func newCSRFTestServerStrict(t *testing.T) (*httptest.Server, *csrfTestServer) {
	t.Helper()
	st := &csrfTestServer{pairs: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/login.php", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			st.getCount.Add(1)
			session := fmt.Sprintf("sess-%d", st.getCount.Load())
			token := fmt.Sprintf("tok-%d", st.getCount.Load())
			st.mu.Lock()
			st.pairs[session] = token
			st.mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "SESSION", Value: session, Path: "/"})
			fmt.Fprintf(w, `<html><body><form method=POST>
				<input type="hidden" name="csrf_token" value="%s">
				<input type="hidden" name="form_id" value="login_form">
			</form></body></html>`, token)
			return
		}
		st.postCount.Add(1)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.Form.Get("form_id") != "" {
			http.Error(w, "unexpected form_id", http.StatusBadRequest)
			return
		}
		c, err := r.Cookie("SESSION")
		if err != nil {
			http.Error(w, "no session", http.StatusBadRequest)
			return
		}
		st.mu.Lock()
		expect := st.pairs[c.Value]
		st.mu.Unlock()
		if r.Form.Get("csrf_token") != expect {
			http.Error(w, "csrf invalid", http.StatusForbidden)
			return
		}
		if r.Form.Get("username") != "admin" || r.Form.Get("password") != "hunter2" {
			http.Error(w, "bad creds", http.StatusUnauthorized)
			return
		}
		st.loginCount.Add(1)
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, st
}

func TestReauth_CSRFFallsBackWhenNoHiddenInputs(t *testing.T) {
	// Server returns a /login.php GET with NO hidden inputs.
	// Login flow must still proceed and succeed.
	srv, st := newLoginTestServer(t) // GET returns "<form>login</form>"
	c, err := New(Options{
		Timeout:         5 * time.Second,
		FollowRedirects: false,
		BaseURL:         srv.URL,
		Login: &LoginConfig{
			URL:      "/login.php",
			Username: "admin",
			Password: "hunter2",
			CSRF:     true,
		},
	})
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	if err := c.Login(context.Background()); err != nil {
		t.Fatalf("login: %v", err)
	}
	if got := st.loginCount.Load(); got != 1 {
		t.Fatalf("want 1 successful login (CSRF fallback path), got %d", got)
	}
}

func TestReauth_CSRFJSONInjectsOnlyMatchingKeys(t *testing.T) {
	// /login.php GET returns hidden inputs csrf_token + form_id.
	// JSON template only declares csrf_token — so form_id must NOT
	// be injected. Verify by inspecting the POST body server-side.
	var lastBody []byte
	mux := http.NewServeMux()
	st := &csrfTestServer{pairs: map[string]string{}}
	mux.HandleFunc("/login.php", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			st.getCount.Add(1)
			session := fmt.Sprintf("sess-%d", st.getCount.Load())
			token := fmt.Sprintf("tok-%d", st.getCount.Load())
			st.mu.Lock()
			st.pairs[session] = token
			st.mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "SESSION", Value: session, Path: "/"})
			fmt.Fprintf(w, `<input type="hidden" name="csrf_token" value="%s">
				<input type="hidden" name="form_id" value="login_form">`, token)
			return
		}
		buf := make([]byte, 4096)
		n, _ := r.Body.Read(buf)
		lastBody = buf[:n]
		st.loginCount.Add(1)
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	c, err := New(Options{
		Timeout:         5 * time.Second,
		FollowRedirects: false,
		BaseURL:         srv.URL,
		Login: &LoginConfig{
			URL:          "/login.php",
			Username:     "admin",
			Password:     "hunter2",
			BodyType:     "json",
			BodyTemplate: `{"username":"{{user}}","password":"{{pass}}","csrf_token":""}`,
			CSRF:         true,
		},
	})
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	if err := c.Login(context.Background()); err != nil {
		t.Fatalf("login: %v", err)
	}
	body := string(lastBody)
	if !strings.Contains(body, `"csrf_token":"tok-1"`) {
		t.Fatalf("expected csrf_token to be injected into JSON body, got %s", body)
	}
	if strings.Contains(body, "form_id") {
		t.Fatalf("form_id must NOT appear in JSON body (no matching key), got %s", body)
	}
}

func TestParseHiddenInputs_MultipleAndDuplicates(t *testing.T) {
	body := []byte(`<html>
		<input type="hidden" name="a" value="1">
		<input type="text"   name="not_hidden" value="x">
		<input name="missing_type" value="ignored">
		<INPUT TYPE="HIDDEN" NAME="b" VALUE="2">
		<input type="hidden" name="a" value="3">
	</html>`)
	got := parseHiddenInputs(body)
	if got == nil {
		t.Fatalf("expected non-nil map")
	}
	if got["a"] != "3" {
		t.Fatalf("expected last-write-wins on duplicate name a, got %q", got["a"])
	}
	if got["b"] != "2" {
		t.Fatalf("expected case-insensitive type=hidden match for b, got %q", got["b"])
	}
	if _, ok := got["not_hidden"]; ok {
		t.Fatalf("non-hidden input must not be captured")
	}
	if _, ok := got["missing_type"]; ok {
		t.Fatalf("input without type=hidden must not be captured")
	}
}

func TestReauth_CSRFFetchedOncePerLoginCycle(t *testing.T) {
	// Under a thundering herd of concurrent ensureFresh calls observing
	// the same generation, only ONE login cycle runs — and only ONE
	// CSRF pre-fetch GET hits the server. The mutex + gen check inside
	// ensureFresh is responsible for collapsing duplicates.
	srv, st := newCSRFTestServer(t)
	c, err := New(Options{
		Timeout:         5 * time.Second,
		FollowRedirects: false,
		BaseURL:         srv.URL,
		Login: &LoginConfig{
			URL:      "/login.php",
			Username: "admin",
			Password: "hunter2",
			CSRF:     true,
		},
	})
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	const N = 25
	startGen := c.reauth.gen.Load()
	var wg sync.WaitGroup
	errs := make(chan error, N)
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := c.reauth.ensureFresh(context.Background(), startGen); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("ensureFresh: %v", e)
	}
	if got := st.getCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 CSRF pre-fetch under herd, got %d", got)
	}
	if got := st.loginCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 login under herd, got %d", got)
	}
}
