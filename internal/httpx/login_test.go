package httpx

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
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
