package httpx

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Happy path: Login seeds the jar, VerifyAuth sees the protected page
// respond 200, status is reported as OK with the raw HTTP code in the
// reason so the scanner can log it verbatim.
func TestVerifyAuth_OKAfterLogin(t *testing.T) {
	srv, _ := newLoginTestServer(t)
	client := newAuthenticatedClient(t, srv.URL)

	if err := client.Login(context.Background()); err != nil {
		t.Fatalf("initial login: %v", err)
	}

	status, err := client.VerifyAuth(context.Background(), srv.URL+"/private")
	if err != nil {
		t.Fatalf("VerifyAuth: %v", err)
	}
	if !status.OK {
		t.Fatalf("want OK=true, got %+v", status)
	}
	if status.Status != 200 {
		t.Fatalf("want status 200, got %d", status.Status)
	}
}

// Fail path 1: no login performed, so the protected page 302s to the
// login URL. VerifyAuth must surface this as OK=false (and must not
// transparently re-auth — we want to observe the real server reply).
func TestVerifyAuth_FailsOnRedirectToLogin(t *testing.T) {
	srv, st := newLoginTestServer(t)
	client := newAuthenticatedClient(t, srv.URL)
	// Deliberately skip client.Login — the jar has no SESSION cookie.

	status, err := client.VerifyAuth(context.Background(), srv.URL+"/private")
	if err != nil {
		t.Fatalf("VerifyAuth: %v", err)
	}
	if status.OK {
		t.Fatalf("want OK=false on 302->login, got %+v", status)
	}
	if status.Status != http.StatusFound {
		t.Fatalf("want 302, got %d", status.Status)
	}
	if got := st.loginCount.Load(); got != 0 {
		t.Fatalf("VerifyAuth must not trigger re-auth, got %d logins", got)
	}
}

// Fail path 2: explicit 401 on the protected page. Covers bearer/cookie
// auth targets that don't use redirects at all.
func TestVerifyAuth_FailsOn401(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	c, err := New(Options{Timeout: 2 * time.Second, BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	status, err := c.VerifyAuth(context.Background(), srv.URL+"/")
	if err != nil {
		t.Fatalf("VerifyAuth: %v", err)
	}
	if status.OK || status.Status != 401 {
		t.Fatalf("want OK=false 401, got %+v", status)
	}
}

// Session persistence: after Login + VerifyAuth, a regular client.Get
// to another protected path must succeed using the same cookie jar
// — proving the session cookie survives from the login hop through
// the verify probe into normal scan traffic.
func TestVerifyAuth_SessionCookieReusedAcrossRequests(t *testing.T) {
	srv, st := newLoginTestServer(t)
	client := newAuthenticatedClient(t, srv.URL)

	if err := client.Login(context.Background()); err != nil {
		t.Fatalf("initial login: %v", err)
	}

	status, err := client.VerifyAuth(context.Background(), srv.URL+"/private")
	if err != nil || !status.OK {
		t.Fatalf("verify: err=%v status=%+v", err, status)
	}

	// Same jar, different endpoint — must not re-auth, must not 302.
	rsp, err := client.Get(context.Background(), srv.URL+"/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	if rsp.StatusCode != 200 || string(rsp.Body) != "ok" {
		t.Fatalf("want 200 ok from reused session, got %d %q", rsp.StatusCode, string(rsp.Body))
	}
	if got := st.loginCount.Load(); got != 1 {
		t.Fatalf("session cookie should have been reused (1 login only), got %d", got)
	}
}

// FollowRedirects=true path: a scan normally configured to chase 302s
// would otherwise see a 200 from the login page itself and mis-flag
// the session as valid. VerifyAuth must pin no-redirect per-call so
// the 302 stays visible.
func TestVerifyAuth_IgnoresFollowRedirectsOption(t *testing.T) {
	srv, _ := newLoginTestServer(t)
	c, err := New(Options{
		Timeout:         2 * time.Second,
		FollowRedirects: true, // would mask the 302 without the probe override
		BaseURL:         srv.URL,
		Login: &LoginConfig{
			URL:      "/login.php",
			Username: "admin",
			Password: "hunter2",
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// No Login call — the jar is empty and the protected path 302s.
	status, err := c.VerifyAuth(context.Background(), srv.URL+"/private")
	if err != nil {
		t.Fatalf("VerifyAuth: %v", err)
	}
	if status.OK {
		t.Fatalf("want OK=false even with FollowRedirects=true, got %+v", status)
	}
	if status.Status != http.StatusFound {
		t.Fatalf("want 302, got %d", status.Status)
	}
}
