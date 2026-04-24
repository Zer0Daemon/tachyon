package httpx

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// jsonLoginServer simulates a token-based API: POST /auth with JSON
// credentials returns a fresh JWT, and /api/* checks for a matching
// Bearer token, returning 401/403 (configurable) otherwise.
type jsonLoginServer struct {
	wantUser       string
	wantPass       string
	currentToken   atomic.Value // string
	loginCount     atomic.Int64
	protectedCount atomic.Int64
	expiredStatus  atomic.Int32 // 401 or 403 for "not authorized"
	// forceReject, when true, makes /api/hello return expiredStatus
	// no matter what token the caller presents. Simulates a
	// permission error the client can't fix by re-authenticating.
	forceReject atomic.Bool
}

func newJSONLoginServer(t *testing.T) (*httptest.Server, *jsonLoginServer) {
	t.Helper()
	s := &jsonLoginServer{
		wantUser: "alice",
		wantPass: "s3cret!",
	}
	s.expiredStatus.Store(401)
	s.currentToken.Store("")

	mux := http.NewServeMux()

	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			http.Error(w, "want json", http.StatusBadRequest)
			return
		}
		var body map[string]string
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &body); err != nil {
			http.Error(w, "parse", http.StatusBadRequest)
			return
		}
		if body["email"] != s.wantUser || body["password"] != s.wantPass {
			http.Error(w, "bad creds", http.StatusUnauthorized)
			return
		}
		s.loginCount.Add(1)
		// Mint a fresh JWT with exp 1h in the future.
		claims := map[string]any{
			"sub": body["email"],
			"exp": time.Now().Add(1 * time.Hour).Unix(),
			"iat": time.Now().Unix(),
			"gen": s.loginCount.Load(),
		}
		tok := makeJWT(t, claims)
		s.currentToken.Store(tok)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"access_token": tok,
			"type":         "Bearer",
		})
	})

	mux.HandleFunc("/api/hello", func(w http.ResponseWriter, r *http.Request) {
		s.protectedCount.Add(1)
		if s.forceReject.Load() {
			w.WriteHeader(int(s.expiredStatus.Load()))
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
			return
		}
		auth := r.Header.Get("Authorization")
		want := "Bearer " + s.currentToken.Load().(string)
		if s.currentToken.Load().(string) == "" || auth != want {
			w.WriteHeader(int(s.expiredStatus.Load()))
			_, _ = w.Write([]byte(`{"error":"expired"}`))
			return
		}
		_, _ = w.Write([]byte(`{"hello":"world"}`))
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, s
}

func newJSONAuthClient(t *testing.T, target string) *Client {
	t.Helper()
	c, err := New(Options{
		Timeout:         5 * time.Second,
		FollowRedirects: false,
		BaseURL:         target,
		Login: &LoginConfig{
			URL:          target + "/auth",
			Username:     "alice",
			Password:     "s3cret!",
			BodyType:     "json",
			BodyTemplate: `{"email":"{{user}}","password":"{{pass}}"}`,
		},
	})
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	return c
}

func TestJSONLogin_AdoptsBearerFromResponse(t *testing.T) {
	srv, st := newJSONLoginServer(t)
	c := newJSONAuthClient(t, srv.URL)

	if err := c.Login(context.Background()); err != nil {
		t.Fatalf("login: %v", err)
	}
	if st.loginCount.Load() != 1 {
		t.Fatalf("expected exactly 1 login, got %d", st.loginCount.Load())
	}
	if got := c.currentJWT(); got == "" {
		t.Fatalf("client should have adopted a JWT after login")
	}

	rsp, err := c.Get(context.Background(), srv.URL+"/api/hello")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	if rsp.StatusCode != 200 {
		t.Fatalf("expected 200 with bearer attached, got %d body=%q", rsp.StatusCode, rsp.Body)
	}
}

func TestSessionRefresh_On403(t *testing.T) {
	srv, st := newJSONLoginServer(t)
	st.expiredStatus.Store(403)
	c := newJSONAuthClient(t, srv.URL)

	if err := c.Login(context.Background()); err != nil {
		t.Fatalf("login: %v", err)
	}
	// Simulate server-side token invalidation mid-scan.
	st.currentToken.Store("")

	rsp, err := c.Get(context.Background(), srv.URL+"/api/hello")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	if rsp.StatusCode != 200 {
		t.Fatalf("expected 200 after 403-triggered re-auth, got %d body=%q", rsp.StatusCode, rsp.Body)
	}
	if st.loginCount.Load() != 2 {
		t.Fatalf("expected exactly 2 logins (initial + 403 retry), got %d", st.loginCount.Load())
	}
}

func TestSessionRefresh_On401(t *testing.T) {
	srv, st := newJSONLoginServer(t)
	st.expiredStatus.Store(401)
	c := newJSONAuthClient(t, srv.URL)

	if err := c.Login(context.Background()); err != nil {
		t.Fatalf("login: %v", err)
	}
	st.currentToken.Store("")

	rsp, err := c.Get(context.Background(), srv.URL+"/api/hello")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	if rsp.StatusCode != 200 {
		t.Fatalf("expected 200 after 401-triggered re-auth, got %d", rsp.StatusCode)
	}
	if st.loginCount.Load() != 2 {
		t.Fatalf("expected exactly 2 logins (initial + 401 retry), got %d", st.loginCount.Load())
	}
}

func TestNoInfiniteLoginLoop_OnPersistent403(t *testing.T) {
	srv, st := newJSONLoginServer(t)
	st.expiredStatus.Store(403)
	c := newJSONAuthClient(t, srv.URL)

	if err := c.Login(context.Background()); err != nil {
		t.Fatalf("login: %v", err)
	}
	// Force a permanent 403 on the protected endpoint — no amount
	// of re-logging in will fix this. The client must retry once
	// and then surface the 403 rather than loop forever.
	st.forceReject.Store(true)

	done := make(chan struct {
		code int
		err  error
	}, 1)
	go func() {
		rsp, err := c.Get(context.Background(), srv.URL+"/api/hello")
		if err != nil {
			done <- struct {
				code int
				err  error
			}{0, err}
			return
		}
		done <- struct {
			code int
			err  error
		}{rsp.StatusCode, nil}
	}()

	select {
	case r := <-done:
		if r.err != nil {
			t.Fatalf("GET err: %v", r.err)
		}
		if r.code != 403 {
			t.Fatalf("expected persistent 403 to propagate, got %d", r.code)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("GET blocked — likely an infinite re-auth loop")
	}

	if got := st.loginCount.Load(); got != 2 {
		t.Fatalf("expected exactly 2 logins (initial + 1 retry), got %d", got)
	}
}

func TestInterpolateJSONTemplate_EscapesSpecials(t *testing.T) {
	got := interpolateJSONTemplate(`{"u":"{{user}}","p":"{{pass}}"}`, `al"ice`, "sec\nret")
	var m map[string]string
	if err := json.Unmarshal([]byte(got), &m); err != nil {
		t.Fatalf("expected interpolated JSON to remain valid, got %q err=%v", got, err)
	}
	if m["u"] != `al"ice` || m["p"] != "sec\nret" {
		t.Fatalf("round-trip mismatch: %+v", m)
	}
}

func TestInterpolateFormTemplate_URLEncodes(t *testing.T) {
	got := interpolateFormTemplate("email={{user}}&pwd={{pass}}", "a+b@example.com", "p&q")
	want := fmt.Sprintf("email=%s&pwd=%s", "a%2Bb%40example.com", "p%26q")
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}
