package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/phischdev/pushwarden/internal/store"
	"github.com/phischdev/pushwarden/internal/testpasskey"
	"github.com/phischdev/pushwarden/internal/web"
)

const secret = "VERY-SECRET"

func testEnv(t *testing.T, over map[string]string) func(string) string {
	m := map[string]string{
		"WARDEN_DB": filepath.Join(t.TempDir(), "w.db"), "WARDEN_ORIGIN": "https://warden.example.test",
		"WARDEN_RP_ID": "warden.example.test", "WARDEN_AIRLOCK_SECRET": secret,
	}
	for k, v := range over {
		m[k] = v
	}
	return func(k string) string { return m[k] }
}

func TestUnknownCommand(t *testing.T) {
	err := run(t.Context(), []string{"cdoe"}, testEnv(t, nil), io.Discard)
	if err == nil {
		t.Fatal("accepted")
	}
	if !strings.Contains(err.Error(), "warden egress") || strings.Contains(err.Error(), "ausgang") {
		t.Error(err)
	}
}

func TestEgressHasTwoNames(t *testing.T) {
	for _, name := range []string{"egress", "ausgang"} {
		if err := run(t.Context(), []string{name}, testEnv(t, nil), io.Discard); err == nil || err.Error() != "WARDEN_LISTEN is missing" {
			t.Errorf("%s: %v", name, err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := run(ctx, []string{name}, testEnv(t, map[string]string{"WARDEN_LISTEN": "127.0.0.1:0"}), io.Discard); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// After a crash: open claims become unclear, old ones disappear, grants that exist despite the stop are revoked.
func TestStartRecoversPrunesAndSweeps(t *testing.T) {
	revoked := make(chan string, 10)
	al := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "DELETE":
			revoked <- r.URL.Path
			io.WriteString(w, "{}")
		case strings.HasSuffix(r.URL.Path, "/grants"):
			io.WriteString(w, `{"grants":[{"id":"g1"}]}`)
		default:
			io.WriteString(w, "[]")
		}
	}))
	defer al.Close()
	cfg, err := loadConfig(testEnv(t, map[string]string{"WARDEN_AIRLOCK_URL": al.URL}))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(cfg.db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.Claim(t.Context(), "r1", store.LogEntry{At: time.Now(), RequestID: "r1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Claim(t.Context(), "old", store.LogEntry{At: time.Now().Add(-91 * 24 * time.Hour), RequestID: "old"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetHalted(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, ln) }()
	select {
	case p := <-revoked:
		if !strings.HasSuffix(p, "/g1") {
			t.Error(p)
		}
	case <-time.After(5 * time.Second):
		t.Error("grant not revoked")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if s, err := st.ClaimState(t.Context(), "r1"); err != nil || s != store.ClaimUnclear {
		t.Error(s, err)
	}
	if s, err := st.ClaimState(t.Context(), "old"); err != nil || s != store.ClaimNone {
		t.Error(s, err)
	}
}

// The service and "warden code" use the same database at the same time; SIGTERM ends the service cleanly.
func TestServeCodeAndStop(t *testing.T) {
	al := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secret {
			t.Error("secret is missing")
		}
		io.WriteString(w, "[]")
	}))
	defer al.Close()
	env := testEnv(t, map[string]string{"WARDEN_AIRLOCK_URL": al.URL})
	var out bytes.Buffer
	if err := run(t.Context(), []string{"code"}, env, &out); err == nil || out.Len() != 0 {
		t.Fatal("code without a database")
	}
	cfg, err := loadConfig(env)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, ln) }()

	base := "http://" + ln.Addr().String()
	resp, err := http.Get(base + "/api/sessions")
	if err != nil || resp.StatusCode != 401 {
		t.Fatal(resp, err)
	}
	resp.Body.Close()
	if err := run(t.Context(), []string{"code"}, env, &out); err != nil {
		t.Fatal(err)
	}
	code := strings.TrimSuffix(out.String(), "\n")
	if !regexp.MustCompile(`^[0-9A-Z]{20}$`).MatchString(code) {
		t.Fatalf("%q", code)
	}
	req, _ := http.NewRequest("POST", base+"/api/register/begin", strings.NewReader(`{"code":"`+code+`"}`))
	req.Header.Set("Origin", "https://warden.example.test")
	if resp, err = http.DefaultClient.Do(req); err != nil || resp.StatusCode != 200 {
		t.Fatal(resp, err)
	}
	resp.Body.Close()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("does not stop")
	}
	if fi, err := os.Stat(cfg.db); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatal(fi.Mode(), err)
	}
}

// A webhook triggers a poll at once, and an open page does not hold up the shutdown.
func TestHookKicksAndOpenPageDoesNotBlockStop(t *testing.T) {
	polls := make(chan struct{}, 100)
	al := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/pending") {
			polls <- struct{}{}
		}
		io.WriteString(w, "[]")
	}))
	defer al.Close()
	cfg, err := loadConfig(testEnv(t, map[string]string{"WARDEN_AIRLOCK_URL": al.URL, "WARDEN_HOOK_TOKEN": "tok"}))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, ln) }()
	<-polls
	start := time.Now()
	req, _ := http.NewRequest("POST", "http://"+ln.Addr().String()+"/hook", strings.NewReader(`{"any":1}`))
	req.Header.Set("Authorization", "Bearer tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 204 {
		t.Fatal(resp, err)
	}
	resp.Body.Close()
	<-polls
	if d := time.Since(start); d > pollEvery/2 {
		t.Fatalf("polled only after %v", d)
	}

	st, err := store.Open(cfg.db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	call := func(method, path, token string, status int) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(method, "http://"+ln.Addr().String()+path, nil)
		req.Header.Set("Origin", cfg.origin)
		req.AddCookie(&http.Cookie{Name: web.SessionCookie, Value: token})
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != status {
			t.Fatal(resp, err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}
	// Signing out ends the open connection of this session.
	first := openSession(t, st, "s1")
	page := call("GET", "/api/events", first, 200)
	call("POST", "/api/logout", first, 204)
	ended := make(chan struct{})
	go func() { io.Copy(io.Discard, page.Body); close(ended) }()
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
		t.Fatal("connection survives signing out")
	}

	call("GET", "/api/events", openSession(t, st, "s2"), 200)
	start = time.Now()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > shutdownTimeout/2 {
		t.Fatalf("shutdown took %v", d)
	}
}

func openSession(t *testing.T, st *store.Store, id string) string {
	t.Helper()
	raw := bytes.Repeat([]byte(id), 16)
	c := testpasskey.New(t).Credential(t)
	if err := st.AddPasskey(t.Context(), "test", c, time.Now()); err != nil {
		t.Fatal(err)
	}
	s := store.Session{ID: id, Name: "test", ExpiresAt: time.Now().Add(time.Hour)}
	if err := st.StartSession(t.Context(), c, c, s, sha256.Sum256(raw), sha256.Sum256([]byte(id)), "", time.Now()); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func TestServerLimits(t *testing.T) {
	s := newServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err == nil {
			t.Error("body without a limit")
		}
	}))
	if s.ReadHeaderTimeout <= 0 || s.ReadTimeout <= 0 || s.WriteTimeout <= 0 || s.IdleTimeout <= 0 || s.MaxHeaderBytes <= 0 {
		t.Fatal("a limit is missing")
	}
	s.Handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/", strings.NewReader(strings.Repeat("a", maxBody+1))))
}

func TestRenderCommand(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "warden.yaml")
	os.WriteFile(in, []byte(`{"domain":"localhost"}`), 0o600)
	air := filepath.Join(dir, "airlock.yaml")
	os.WriteFile(air, []byte("providers: { demo: { type: http, url: http://demo:8080/mcp } }\nagents: { bot: {} }"), 0o600)
	args := []string{"render", "-input", in, "-airlock", air, "-hashes", filepath.Join(dir, "c.json"), "-secret", filepath.Join(dir, "m"), "-output", filepath.Join(dir, "a.yaml")}
	for _, want := range []string{"changed\n", "unchanged\n"} {
		var out strings.Builder
		if err := run(t.Context(), args, func(string) string { return "" }, &out); err != nil || out.String() != want {
			t.Fatalf("%q %v", out.String(), err)
		}
	}
	// The user's file is never overwritten.
	if err := run(t.Context(), []string{"render", "-input", in, "-airlock", air, "-hashes", filepath.Join(dir, "c.json"), "-secret", filepath.Join(dir, "m"), "-output", filepath.Join(dir, ".", "airlock.yaml")}, func(string) string { return "" }, io.Discard); err == nil {
		t.Error("overwrote the user's file")
	}
	if err := run(t.Context(), []string{"render", "extra"}, func(string) string { return "" }, io.Discard); err == nil {
		t.Error("accepted an unknown argument")
	}
}
