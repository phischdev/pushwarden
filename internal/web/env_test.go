package web

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/phischdev/pushwarden/internal/store"
	"github.com/phischdev/pushwarden/internal/testpasskey"
)

const origin = "https://warden.example.test"

var start = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

type env struct {
	t      *testing.T
	st     *store.Store
	a      *Auth
	h      http.Handler
	path   string
	now    atomic.Int64
	ended  []string
	origin string
}

func newEnv(t *testing.T) *env { return newEnvAt(t, origin, "warden.example.test") }

func newEnvAt(t *testing.T, origin, rp string) *env {
	t.Helper()
	e := &env{t: t, path: filepath.Join(t.TempDir(), "w.db"), origin: origin}
	st, err := store.Open(e.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	wa, err := webauthn.New(&webauthn.Config{RPID: rp, RPDisplayName: "Warden", RPOrigins: []string{origin}})
	if err != nil {
		t.Fatal(err)
	}
	e.st = st
	e.a = NewAuth(st, wa, AuthConfig{Origin: origin, Now: e.time, OnSessionEnd: func(id string) { e.ended = append(e.ended, id) }})
	mux := http.NewServeMux()
	e.a.Mount(mux)
	e.h = mux
	return e
}

func (e *env) time() time.Time { return start.Add(time.Duration(e.now.Load())) }

func (e *env) advance(d time.Duration) { e.now.Add(int64(d)) }

// browser keeps cookies like a real one, but also checks their attributes.
type browser struct {
	e       *env
	cookies map[string]string
	origin  string
}

func (e *env) browser() *browser {
	return &browser{e: e, cookies: map[string]string{}, origin: e.origin}
}

func (b *browser) do(method, path string, body []byte) *httptest.ResponseRecorder {
	b.e.t.Helper()
	r := httptest.NewRequest(method, path, bytes.NewReader(body))
	if b.origin != "" {
		r.Header.Set("Origin", b.origin)
	}
	for n, v := range b.cookies {
		r.AddCookie(&http.Cookie{Name: n, Value: v})
	}
	w := httptest.NewRecorder()
	b.e.h.ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		// Over https with __Host- and Secure, on http://localhost without both.
		secure := strings.HasPrefix(b.e.origin, "https://")
		if strings.HasPrefix(c.Name, "__Host-") != secure || c.Secure != secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" {
			b.e.t.Fatalf("cookie attributes: %v", c)
		}
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c.Value
		}
	}
	return w
}

func (b *browser) want(status int, method, path, body string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	w := b.do(method, path, []byte(body))
	if w.Code != status {
		b.e.t.Fatalf("%s %s: %d %s, want %d", method, path, w.Code, w.Body, status)
	}
	return w
}

func parse[T any](t *testing.T, w *httptest.ResponseRecorder) *T {
	t.Helper()
	v := new(T)
	if err := json.Unmarshal(w.Body.Bytes(), v); err != nil {
		t.Fatalf("%v: %s", err, w.Body)
	}
	return v
}

func (e *env) code() string {
	e.t.Helper()
	c, err := IssueCode(context.Background(), e.st, e.time())
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

func (b *browser) beginRegister(code string) *protocol.CredentialCreation {
	b.e.t.Helper()
	return parse[protocol.CredentialCreation](b.e.t, b.want(200, "POST", "/api/register/begin", `{"code":"`+code+`","name":"iCloud"}`))
}

func body(r *http.Request) []byte {
	b, _ := io.ReadAll(r.Body)
	return b
}

func (e *env) register() *testpasskey.Key {
	e.t.Helper()
	k, b := testpasskey.New(e.t), e.browser()
	cc := b.beginRegister(e.code())
	if w := b.do("POST", "/api/register/finish", body(k.Create(e.t, cc, testpasskey.Opts{Origin: e.origin}))); w.Code != 201 {
		e.t.Fatalf("registration: %d %s", w.Code, w.Body)
	}
	return k
}

func (b *browser) beginLogin() *protocol.CredentialAssertion {
	b.e.t.Helper()
	return parse[protocol.CredentialAssertion](b.e.t, b.want(200, "POST", "/api/login/begin", `{"name":"iPhone"}`))
}

func (b *browser) login(k *testpasskey.Key) string {
	b.e.t.Helper()
	w := b.do("POST", "/api/login/finish", body(k.Assert(b.e.t, b.beginLogin(), testpasskey.Opts{Origin: b.e.origin})))
	if w.Code != 200 {
		b.e.t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	return parse[struct{ Session string }](b.e.t, w).Session
}

func (e *env) passkeys() int {
	ps, err := e.st.Passkeys(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	return len(ps)
}
