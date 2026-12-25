package web

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/phischdev/pushwarden/internal/testpasskey"
)

func TestSecretsOnlyHashedInDB(t *testing.T) {
	e := newEnv(t)
	k, b := e.register(), e.browser()
	code := e.code()
	b.login(k)
	b.beginLogin()
	token, _ := base64.RawURLEncoding.DecodeString(b.cookies[SessionCookie])
	if len(token) != 32 {
		t.Fatal(len(token))
	}
	login, _ := base64.RawURLEncoding.DecodeString(b.cookies[loginCookie])
	for _, f := range []string{e.path, e.path + "-wal"} {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for name, s := range map[string][]byte{"code": []byte(code), "token": token, "cookie": []byte(b.cookies[SessionCookie]),
			"ceremony": login, "ceremony cookie": []byte(b.cookies[loginCookie])} {
			if bytes.Contains(raw, s) {
				t.Errorf("%s in plain text in %s", name, filepath.Base(f))
			}
		}
	}
}

func TestNoSessionNoData(t *testing.T) {
	e := newEnv(t)
	k := e.register()
	public := map[string]bool{"POST /api/login/begin": true, "POST /api/login/finish": true,
		"POST /api/register/begin": true, "POST /api/register/finish": true}
	n := 0
	for _, r := range e.a.routes() {
		if public[r.pattern] != r.public {
			t.Errorf("%s: public = %v", r.pattern, r.public)
		}
		if r.public {
			continue
		}
		n++
		method, path, _ := strings.Cut(strings.ReplaceAll(r.pattern, "{id}", "x"), " ")
		for _, c := range []string{"", "wrong", base64.RawURLEncoding.EncodeToString(make([]byte, 32))} {
			b := e.browser()
			if c != "" {
				b.cookies[SessionCookie] = c
			}
			w := b.want(401, method, path, "")
			if w.Body.String() != "{\"error\":\"not signed in\"}\n" {
				t.Errorf("%s: %s", r.pattern, w.Body)
			}
		}
	}
	if n < 4 { // removing a passkey is a route of App, TestAppRoutesNeedSession covers it
		t.Fatal("too few routes checked")
	}
	h := e.a.RequireSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, SessionFrom(r.Context()).ID)
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 401 {
		t.Fatal(w.Code)
	}
	b := e.browser()
	id := b.login(k)
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: SessionCookie, Value: b.cookies[SessionCookie]})
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Body.String() != id || id == b.cookies[SessionCookie] {
		t.Fatalf("%s, want %s", w.Body, id)
	}
}

func TestChangingRoutesNeedOrigin(t *testing.T) {
	e := newEnv(t)
	b := e.browser()
	b.login(e.register())
	for _, o := range []string{"", "null", "http://warden.example.test", "https://warden.example.test:444", "https://evil.example", origin + "/"} {
		b.origin = o
		for _, r := range e.a.routes() {
			method, path, _ := strings.Cut(strings.ReplaceAll(r.pattern, "{id}", "x"), " ")
			if method != "GET" {
				b.want(403, method, path, `{}`)
			}
		}
	}
	b.want(200, "GET", "/api/sessions", "")
}

func TestHugeBodyRejected(t *testing.T) {
	e := newEnv(t)
	huge := `{"name":"` + strings.Repeat("a", maxBody) + `"}`
	e.browser().want(400, "POST", "/api/login/begin", huge)
	e.browser().want(400, "POST", "/api/register/begin", huge)
}

func TestBrokenBodyKeepsCeremony(t *testing.T) {
	e := newEnv(t)
	k, b := testpasskey.New(t), e.browser()
	cc := b.beginRegister(e.code())
	b.want(400, "POST", "/api/register/finish", strings.Repeat("a", maxBody+1))
	if w := b.do("POST", "/api/register/finish", body(k.Create(t, cc, testpasskey.Opts{}))); w.Code != 201 {
		t.Fatal(w.Code, w.Body)
	}
}

// lockDB holds the write lock. Every attempt to write, even an empty one, would run into the 5 s limit.
func (e *env) lockDB() (unlock func()) {
	e.t.Helper()
	db, err := sql.Open("sqlite", "file:"+e.path+"?_txlock=immediate")
	if err != nil {
		e.t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		e.t.Fatal(err)
	}
	return func() { tx.Rollback(); db.Close() }
}

// A flood of visitors without a session must write nothing and push out no open ceremony.
func TestPublicFloodWritesNothing(t *testing.T) {
	e := newEnv(t)
	k, b, member, reg := e.register(), e.browser(), e.browser(), e.browser()
	member.login(k)
	ca := b.beginLogin()
	newKey := testpasskey.New(t)
	cc := reg.beginRegister(e.code())
	foreign := testpasskey.New(t)
	foreign.User = k.User

	unlock := e.lockDB()
	t0 := time.Now()
	token := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	var wg sync.WaitGroup
	for range 64 {
		wg.Go(func() {
			for range 20 {
				do := func(path, body, cookie, value string) *httptest.ResponseRecorder {
					method := "POST"
					if path == "/api/sessions" {
						method = "GET"
					}
					r := httptest.NewRequest(method, path, strings.NewReader(body))
					r.Header.Set("Origin", origin)
					if cookie != "" {
						r.AddCookie(&http.Cookie{Name: cookie, Value: value})
					}
					w := httptest.NewRecorder()
					e.h.ServeHTTP(w, r)
					return w
				}
				w := do("/api/login/begin", "{}", "", "")
				var got protocol.CredentialAssertion
				if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil {
					t.Errorf("begin: %d %s", w.Code, w.Body)
					return
				}
				answer := string(body(foreign.Assert(t, &got, testpasskey.Opts{})))
				if w = do("/api/login/finish", answer, loginCookie, w.Result().Cookies()[0].Value); w.Code != 403 {
					t.Errorf("finish: %d", w.Code)
				}
				if w = do("/api/login/finish", "{}", loginCookie, "wrong"); w.Code != 403 {
					t.Errorf("finish without a seal: %d", w.Code)
				}
				if w = do("/api/register/begin", `{"code":"00000000000000000000"}`, "", ""); w.Code != 403 && w.Code != 429 {
					t.Errorf("register/begin: %d", w.Code)
				}
				if w = do("/api/register/finish", "{}", registerCookie, token); w.Code != 403 {
					t.Errorf("register/finish: %d", w.Code)
				}
				if w = do("/api/sessions", "", SessionCookie, token); w.Code != 401 {
					t.Errorf("wrong session: %d", w.Code)
				}
			}
		})
	}
	wg.Wait()
	member.want(200, "GET", "/api/sessions", "")
	t.Log("Dauer", time.Since(t0))
	unlock()

	if w := b.do("POST", "/api/login/finish", body(k.Assert(t, ca, testpasskey.Opts{}))); w.Code != 200 {
		t.Fatal("open login pushed out:", w.Code)
	}
	if w := reg.do("POST", "/api/register/finish", body(newKey.Create(t, cc, testpasskey.Opts{}))); w.Code != 201 {
		t.Fatal("open registration pushed out:", w.Code)
	}
}

func TestPublicLimitLeavesSessionRoutesFree(t *testing.T) {
	e := newEnv(t)
	b := e.browser()
	b.login(e.register())
	for range maxPublic {
		e.a.public <- struct{}{}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, r := range e.a.routes() {
		if !r.public {
			continue
		}
		_, path, _ := strings.Cut(r.pattern, " ")
		req := httptest.NewRequestWithContext(ctx, "POST", path, strings.NewReader("{}"))
		req.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, req)
		if w.Code != 503 {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	b.want(200, "GET", "/api/sessions", "")
	// A body that is too long fails before it waits for a slot.
	b.want(400, "POST", "/api/login/begin", strings.Repeat("a", maxBody+1))
}
