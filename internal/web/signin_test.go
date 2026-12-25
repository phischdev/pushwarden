package web

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/phischdev/pushwarden/internal/testpasskey"
)

func TestLoginRejects(t *testing.T) {
	e := newEnv(t)
	k := e.register()
	try := func(name string, key *testpasskey.Key, o testpasskey.Opts) {
		t.Helper()
		b := e.browser()
		w := b.do("POST", "/api/login/finish", body(key.Assert(t, b.beginLogin(), o)))
		if w.Code != 403 || b.cookies[SessionCookie] != "" {
			t.Errorf("%s: %d %v", name, w.Code, b.cookies)
		}
	}
	foreign := testpasskey.New(t)
	foreign.User = k.User
	try("without UV", k, testpasskey.Opts{NoUV: true})
	try("fremder Origin", k, testpasskey.Opts{Origin: "https://evil.example"})
	try("foreign challenge", k, testpasskey.Opts{Challenge: make([]byte, 32)})
	try("foreign key", foreign, testpasskey.Opts{})
	foreign.ID = k.ID
	try("falsche Unterschrift", foreign, testpasskey.Opts{})
	u := k.User
	k.User = []byte("jemand anders")
	try("anderer Benutzer", k, testpasskey.Opts{})
	k.User = u
	e.browser().login(k)
}

func TestLoginCeremonyOnceAndExpires(t *testing.T) {
	e := newEnv(t)
	k, b := e.register(), e.browser()
	ca := b.beginLogin()
	if len(ca.Response.AllowedCredentials) != 0 || ca.Response.UserVerification != protocol.VerificationRequired {
		t.Fatalf("%+v", ca.Response)
	}
	answer := body(k.Assert(t, ca, testpasskey.Opts{}))
	cookie := b.cookies[loginCookie]
	if w := b.do("POST", "/api/login/finish", answer); w.Code != 200 {
		t.Fatal(w.Code)
	}
	b.cookies[loginCookie] = cookie
	if w := b.do("POST", "/api/login/finish", answer); w.Code != 403 {
		t.Fatal("repeated:", w.Code)
	}
	ca = b.beginLogin()
	e.advance(2 * time.Minute)
	if w := b.do("POST", "/api/login/finish", body(k.Assert(t, ca, testpasskey.Opts{}))); w.Code != 403 {
		t.Fatal("expired:", w.Code)
	}
}

// Login and registration are separate kinds, even if somebody swaps the cookies.
func TestCeremonyKindsAreSeparate(t *testing.T) {
	e := newEnv(t)
	k, b := e.register(), e.browser()
	cc := b.beginRegister(e.code())
	b.cookies[loginCookie] = b.cookies[registerCookie]
	ca := &protocol.CredentialAssertion{}
	ca.Response.Challenge, ca.Response.RelyingPartyID = cc.Response.Challenge, "warden.example.test"
	if w := b.do("POST", "/api/login/finish", body(k.Assert(t, ca, testpasskey.Opts{}))); w.Code != 403 {
		t.Fatal(w.Code)
	}
	// This did not use up the registration.
	if w := b.do("POST", "/api/register/finish", body(testpasskey.New(t).Create(t, cc, testpasskey.Opts{}))); w.Code != 201 {
		t.Fatal(w.Code, w.Body)
	}
}

// The emergency stop drops approval ceremonies, but must not prevent signing in.
func TestLoginWorksWhileHalted(t *testing.T) {
	e := newEnv(t)
	k, b := e.register(), e.browser()
	ca := b.beginLogin()
	if err := e.st.SetHalted(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	if w := b.do("POST", "/api/login/finish", body(k.Assert(t, ca, testpasskey.Opts{}))); w.Code != 200 {
		t.Fatal(w.Code)
	}
}

func TestLoginRejectsCounterRollback(t *testing.T) {
	e := newEnv(t)
	k, b := e.register(), e.browser()
	if w := b.do("POST", "/api/login/finish", body(k.Assert(t, b.beginLogin(), testpasskey.Opts{Count: 5}))); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := b.do("POST", "/api/login/finish", body(k.Assert(t, b.beginLogin(), testpasskey.Opts{Count: 5}))); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := b.do("POST", "/api/login/finish", body(k.Assert(t, b.beginLogin(), testpasskey.Opts{Count: 6}))); w.Code != 200 {
		t.Fatal(w.Code)
	}
}

func TestLoginAlwaysNewSession(t *testing.T) {
	e := newEnv(t)
	k, b := e.register(), e.browser()
	id1 := b.login(k)
	c1 := b.cookies[SessionCookie]
	id2 := b.login(k)
	if id1 == id2 || c1 == b.cookies[SessionCookie] {
		t.Fatal("session reused")
	}
	old := e.browser()
	old.cookies[SessionCookie] = c1
	old.want(401, "GET", "/api/sessions", "")
	if len(e.ended) != 1 || e.ended[0] != id1 {
		t.Fatal(e.ended)
	}
	// A planted value is not adopted.
	fix := e.browser()
	fix.cookies[SessionCookie] = "untergeschoben"
	fix.login(k)
	if fix.cookies[SessionCookie] == "untergeschoben" {
		t.Fatal("adopted")
	}
}

func TestLoginSeal(t *testing.T) {
	e := newEnv(t)
	k, b := e.register(), e.browser()
	ca := b.beginLogin()
	sealed := b.cookies[loginCookie]
	raw, _ := base64.RawURLEncoding.DecodeString(sealed)
	if bytes.Contains(raw, []byte(ca.Response.Challenge.String())) {
		t.Error("challenge readable in the cookie")
	}
	raw[len(raw)-1] ^= 1
	b.cookies[loginCookie] = base64.RawURLEncoding.EncodeToString(raw)
	if w := b.do("POST", "/api/login/finish", body(k.Assert(t, ca, testpasskey.Opts{}))); w.Code != 403 {
		t.Fatal("changed:", w.Code)
	}
	// Restart: new key, the old ceremony is no longer valid.
	b.cookies[loginCookie] = sealed
	mux := http.NewServeMux()
	e.a = NewAuth(e.st, e.a.wa, e.a.cfg)
	e.a.Mount(mux)
	e.h = mux
	if w := b.do("POST", "/api/login/finish", body(k.Assert(t, ca, testpasskey.Opts{}))); w.Code != 403 {
		t.Fatal("after restart:", w.Code)
	}
	b.login(k)
}

func TestLoginChallengeOnceInParallel(t *testing.T) {
	e := newEnv(t)
	k, b := e.register(), e.browser()
	answer := body(k.Assert(t, b.beginLogin(), testpasskey.Opts{}))
	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			r := httptest.NewRequest("POST", "/api/login/finish", bytes.NewReader(answer))
			r.Header.Set("Origin", origin)
			r.AddCookie(&http.Cookie{Name: loginCookie, Value: b.cookies[loginCookie]})
			w := httptest.NewRecorder()
			e.h.ServeHTTP(w, r)
			if w.Code == 200 {
				ok.Add(1)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Fatalf("%d sessions from one challenge", ok.Load())
	}
}

// On http://localhost everything works as over https, only the cookies have neither __Host- nor Secure.
func TestLocalhost(t *testing.T) {
	e := newEnvAt(t, "http://localhost:8798", "localhost")
	k := e.register()
	b := e.browser()
	if b.login(k) == "" || b.cookies["warden"] == "" || b.cookies[SessionCookie] != "" {
		t.Fatalf("%v", b.cookies)
	}
	// A cookie set over https does not count here.
	b.cookies[SessionCookie], b.cookies["warden"] = b.cookies["warden"], ""
	delete(b.cookies, "warden")
	if w := b.do("POST", "/api/logout", nil); w.Code != 401 {
		t.Errorf("%d", w.Code)
	}
	// Another origin stays out, even if only the port differs.
	evil := e.browser()
	evil.origin = "http://localhost:9999"
	if w := evil.do("POST", "/api/login/begin", []byte(`{"name":"x"}`)); w.Code != 403 {
		t.Errorf("foreign port: %d", w.Code)
	}
}
