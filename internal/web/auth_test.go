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

func (e *env) time() time.Time         { return start.Add(time.Duration(e.now.Load())) }
func (e *env) advance(d time.Duration) { e.now.Add(int64(d)) }

// browser hält Cookies wie ein echter, prüft aber zusätzlich deren Attribute.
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
		// Über https mit __Host- und Secure, auf http://localhost ohne beides.
		secure := strings.HasPrefix(b.e.origin, "https://")
		if strings.HasPrefix(c.Name, "__Host-") != secure || c.Secure != secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" {
			b.e.t.Fatalf("Cookie-Attribute: %v", c)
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
		b.e.t.Fatalf("%s %s: %d %s, erwartet %d", method, path, w.Code, w.Body, status)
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
		e.t.Fatalf("Registrierung: %d %s", w.Code, w.Body)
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
		b.e.t.Fatalf("Login: %d %s", w.Code, w.Body)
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

func TestRegistrationNeedsCode(t *testing.T) {
	e := newEnv(t)
	b := e.browser()
	b.want(400, "POST", "/api/register/begin", `{}`)
	b.want(403, "POST", "/api/register/begin", `{"code":"00000000000000000000"}`)
	b.want(403, "POST", "/api/register/finish", `{}`)
	// Auch eine gültige Sitzung ersetzt den Code nicht.
	b.login(e.register())
	b.want(403, "POST", "/api/register/begin", `{"code":"00000000000000000000"}`)
}

func TestCodeFormat(t *testing.T) {
	e := newEnv(t)
	c := e.code()
	if len(c) != 20 || c == e.code() {
		t.Fatal(c)
	}
	// Vertippt wirkende Schreibweisen desselben Codes gelten.
	e.browser().beginRegister(strings.ToLower(c[:5]) + "-" + c[5:10] + " " + c[10:])
}

func TestCodeSingleUse(t *testing.T) {
	e := newEnv(t)
	c := e.code()
	e.browser().beginRegister(c)
	e.browser().want(403, "POST", "/api/register/begin", `{"code":"`+c+`"}`)

	c = e.code()
	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			r := httptest.NewRequest("POST", "/api/register/begin", strings.NewReader(`{"code":"`+c+`"}`))
			r.Header.Set("Origin", origin)
			w := httptest.NewRecorder()
			e.h.ServeHTTP(w, r)
			if w.Code == 200 {
				ok.Add(1)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Fatalf("%d Verwendungen", ok.Load())
	}
}

func TestCodeExpires(t *testing.T) {
	e := newEnv(t)
	c := e.code()
	e.advance(10 * time.Minute)
	e.browser().want(403, "POST", "/api/register/begin", `{"code":"`+c+`"}`)
	c = e.code()
	e.advance(10*time.Minute - time.Millisecond)
	e.browser().beginRegister(c)
}

func TestCodeFailuresLimitedWithoutLockout(t *testing.T) {
	e := newEnv(t)
	b := e.browser()
	wrong := `{"code":"00000000000000000000"}`
	for range maxFails {
		b.want(403, "POST", "/api/register/begin", wrong)
	}
	for range 50 {
		w := b.want(429, "POST", "/api/register/begin", wrong)
		if w.Header().Get("Retry-After") == "" {
			t.Fatal("Retry-After fehlt")
		}
	}
	b.beginRegister(e.code())
	e.advance(failWindow)
	b.want(403, "POST", "/api/register/begin", wrong)
}

func TestRegistrationRequiresUV(t *testing.T) {
	e := newEnv(t)
	k, b := testpasskey.New(t), e.browser()
	cc := b.beginRegister(e.code())
	if s := cc.Response.AuthenticatorSelection; s.UserVerification != protocol.VerificationRequired || s.ResidentKey != protocol.ResidentKeyRequirementRequired {
		t.Fatalf("%+v", s)
	}
	if w := b.do("POST", "/api/register/finish", body(k.Create(t, cc, testpasskey.Opts{NoUV: true}))); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if e.passkeys() != 0 {
		t.Fatal("Passkey ohne UV gespeichert")
	}
}

func TestRegistrationCeremonyBoundAndOnce(t *testing.T) {
	e := newEnv(t)
	k := testpasskey.New(t)
	finish := func(b *browser, cc *protocol.CredentialCreation, o testpasskey.Opts) int {
		return b.do("POST", "/api/register/finish", body(k.Create(t, cc, o))).Code
	}
	b := e.browser()
	cc := b.beginRegister(e.code())
	if c := finish(e.browser(), cc, testpasskey.Opts{}); c != 403 {
		t.Fatal("anderer Browser:", c)
	}
	if c := finish(b, cc, testpasskey.Opts{Origin: "https://evil.example"}); c != 403 {
		t.Fatal("fremder Origin:", c)
	}
	if c := finish(b, cc, testpasskey.Opts{}); c != 403 {
		t.Fatal("zweiter Versuch:", c)
	}
	b = e.browser()
	cc = b.beginRegister(e.code())
	e.advance(2 * time.Minute)
	if c := finish(b, cc, testpasskey.Opts{}); c != 403 {
		t.Fatal("abgelaufen:", c)
	}
	if e.passkeys() != 0 {
		t.Fatal("gespeichert")
	}
	e.register()
	if e.passkeys() != 1 {
		t.Fatal("nicht gespeichert")
	}
}

func TestRegisterCreatesNoSession(t *testing.T) {
	e := newEnv(t)
	k, b := testpasskey.New(t), e.browser()
	b.do("POST", "/api/register/finish", body(k.Create(t, b.beginRegister(e.code()), testpasskey.Opts{})))
	if len(b.cookies) != 0 {
		t.Fatal(b.cookies)
	}
}

func TestSamePasskeyTwice(t *testing.T) {
	e := newEnv(t)
	k, b := e.register(), e.browser()
	cc := b.beginRegister(e.code())
	if len(cc.Response.CredentialExcludeList) != 1 {
		t.Fatal("vorhandener Passkey nicht ausgeschlossen")
	}
	if w := b.do("POST", "/api/register/finish", body(k.Create(t, cc, testpasskey.Opts{}))); w.Code != 409 {
		t.Fatal(w.Code, w.Body)
	}
}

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
	try("ohne UV", k, testpasskey.Opts{NoUV: true})
	try("fremder Origin", k, testpasskey.Opts{Origin: "https://evil.example"})
	try("fremde Challenge", k, testpasskey.Opts{Challenge: make([]byte, 32)})
	try("fremder Schlüssel", foreign, testpasskey.Opts{})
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
		t.Fatal("Wiederholung:", w.Code)
	}
	ca = b.beginLogin()
	e.advance(2 * time.Minute)
	if w := b.do("POST", "/api/login/finish", body(k.Assert(t, ca, testpasskey.Opts{}))); w.Code != 403 {
		t.Fatal("abgelaufen:", w.Code)
	}
}

// Login und Registrierung sind getrennte Arten, auch wenn jemand die Cookies vertauscht.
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
	// Die Registrierung ist dabei nicht verbraucht worden.
	if w := b.do("POST", "/api/register/finish", body(testpasskey.New(t).Create(t, cc, testpasskey.Opts{}))); w.Code != 201 {
		t.Fatal(w.Code, w.Body)
	}
}

// Das Notfall-Aus verwirft Freigabe-Zeremonien, darf aber die Anmeldung nicht verhindern.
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
		t.Fatal("Sitzung wiederverwendet")
	}
	old := e.browser()
	old.cookies[SessionCookie] = c1
	old.want(401, "GET", "/api/sessions", "")
	if len(e.ended) != 1 || e.ended[0] != id1 {
		t.Fatal(e.ended)
	}
	// Ein untergeschobener Wert wird nicht übernommen.
	fix := e.browser()
	fix.cookies[SessionCookie] = "untergeschoben"
	fix.login(k)
	if fix.cookies[SessionCookie] == "untergeschoben" {
		t.Fatal("übernommen")
	}
}

func TestSessionExpiresAfter30Days(t *testing.T) {
	e := newEnv(t)
	b := e.browser()
	b.login(e.register())
	e.advance(30*24*time.Hour - time.Millisecond)
	b.want(200, "GET", "/api/sessions", "")
	e.advance(time.Millisecond)
	b.want(401, "GET", "/api/sessions", "")
}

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
		for name, s := range map[string][]byte{"Code": []byte(code), "Token": token, "Cookie": []byte(b.cookies[SessionCookie]),
			"Zeremonie": login, "Zeremonie-Cookie": []byte(b.cookies[loginCookie])} {
			if bytes.Contains(raw, s) {
				t.Errorf("%s im Klartext in %s", name, filepath.Base(f))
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
			t.Errorf("%s: öffentlich = %v", r.pattern, r.public)
		}
		if r.public {
			continue
		}
		n++
		method, path, _ := strings.Cut(strings.ReplaceAll(r.pattern, "{id}", "x"), " ")
		for _, c := range []string{"", "falsch", base64.RawURLEncoding.EncodeToString(make([]byte, 32))} {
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
	if n < 5 {
		t.Fatal("zu wenige Routen geprüft")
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
		t.Fatalf("%s statt %s", w.Body, id)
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

func TestRevokeSessionAndPush(t *testing.T) {
	e := newEnv(t)
	k := e.register()
	phone, mac := e.browser(), e.browser()
	idPhone, idMac := phone.login(k), mac.login(k)
	for id, ep := range map[string]string{idPhone: "https://web.push.apple.com/phone", idMac: "https://web.push.apple.com/mac"} {
		if err := e.st.PutPushSub(t.Context(), id, store.PushSub{Endpoint: ep, P256dh: "p", Auth: "a"}, e.time()); err != nil {
			t.Fatal(err)
		}
	}
	var list []struct {
		ID, Name      string
		Current, Push bool
	}
	if err := json.Unmarshal(mac.want(200, "GET", "/api/sessions", "").Body.Bytes(), &list); err != nil || len(list) != 2 {
		t.Fatal(list, err)
	}
	for _, s := range list {
		if s.Current != (s.ID == idMac) || !s.Push || s.Name != "iPhone" {
			t.Errorf("%+v", s)
		}
	}
	mac.want(204, "DELETE", "/api/sessions/"+idPhone, "")
	mac.want(404, "DELETE", "/api/sessions/"+idPhone, "")
	phone.want(401, "GET", "/api/sessions", "")
	ts, err := e.st.PushTargets(t.Context(), e.time())
	if err != nil || len(ts) != 1 || ts[0].SessionID != idMac {
		t.Fatalf("%+v %v", ts, err)
	}
	if len(e.ended) != 1 || e.ended[0] != idPhone {
		t.Fatal(e.ended)
	}
	mac.want(204, "POST", "/api/logout", "")
	if len(mac.cookies) != 0 {
		t.Fatal(mac.cookies)
	}
	if ts, _ = e.st.PushTargets(t.Context(), e.time()); len(ts) != 0 {
		t.Fatal(ts)
	}
}

func TestLastPasskeyCannotBeRemoved(t *testing.T) {
	e := newEnv(t)
	k1 := e.register()
	b := e.browser()
	b.login(k1)
	type list struct {
		Passkeys     []struct{ ID, Name string }
		NeedsReserve bool `json:"needs_reserve"`
	}
	if l := parse[list](t, b.want(200, "GET", "/api/passkeys", "")); len(l.Passkeys) != 1 || !l.NeedsReserve || l.Passkeys[0].Name != "iCloud" {
		t.Fatalf("%+v", l)
	}
	id := func(k *testpasskey.Key) string { return base64.RawURLEncoding.EncodeToString(k.ID) }
	b.want(409, "DELETE", "/api/passkeys/"+id(k1), "")

	k2 := e.register()
	if l := parse[list](t, b.want(200, "GET", "/api/passkeys", "")); len(l.Passkeys) != 2 || l.NeedsReserve {
		t.Fatalf("%+v", l)
	}
	b.want(404, "DELETE", "/api/passkeys/AAAA", "")
	b.want(404, "DELETE", "/api/passkeys/!!", "")

	// Beide gleichzeitig: Einer muss bleiben.
	var wg sync.WaitGroup
	for _, k := range []*testpasskey.Key{k1, k2} {
		wg.Go(func() { e.st.RemovePasskey(context.Background(), k.ID, "") })
	}
	wg.Wait()
	if e.passkeys() != 1 {
		t.Fatalf("%d Passkeys", e.passkeys())
	}
}

// Ein verlorener Schlüssel darf nicht über offene Sitzungen weiterleben.
func TestRemovedPasskeyEndsItsSessions(t *testing.T) {
	e := newEnv(t)
	k1, k2 := e.register(), e.register()
	lost, own, other := e.browser(), e.browser(), e.browser()
	idLost := lost.login(k1)
	own.login(k1)
	other.login(k2)
	own.want(204, "DELETE", "/api/passkeys/"+base64.RawURLEncoding.EncodeToString(k1.ID), "")
	lost.want(401, "GET", "/api/sessions", "")
	own.want(200, "GET", "/api/sessions", "")
	other.want(200, "GET", "/api/sessions", "")
	if len(e.ended) != 1 || e.ended[0] != idLost {
		t.Fatal(e.ended)
	}
	b := e.browser()
	if w := b.do("POST", "/api/login/finish", body(k1.Assert(t, b.beginLogin(), testpasskey.Opts{}))); w.Code != 403 {
		t.Fatal(w.Code)
	}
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

// lockDB hält die Schreibsperre. Jeder Schreibversuch, auch ein leerer, liefe in das Zeitlimit von 5 s.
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

// Eine Flut Unangemeldeter darf nichts schreiben und keinen offenen Vorgang verdrängen.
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
				if w = do("/api/login/finish", "{}", loginCookie, "falsch"); w.Code != 403 {
					t.Errorf("finish ohne Siegel: %d", w.Code)
				}
				if w = do("/api/register/begin", `{"code":"00000000000000000000"}`, "", ""); w.Code != 403 && w.Code != 429 {
					t.Errorf("register/begin: %d", w.Code)
				}
				if w = do("/api/register/finish", "{}", registerCookie, token); w.Code != 403 {
					t.Errorf("register/finish: %d", w.Code)
				}
				if w = do("/api/sessions", "", SessionCookie, token); w.Code != 401 {
					t.Errorf("falsche Sitzung: %d", w.Code)
				}
			}
		})
	}
	wg.Wait()
	member.want(200, "GET", "/api/sessions", "")
	t.Log("Dauer", time.Since(t0))
	unlock()

	if w := b.do("POST", "/api/login/finish", body(k.Assert(t, ca, testpasskey.Opts{}))); w.Code != 200 {
		t.Fatal("offener Login verdrängt:", w.Code)
	}
	if w := reg.do("POST", "/api/register/finish", body(newKey.Create(t, cc, testpasskey.Opts{}))); w.Code != 201 {
		t.Fatal("offene Registrierung verdrängt:", w.Code)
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
	// Ein zu langer Körper scheitert schon vor dem Warten auf einen Platz.
	b.want(400, "POST", "/api/login/begin", strings.Repeat("a", maxBody+1))
}

func TestLoginSeal(t *testing.T) {
	e := newEnv(t)
	k, b := e.register(), e.browser()
	ca := b.beginLogin()
	sealed := b.cookies[loginCookie]
	raw, _ := base64.RawURLEncoding.DecodeString(sealed)
	if bytes.Contains(raw, []byte(ca.Response.Challenge.String())) {
		t.Error("Challenge lesbar im Cookie")
	}
	raw[len(raw)-1] ^= 1
	b.cookies[loginCookie] = base64.RawURLEncoding.EncodeToString(raw)
	if w := b.do("POST", "/api/login/finish", body(k.Assert(t, ca, testpasskey.Opts{}))); w.Code != 403 {
		t.Fatal("verändert:", w.Code)
	}
	// Neustart: neuer Schlüssel, der alte Vorgang gilt nicht mehr.
	b.cookies[loginCookie] = sealed
	mux := http.NewServeMux()
	e.a = NewAuth(e.st, e.a.wa, e.a.cfg)
	e.a.Mount(mux)
	e.h = mux
	if w := b.do("POST", "/api/login/finish", body(k.Assert(t, ca, testpasskey.Opts{}))); w.Code != 403 {
		t.Fatal("nach Neustart:", w.Code)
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
		t.Fatalf("%d Sitzungen aus einer Challenge", ok.Load())
	}
}

// Auf http://localhost geht alles wie über https, nur die Cookies tragen weder __Host- noch Secure.
func TestLocalhost(t *testing.T) {
	e := newEnvAt(t, "http://localhost:8798", "localhost")
	k := e.register()
	b := e.browser()
	if b.login(k) == "" || b.cookies["warden"] == "" || b.cookies[SessionCookie] != "" {
		t.Fatalf("%v", b.cookies)
	}
	// Ein Cookie, der über https gesetzt wurde, zählt hier nicht.
	b.cookies[SessionCookie], b.cookies["warden"] = b.cookies["warden"], ""
	delete(b.cookies, "warden")
	if w := b.do("POST", "/api/logout", nil); w.Code != 401 {
		t.Errorf("%d", w.Code)
	}
	// Eine andere Herkunft bleibt draußen, auch ein anderer Port.
	evil := e.browser()
	evil.origin = "http://localhost:9999"
	if w := evil.do("POST", "/api/login/begin", []byte(`{"name":"x"}`)); w.Code != 403 {
		t.Errorf("fremder Port: %d", w.Code)
	}
}
