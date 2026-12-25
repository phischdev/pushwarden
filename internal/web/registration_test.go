package web

import (
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/phischdev/pushwarden/internal/testpasskey"
)

func TestRegistrationNeedsCode(t *testing.T) {
	e := newEnv(t)
	b := e.browser()
	b.want(400, "POST", "/api/register/begin", `{}`)
	b.want(403, "POST", "/api/register/begin", `{"code":"00000000000000000000"}`)
	b.want(403, "POST", "/api/register/finish", `{}`)
	// A valid session does not replace the code either.
	b.login(e.register())
	b.want(403, "POST", "/api/register/begin", `{"code":"00000000000000000000"}`)
}

func TestCodeFormat(t *testing.T) {
	e := newEnv(t)
	c := e.code()
	if len(c) != 20 || c == e.code() {
		t.Fatal(c)
	}
	// Spellings of the same code that look like typos work.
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
		t.Fatalf("%d uses", ok.Load())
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
			t.Fatal("Retry-After missing")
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
		t.Fatal("passkey stored without UV")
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
		t.Fatal("other browser:", c)
	}
	if c := finish(b, cc, testpasskey.Opts{Origin: "https://evil.example"}); c != 403 {
		t.Fatal("foreign origin:", c)
	}
	if c := finish(b, cc, testpasskey.Opts{}); c != 403 {
		t.Fatal("second try:", c)
	}
	b = e.browser()
	cc = b.beginRegister(e.code())
	e.advance(2 * time.Minute)
	if c := finish(b, cc, testpasskey.Opts{}); c != 403 {
		t.Fatal("expired:", c)
	}
	if e.passkeys() != 0 {
		t.Fatal("stored")
	}
	e.register()
	if e.passkeys() != 1 {
		t.Fatal("not stored")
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
		t.Fatal("existing passkey not excluded")
	}
	if w := b.do("POST", "/api/register/finish", body(k.Create(t, cc, testpasskey.Opts{}))); w.Code != 409 {
		t.Fatal(w.Code, w.Body)
	}
}
