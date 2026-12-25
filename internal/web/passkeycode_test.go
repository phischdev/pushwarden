package web

import (
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/phischdev/pushwarden/internal/decide"
	"github.com/phischdev/pushwarden/internal/testpasskey"
)

func (s *site) beginCode() *protocol.CredentialAssertion {
	s.t.Helper()
	return parse[protocol.CredentialAssertion](s.t, s.b.want(200, "POST", "/api/passkeys/code/begin", ""))
}

func TestPasskeyCodeAddsPasskeyOnAnotherDevice(t *testing.T) {
	s := newSite(t, decide.Config{})
	out := parse[passkeyCode](t, s.b.want(200, "POST", "/api/passkeys/code/finish", s.assert(s.beginCode())))
	if out.Link != origin+"/#code="+out.Code || !out.Expires.Equal(s.time().Add(10*time.Minute)) {
		t.Fatalf("%+v", out)
	}
	// Quadratisch, mit dem Suchmuster oben links.
	if n := len(out.QR); n < 21 || len(out.QR[0]) != n || !strings.HasPrefix(out.QR[0], "11111110") {
		t.Fatal(out.QR)
	}
	// Ein anderer Browser ohne Sitzung löst den Code ein und meldet sich mit dem neuen Passkey an.
	b, k := s.browser(), testpasskey.New(t)
	cc := b.beginRegister(out.Code)
	b.want(201, "POST", "/api/register/finish", string(body(k.Create(t, cc, testpasskey.Opts{}))))
	b.login(k)
	s.browser().want(403, "POST", "/api/register/begin", `{"code":"`+out.Code+`"}`)
	if raw := s.b.want(200, "GET", "/api/log", "").Body.String(); !strings.Contains(raw, decide.ResultPasskeyCode) || strings.Contains(raw, out.Code) {
		t.Fatal(raw)
	}
}

func TestPasskeyCodeNeedsPasskey(t *testing.T) {
	s := newSite(t, decide.Config{}, request("r1", "x", `{}`))
	// Sitzung allein, fremder Schlüssel, ohne Nutzerprüfung, zweimal benutzt: kein Code.
	s.browser().want(401, "POST", "/api/passkeys/code/begin", "")
	s.fail(403, "ceremony", "POST", "/api/passkeys/code/finish", "{}")
	s.fail(403, "ceremony", "POST", "/api/passkeys/code/finish", string(body(testpasskey.New(t).Assert(t, s.beginCode(), testpasskey.Opts{}))))
	s.fail(403, "ceremony", "POST", "/api/passkeys/code/finish", string(body(s.key.Assert(t, s.beginCode(), testpasskey.Opts{NoUV: true}))))
	once := s.assert(s.beginCode())
	s.b.want(200, "POST", "/api/passkeys/code/finish", once)
	s.fail(403, "ceremony", "POST", "/api/passkeys/code/finish", once)
	// Die Bestätigung einer Freigabe gilt nicht als Bestätigung für einen Code.
	s.beginCode()
	s.fail(403, "ceremony", "POST", "/api/passkeys/code/finish", s.assert(s.begin(s.first(), "once")))
	late := s.assert(s.beginCode())
	s.advance(3 * time.Minute)
	s.fail(403, "ceremony", "POST", "/api/passkeys/code/finish", late)
}

func TestPasskeyCodeBlockedByHalt(t *testing.T) {
	s := newSite(t, decide.Config{})
	before := s.assert(s.beginCode())
	s.b.want(200, "POST", "/api/halt", "")
	s.fail(403, "ceremony", "POST", "/api/passkeys/code/finish", before)
	s.fail(423, "halted", "POST", "/api/passkeys/code/begin", "")
}
