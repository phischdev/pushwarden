package web

import (
	"context"
	"encoding/base64"
	"strings"
	"sync"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/phischdev/pushwarden/internal/decide"
	"github.com/phischdev/pushwarden/internal/testpasskey"
)

func removePath(k *testpasskey.Key) string {
	return "/api/passkeys/" + base64.RawURLEncoding.EncodeToString(k.ID) + "/remove"
}

func (s *site) beginRemove(k *testpasskey.Key) *protocol.CredentialAssertion {
	s.t.Helper()
	return parse[protocol.CredentialAssertion](s.t, s.b.want(200, "POST", removePath(k)+"/begin", ""))
}

func TestLastPasskeyCannotBeRemoved(t *testing.T) {
	s := newSite(t, decide.Config{})
	type list struct {
		Passkeys     []struct{ ID, Name string }
		NeedsReserve bool `json:"needs_reserve"`
	}
	if l := parse[list](t, s.b.want(200, "GET", "/api/passkeys", "")); len(l.Passkeys) != 1 || !l.NeedsReserve || l.Passkeys[0].Name != "iCloud" {
		t.Fatalf("%+v", l)
	}
	s.fail(409, "last_passkey", "POST", removePath(s.key)+"/begin", "")

	k2 := s.register()
	if l := parse[list](t, s.b.want(200, "GET", "/api/passkeys", "")); len(l.Passkeys) != 2 || l.NeedsReserve {
		t.Fatalf("%+v", l)
	}
	s.fail(404, "gone", "POST", "/api/passkeys/AAAA/remove/begin", "")
	s.fail(404, "gone", "POST", "/api/passkeys/!!/remove/begin", "")

	// The other one is removed while this check is running: now it is the last one.
	late := s.assert(s.beginRemove(s.key))
	if _, err := s.st.RemovePasskey(t.Context(), k2.ID, ""); err != nil {
		t.Fatal(err)
	}
	s.fail(409, "last_passkey", "POST", removePath(s.key)+"/finish", late)

	// Both at once: one has to stay.
	k3 := s.register()
	var wg sync.WaitGroup
	for _, k := range []*testpasskey.Key{s.key, k3} {
		wg.Go(func() { s.st.RemovePasskey(context.Background(), k.ID, "") })
	}
	wg.Wait()
	if s.passkeys() != 1 {
		t.Fatalf("%d passkeys", s.passkeys())
	}
}

// An open session alone must not be enough: whoever holds it could lock the user out.
func TestRemovingAPasskeyNeedsAPasskey(t *testing.T) {
	s := newSite(t, decide.Config{}, request("r1", "x", `{}`))
	k2, k3 := s.register(), s.register()
	path := removePath(k2)
	s.browser().want(401, "POST", path+"/begin", "")
	s.b.want(404, "DELETE", strings.TrimSuffix(path, "/remove"), "")
	s.fail(403, "ceremony", "POST", path+"/finish", "{}")
	s.beginRemove(k2)
	s.fail(403, "ceremony", "POST", path+"/finish", string(body(testpasskey.New(t).Assert(t, s.beginRemove(k2), testpasskey.Opts{}))))
	s.fail(403, "ceremony", "POST", path+"/finish", string(body(s.key.Assert(t, s.beginRemove(k2), testpasskey.Opts{NoUV: true}))))
	// Confirming one passkey, or an approval, does not count for another one.
	other := s.assert(s.beginRemove(k3))
	s.beginRemove(k2)
	s.fail(403, "ceremony", "POST", path+"/finish", other)
	s.beginRemove(k2)
	s.fail(403, "ceremony", "POST", path+"/finish", s.assert(s.begin(s.first(), "once")))
	if s.passkeys() != 3 {
		t.Fatalf("%d passkeys", s.passkeys())
	}

	once := s.assert(s.beginRemove(k2))
	s.b.want(200, "POST", path+"/finish", once)
	s.fail(403, "ceremony", "POST", path+"/finish", once)
	if s.passkeys() != 2 {
		t.Fatalf("%d passkeys", s.passkeys())
	}
	es, err := s.st.Log(t.Context(), 20)
	found := false
	for _, e := range es {
		found = found || e.Result == decide.ResultPasskeyRemoved && e.Tool == "iCloud" && e.SessionID == s.id
	}
	if err != nil || !found {
		t.Fatalf("not in the log: %+v %v", es, err)
	}
}

// Someone who lost a device stops everything first, then removes its key.
func TestPasskeyCanBeRemovedDuringHalt(t *testing.T) {
	s := newSite(t, decide.Config{})
	lost := s.register()
	before := s.assert(s.beginRemove(lost))
	s.b.want(200, "POST", "/api/halt", "")
	// The stop ends everything that began before it, so this has to start again.
	s.fail(403, "ceremony", "POST", removePath(lost)+"/finish", before)
	s.b.want(200, "POST", removePath(lost)+"/finish", s.assert(s.beginRemove(lost)))
	if h, err := s.dec.Halted(t.Context()); s.passkeys() != 1 || !h || err != nil {
		t.Fatal(s.passkeys(), h, err)
	}
}

// A lost key must not live on through open sessions.
func TestRemovedPasskeyEndsItsSessions(t *testing.T) {
	s := newSite(t, decide.Config{})
	k2 := s.register()
	lost, other := s.browser(), s.browser()
	idLost := lost.login(s.key)
	other.login(k2)
	var ended []string
	s.a.cfg.OnSessionEnd = func(id string) { ended = append(ended, id) }
	s.b.want(200, "POST", removePath(s.key)+"/finish", s.assert(s.beginRemove(s.key)))
	lost.want(401, "GET", "/api/sessions", "")
	s.b.want(200, "GET", "/api/sessions", "")
	other.want(200, "GET", "/api/sessions", "")
	if len(ended) != 1 || ended[0] != idLost {
		t.Fatal(ended)
	}
	b := s.browser()
	if w := b.do("POST", "/api/login/finish", body(s.key.Assert(t, b.beginLogin(), testpasskey.Opts{}))); w.Code != 403 {
		t.Fatal(w.Code)
	}
}
