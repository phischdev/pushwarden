package web

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/phischdev/pushwarden/internal/decide"
)

func (s *site) hook(remote, auth string, body io.Reader) int {
	r := httptest.NewRequest("POST", "/hook", body)
	r.RemoteAddr = remote
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	r.Header.Set("X-Forwarded-For", "127.0.0.1")
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, r)
	return w.Code
}

func TestHookRejectsRemoteAndBadToken(t *testing.T) {
	s := newSite(t, decide.Config{})
	const good, local = "Bearer " + hookToken, "127.0.0.1:5555"
	for _, c := range [][2]string{{"100.64.0.1:1", good}, {"172.18.0.1:1", good}, {"", good}, {"@", good}, {local, ""}, {local, hookToken},
		{local, "Bearer "}, {local, good + "x"}, {local, "bearer wrong"}} {
		if st := s.hook(c[0], c[1], nil); st != 403 {
			t.Errorf("%v: %d", c, st)
		}
	}
	if len(s.kick) != 0 {
		t.Fatal("triggered")
	}
	// The second call must not hang, although nobody reads the channel.
	for _, remote := range []string{local, "[::1]:1", "[::ffff:127.0.0.1]:1"} {
		if st := s.hook(remote, good, strings.NewReader(strings.Repeat("x", 1<<20))); st != 204 {
			t.Fatal(st)
		}
	}
	if len(s.kick) != 1 {
		t.Fatal("not triggered")
	}
	s.app.cfg.HookToken = ""
	s.h = s.app.Handler()
	for _, auth := range []string{good, "Bearer "} {
		if st := s.hook(local, auth, nil); st != 404 && st != 405 {
			t.Fatal(st)
		}
	}
}

func subscriptionJSON(host string) string {
	k, _ := ecdh.P256().GenerateKey(rand.Reader)
	b64 := base64.RawURLEncoding.EncodeToString
	return fmt.Sprintf(`{"endpoint":"https://%s/abc","expirationTime":null,"keys":{"p256dh":%q,"auth":%q}}`, host, b64(k.PublicKey().Bytes()), b64(make([]byte, 16)))
}

func TestPushPresenceAndSeen(t *testing.T) {
	s := newSite(t, decide.Config{}, request("r1", "x", `{}`))
	if st := s.state(); st.PushKey != s.pusher.PublicKey() || st.PushKey == "" {
		t.Fatal(st.PushKey)
	}
	s.b.want(204, "POST", "/api/push", subscriptionJSON("web.push.apple.com"))
	if ss, err := s.st.Sessions(t.Context(), s.time()); err != nil || !ss[0].HasPush {
		t.Fatal(ss, err)
	}
	if msg := s.fail(400, "push", "POST", "/api/push", subscriptionJSON("evil.example")); strings.Contains(msg, "push:") {
		t.Fatal(msg)
	}
	s.b.want(204, "POST", "/api/presence", `{"tab":"t1","foreground":true}`)
	s.b.want(400, "POST", "/api/presence", `{"foreground":true}`)
	s.b.want(400, "POST", "/api/presence", `{"tab":"t1"}`)
	s.b.want(204, "POST", "/api/requests/r1/seen", "")
	ps, err := s.st.PushState(t.Context())
	if err != nil || ps["r1"] == nil || !slices.Equal(ps["r1"].Seen, []string{s.id}) {
		t.Fatal(ps, err)
	}
}
