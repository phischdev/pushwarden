package web

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/phischdev/pushwarden/internal/store"
)

func TestSessionExpiresAfter30Days(t *testing.T) {
	e := newEnv(t)
	b := e.browser()
	b.login(e.register())
	e.advance(30*24*time.Hour - time.Millisecond)
	b.want(200, "GET", "/api/sessions", "")
	e.advance(time.Millisecond)
	b.want(401, "GET", "/api/sessions", "")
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
