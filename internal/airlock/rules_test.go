package airlock

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRulesReadsBothShapes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"grants":[
 {"id":"old","agentId":"agent-a","sessionId":"s1","scope":{"kind":"profile","profile":"ns:tv"},"approvalId":"p","createdAt":"2026-12-19T12:00:00Z","expiresAt":"2026-12-19T12:15:00Z"},
 {"id":"node","who":[{"kind":"agent","agent":"agent-a"}],"scope":{"kind":"any","any":[{"kind":"node","node":"tv:elevated"}]},"effect":"allow","createdAt":"2026-12-19T12:00:00Z"},
 {"id":"new","who":[{"kind":"group","group":"agent-a"},{"kind":"session","agent":"mac","session":"s2"}],"scope":{"kind":"any","any":[{"kind":"everything"},{"kind":"tool","tool":"a/b:c"}]},"label":"warden:x","effect":"deny","createdAt":"2026-12-19T12:00:00Z"}]}`)
	}))
	defer srv.Close()
	got, err := New(srv.URL, testSecret, nil).Rules(t.Context())
	if err != nil || len(got) != 3 {
		t.Fatal(got, err)
	}
	if n := got[1].What[0]; n != (Node{Kind: "node", Name: "tv:elevated"}) {
		t.Errorf("%+v", n)
	}
	got = append(got[:1], got[2:]...)
	if g := got[0]; g.Target != "ns:tv" || g.Who[0] != (Node{Kind: "session", Name: "agent-a", Session: "s1"}) || g.What[0] != (Node{Kind: "profile", Name: "ns:tv", Session: ""}) || !g.SessionOnly || g.Deny {
		t.Errorf("%+v", g)
	}
	if g := got[1]; g.Kind != KindAny || g.SessionOnly || !g.Deny || g.Label != "warden:x" || g.Who[0] != (Node{Kind: "group", Name: "agent-a", Session: ""}) || g.Who[1] != (Node{Kind: "session", Name: "mac", Session: "s2"}) || g.What[0].Kind != "everything" || g.What[1].Name != "a/b:c" {
		t.Errorf("%+v", g)
	}
}

func TestPauseClientSendsExactlyOneBlock(t *testing.T) {
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/hitl/rules" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		json.NewDecoder(r.Body).Decode(&body)
		io.WriteString(w, `{"ok":true}`)
	}))
	defer srv.Close()
	if err := New(srv.URL, testSecret, nil).PauseClient(t.Context(), "agent-a", "warden:m"); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(body)
	if want := `{"duration_ms":315360000000,"effect":"deny","label":"warden:m","what":[{"kind":"everything"}],"who":[{"agent":"agent-a","kind":"agent"}]}`; string(raw) != want {
		t.Errorf("%s", raw)
	}
}
