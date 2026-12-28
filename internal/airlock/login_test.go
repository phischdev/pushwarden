package airlock

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLoginOf(t *testing.T) {
	good := `{"entry":"account.example.com","website":"https://account.example.com"}`
	for args, want := range map[string]bool{
		good: true,
		`{"entry":"a","website":"https://a","_airlock":{"reason":"x"}}`: true,
		`{"entry":"a"}`: false, `{"entry":"a","website":""}`: false, `{"entry":"a","website":7}`: false,
		`{"entry":"a","website":"https://a","on_behalf_of":"b"}`: false, `[]`: false, ``: false,
	} {
		if _, ok := LoginOf("login/use:login", json.RawMessage(args)); ok != want {
			t.Error(args, ok)
		}
	}
	if _, ok := LoginOf("mail/read:login", json.RawMessage(good)); ok {
		t.Error("another tool")
	}
}

func TestPendingGetsPathsAndGroupsOnlyForLogins(t *testing.T) {
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/policy" {
			asked++
			io.WriteString(w, `{"agents":["a","b","c"],"groups":{"solo":["a"],"two":["a","b"],"all":["a","b","c"],"other":["b","c"]},"tree":{"services":[{"id":"login","levels":[{"id":"use","includes":[],"covers":["use"]}]}],"agents":{"a":["login"]},"tools":[{"tool":"login/login","name":"login_use_login","service":"login","level":"use","available":true,"exactOnly":true},{"tool":"mj/mail__list","name":"mail_unsorted_list","service":"mail","level":null}]}}`)
			return
		}
		io.WriteString(w, `[{"id":"1","agentId":"a","tool":"login/login","exactOnly":true},{"id":"2","agentId":"a","tool":"mj/mail__list"},{"id":"3","agentId":"a","tool":"x/y"}]`)
	}))
	defer srv.Close()
	c := New(srv.URL, testSecret, nil)
	for range 3 {
		reqs, err := c.Pending(t.Context())
		if err != nil || strings.Join(reqs[0].Groups, ",") != "all,two" || reqs[1].Groups != nil || !reqs[0].ExactOnly || strings.Join(reqs[0].Nodes, ",") != "login,login:use" || reqs[0].Path != "login:use:login" {
			t.Fatal(reqs, err)
		}
		// Unsorted: only the service. Unknown: neither path nor nodes.
		if strings.Join(reqs[1].Nodes, ",") != "mail" || reqs[1].Display() != "mail:unsorted:list" || reqs[2].Nodes != nil || reqs[2].Display() != "x/y" {
			t.Fatal(reqs[1], reqs[2])
		}
	}
	if asked != 1 {
		t.Error("policy fetched this often:", asked)
	}
}

func TestApproveLoginForMany(t *testing.T) {
	var path, body string
	status, answer := 200, `{"ok":true,"rule":{"id":"g1"},"approved":["r1","r2"],"denied":[]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		path, body = r.URL.Path, string(b)
		w.WriteHeader(status)
		io.WriteString(w, answer)
	}))
	defer srv.Close()
	c := New(srv.URL, testSecret, nil)
	res, err := c.Approve(t.Context(), "r1", &Grant{Scope: "call", DurationMS: 5, Who: Node{Kind: "group", Name: "two"}})
	if err != nil || res.GrantID != "g1" || len(res.IDs) != 2 || res.Incomplete {
		t.Fatal(res, err)
	}
	if path != "/hitl/rules" || body != `{"duration_ms":5,"effect":"allow","request":"r1","what":[{"kind":"call"}],"who":[{"kind":"group","group":"two"}]}` {
		t.Error(path, body)
	}
	// A node of the tool tree for a group.
	if _, err = c.Approve(t.Context(), "r1", &Grant{Scope: "node", Node: "tv:read", DurationMS: 5, Deny: true, Who: Node{Kind: "group", Name: "two"}}); err != nil ||
		body != `{"duration_ms":5,"effect":"deny","request":"r1","what":[{"kind":"node","node":"tv:read"}],"who":[{"kind":"group","group":"two"}]}` {
		t.Error(err, body)
	}
	// For the client or a session, named the way Airlock names them in the request.
	if _, err = c.Approve(t.Context(), "r1", &Grant{Scope: "node", Node: "tv", DurationMS: 5, Who: Node{Kind: "session", Name: "a", Session: "s9"}}); err != nil ||
		body != `{"duration_ms":5,"effect":"allow","request":"r1","what":[{"kind":"node","node":"tv"}],"who":[{"kind":"session","agent":"a","session":"s9"}]}` {
		t.Error(err, body)
	}
	answer = `{"ok":true,"rule":{"id":"g2"},"approved":[],"denied":["r1"]}`
	res, err = c.Approve(t.Context(), "r1", &Grant{Scope: "call", DurationMS: 5, Deny: true, Who: Node{Kind: "everyone"}})
	if err != nil || res.IDs[0] != "r1" || !strings.Contains(body, `"effect":"deny"`) || !strings.Contains(body, `[{"kind":"everyone"}]`) {
		t.Error(res, err, body)
	}
	if _, err = c.Approve(t.Context(), "r1", &Grant{Scope: "tool", Tool: "mj/x", DurationMS: 5, Who: Node{Kind: "everyone"}}); err != nil || !strings.Contains(body, `"what":[{"kind":"tool","tool":"mj/x"}]`) {
		t.Error(body, err)
	}
	status, answer = 400, `{"error":"what.0.kind: invalid","field":"what","index":0}`
	if _, err = c.Approve(t.Context(), "r1", &Grant{Scope: "call", DurationMS: 5, Who: Node{Kind: "everyone"}}); err != ErrScopeUnsupported {
		t.Error("old Airlock:", err)
	}
	status, answer = 404, `{"error":"request is no longer open"}`
	if _, err = c.Approve(t.Context(), "r1", &Grant{Scope: "call", DurationMS: 5, Who: Node{Kind: "everyone"}}); err != ErrGone {
		t.Error("already done:", err)
	}
	body = ""
	for _, g := range []Grant{{Scope: "tool", DurationMS: 5, Who: Node{Kind: "everyone"}}, {Scope: "call", DurationMS: 5, Who: Node{Kind: "group"}}, {Scope: "call", DurationMS: 5, Who: Node{Kind: "agent", Name: "a"}}} {
		if _, err := c.Approve(t.Context(), "r1", &g); err == nil || body != "" {
			t.Errorf("let through: %+v", g)
		}
	}
}

func TestRulesNameTheLogin(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"grants":[{"id":"1","agentId":"*","who":[{"kind":"everyone"}],"scope":{"kind":"any","any":[{"kind":"call","tool":"login/use:login","args":{"entry":"e","website":"https://e"}}]}},
			{"id":"2","agentId":"a","scope":{"kind":"call","tool":"login/use:login","args":{"entry":"e","website":"https://e"}}},
			{"id":"3","agentId":"a","scope":{"kind":"call","tool":"mail/send:x"}}]}`)
	}))
	defer srv.Close()
	got, err := New(srv.URL, testSecret, nil).Rules(t.Context())
	want := Login{"e", "https://e"}
	if err != nil || got[0].What[0].Login != want || got[1].What[0].Login != want || got[2].What[0].Login != (Login{}) {
		t.Error(got, err)
	}
}

func TestCoveredOnlyWithReceipts(t *testing.T) {
	asked, field := 0, ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("covered_by") {
			asked++
		}
		io.WriteString(w, `[{"id":1,"tool":"login/use:login","request_id":"l","args":"{\"entry\":\"e\",\"website\":\"https://e\"}"`+field+`}]`)
	}))
	defer srv.Close()
	c := New(srv.URL, testSecret, nil)
	rows, _, err := c.AuditPage(t.Context(), AuditNewest, 10)
	if err != nil || rows[0].Login.Entry != "e" {
		t.Fatal(rows, err)
	}
	// An old Airlock does not know the filter and would send everything.
	if rows, err := c.AuditCovered(t.Context(), []string{"l"}); err != nil || rows != nil || asked != 0 {
		t.Error(rows, err, asked)
	}
	field = `,"covered_by":null`
	c.AuditPage(t.Context(), AuditNewest, 10)
	if _, err := c.AuditCovered(t.Context(), []string{"l"}); err != nil || asked != 1 {
		t.Error(err, asked)
	}
}
