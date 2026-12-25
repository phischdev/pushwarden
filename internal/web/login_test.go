package web

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
	"github.com/phischdev/pushwarden/internal/store"
)

const loginArgs = `{"entry":"account.example.com","website":"https://account.example.com"}`

var aLogin = airlock.Login{Entry: "account.example.com", Website: "https://account.example.com"}

func crumbText(cs []crumbView) string {
	var out []string
	for _, c := range cs {
		l := c.Label
		if c.On {
			l = "[" + l + "]"
		}
		out = append(out, l)
	}
	return strings.Join(out, " › ")
}

func TestLoginCard(t *testing.T) {
	r := airlock.Request{AgentID: "agent-a", Tool: "login/use:login", Args: json.RawMessage(loginArgs), Groups: []string{"agent-a"}, Nodes: []string{"login", "login:use"}}
	v := viewLogin(r)
	if v == nil || v.Title != "agent-a wants to sign in to account.example.com" || v.Website != "https://account.example.com" {
		t.Fatalf("%+v", v)
	}
	rv := ruleChoices(r)
	var who, what []string
	for _, c := range rv.Who {
		who = append(who, c.Key+"="+c.Label)
	}
	for _, c := range rv.What {
		what = append(what, c.Key+"="+c.Label)
	}
	if got := strings.Join(who, " "); got != "everyone=all clients group:agent-a=all agent-a clients agent=agent-a" {
		t.Error(got)
	}
	if got := strings.Join(what, " "); got != "node:login=browser-login tool=login call=account.example.com" {
		t.Error(got)
	}
	// If the agent sends a session, it is the last crumb of Who; then too only for exactly this login.
	r.Session = "agent-a:x"
	if c := ruleChoices(r).Who; c[len(c)-1] != (choiceView{Key: "session", Label: "this session", Claimed: true}) {
		t.Error(c)
	}
	r.Session = ""
	// More or too long values in the arguments: the normal card, with everything shown separately.
	for _, args := range []string{`{"entry":"a","website":"https://a","x":1}`, `{"entry":"` + strings.Repeat("a", nameLimit+1) + `","website":"https://a"}`} {
		r.Args = json.RawMessage(args)
		if viewLogin(r) != nil {
			t.Error(args[:20])
		}
	}
}

func TestLoginName(t *testing.T) {
	for want, l := range map[string]airlock.Login{
		"a.example": {Entry: "A.example", Website: "https://a.example/login"}, "a.example with “Work”": {Entry: "Work", Website: "https://a.example"},
		"Work": {Entry: "Work", Website: "a.example"}, "real.example with “x”": {Entry: "x", Website: "https://bank.example@real.example/"},
	} {
		if got := loginName(l); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

func TestLoginRuleSentences(t *testing.T) {
	r := airlock.Request{AgentID: "agent-a", Tool: "login/use:login", Args: json.RawMessage(loginArgs)}
	for want, l := range map[string]decide.Level{
		"agent-a may always sign in to account.example.com":                 "r|allow|agent|call|always",
		"all agent-a clients may sign in to account.example.com for 15 min": "r|allow|group:agent-a|call|15m",
		"everyone may never sign in to account.example.com":                 "r|deny|everyone|call|always",
		"agent-a may never use login › use › login":                         "r|deny|agent|tool|always",
	} {
		rule, ok := decide.ParseRule(l)
		if got := ruleLabel(r, rule); !ok || got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	call := airlock.Node{Kind: "call", Name: "login/use:login", Login: aLogin}
	g := airlock.Rule{ID: "g", Kind: airlock.KindAny, Who: []airlock.Node{{Kind: "everyone"}}, What: []airlock.Node{call}, CreatedAt: logStart, ExpiresAt: logStart.Add(airlock.MaxRule)}
	one := airlock.Rule{ID: "o", Kind: "call", Target: "login/use:login", AgentID: "agent-a", Who: []airlock.Node{{Kind: "agent", Name: "agent-a"}}, What: []airlock.Node{call}, CreatedAt: logStart, ExpiresAt: logStart.Add(airlock.MaxRule)}
	vs := viewRules([]airlock.Rule{g, one}, nil, nil, nil, nil)
	for _, v := range vs {
		if crumbText(v.What) != "browser-login › login › [account.example.com]" || v.Website != aLogin.Website || v.Exact {
			t.Errorf("%+v", v)
		}
	}
	if vs[0].Text != "everyone may always sign in to account.example.com" || vs[1].Text != "agent-a may always sign in to account.example.com" {
		t.Error(vs[0].Text, vs[1].Text)
	}
}

// receiptStub: Airlock with receipts.
type receiptStub struct{ *auditStub }

func (s receiptStub) AuditCovered(_ context.Context, ids []string) ([]airlock.AuditRow, error) {
	var out []airlock.AuditRow
	for _, r := range s.rows {
		if r.CoveredBy != "" && slices.Contains(ids, r.CoveredBy) {
			out = append(out, r)
		}
	}
	return out, nil
}

func (s receiptStub) add(agent, tool, req, result, covered string, l airlock.Login) {
	n := int64(len(s.rows) + 1)
	s.auditStub.rows = append(s.auditStub.rows, airlock.AuditRow{ID: n, At: logStart.Add(time.Duration(n) * time.Minute), AgentID: agent, Tool: tool, RequestID: req, Result: result, CoveredBy: covered, Login: l})
}

// Hundreds of other calls lie between request and approval: the password still appears exactly once, under its
// login.
func TestCoveredReadStaysUnderItsLogin(t *testing.T) {
	s := receiptStub{&auditStub{}}
	s.add("agent-a", "login/use:login", "L", "received", "", aLogin)
	for i := range 300 {
		s.add("other", "mail/read:list", "m"+string(rune('A'+i/26))+string(rune('a'+i%26)), "success", "", airlock.Login{})
	}
	s.add("browser-login", "secrets/get:get", "S", "received", "", airlock.Login{})
	s.add("browser-login", "secrets/get:get", "S", "success", "L", airlock.Login{})
	s.add("agent-a", "login/use:login", "L", "success", "", aLogin)
	s.add("browser-login", "secrets/get:get", "orphan", "success", "gone", airlock.Login{})

	seen := map[string]int{}
	q := activityQuery{Before: newest}
	for {
		p, err := pager{items: 20, chunk: 30, budget: 4000}.page(t.Context(), s, q, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range p.Items {
			seen[v.ID]++
			for _, c := range v.Covered {
				seen[v.ID+">"+c.ID]++
			}
			if v.ID == "L" && crumbText(v.What) != "browser-login › login › account.example.com" {
				t.Error(crumbText(v.What))
			}
			if v.ID == "orphan" && !strings.Contains(v.Rule, "no longer in the log") {
				t.Error(v.Rule)
			}
		}
		if p.Next == "" {
			break
		}
		q.Before, _ = parseCursor(p.Next)
	}
	if seen["L"] != 1 || seen["L>S"] != 1 || seen["S"] != 0 || seen["orphan"] != 1 {
		t.Error(seen["L"], seen["L>S"], seen["S"], seen["orphan"])
	}
	// The search also finds the login through what it covered.
	p, err := defaultPager.page(t.Context(), s, activityQuery{Before: newest, Words: []string{"secrets", "agent-a"}}, nil, nil)
	if err != nil || len(p.Items) != 1 || p.Items[0].ID != "L" {
		t.Error(p.Items, err)
	}
}

func TestLogNamesTheGroupRule(t *testing.T) {
	v := activityView{Who: whoPath("agent-a", ""), What: loginPath("login/use:login", aLogin)}
	e := store.LogEntry{Agent: "agent-a", Tool: "login/use:login", AgentSession: "agent-a:x", Level: "r|allow|group:agent-a|call|always", Result: "approved"}
	choose(&v, e, aLogin, "")
	if crumbText(v.Who) != "[all agent-a clients] › agent-a › x" || crumbText(v.What) != "browser-login › login › [account.example.com]" ||
		v.Chosen.Text != "You chose: all agent-a clients may always sign in to account.example.com." {
		t.Error(crumbText(v.Who), crumbText(v.What), v.Chosen.Text)
	}
	v = activityView{Who: whoPath("agent-a", ""), What: loginPath("login/use:login", aLogin)}
	e.Level = "r|deny|agent|tool|always"
	choose(&v, e, aLogin, "")
	if crumbText(v.What) != "browser-login › [login] › account.example.com" {
		t.Error(crumbText(v.What))
	}
}

func TestBlockedLoginShowsAtItsRule(t *testing.T) {
	p := treeOf(t, []string{"agent-a"}, nil, nil, tt{path: "login/use:login", agents: map[string]string{"agent-a": "ask"}, exact: true})
	this, other := airlock.Node{Kind: "call", Name: raw("login/use:login"), Login: aLogin}, airlock.Node{Kind: "call", Name: raw("login/use:login"), Login: airlock.Login{Entry: "b", Website: "https://b"}}
	block := func(n airlock.Node) []airlock.Rule {
		return []airlock.Rule{{ID: "b", Deny: true, Who: []airlock.Node{{Kind: "everyone"}}, What: []airlock.Node{n}}}
	}
	if c := clash([]unit{{agent: "agent-a"}}, []airlock.Node{this}, block(this), p); c == nil || c.Kind != "none" {
		t.Error(c)
	}
	if c := clash([]unit{{agent: "agent-a"}}, []airlock.Node{this}, block(other), p); c != nil {
		t.Error("other login:", c)
	}
}

func TestBroadAllowDoesNotReachExactOnly(t *testing.T) {
	p := treeOf(t, []string{"agent-a"}, nil, nil, tt{path: "login/use:login", agents: map[string]string{"agent-a": "ask"}, exact: true},
		tt{path: "mail/read:list", agents: map[string]string{"agent-a": "ask"}})
	at := func(n airlock.Node) string {
		c := reachOf(airlock.Rule{Who: []airlock.Node{{Kind: "agent", Name: "agent-a"}}, What: []airlock.Node{n}}, nil, p)
		if c == nil {
			return ""
		}
		return c.Kind + " " + c.Text
	}
	for want, n := range map[string]airlock.Node{
		"part Still asks you: login":                             {Kind: "everything"},
		"none No effect: these calls are approved one at a time": {Kind: "tool", Name: raw("login/use:login")},
		"": {Kind: "node", Name: "mail"},
	} {
		if got := at(n); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	if got := at(airlock.Node{Kind: "node", Name: "login"}); !strings.HasPrefix(got, "none") {
		t.Error(got)
	}
	if got := at(airlock.Node{Kind: "call", Name: raw("login/use:login"), Login: aLogin}); got != "" {
		t.Error("exactly this login:", got)
	}
}

func TestExactOnlyWithoutLogin(t *testing.T) {
	r := airlock.Request{AgentID: "a", Tool: "bank/pay:send", ExactOnly: true, Nodes: []string{"bank", "bank:pay"}, Args: json.RawMessage(`{"to":"x"}`)}
	var what []string
	rv := ruleChoices(r)
	for _, c := range rv.What {
		what = append(what, c.Label)
	}
	if strings.Join(what, " ") != "bank pay send this exact call" || strings.Contains(rv.OnlyBlock, "Login") {
		t.Error(what, rv.OnlyBlock)
	}
}
