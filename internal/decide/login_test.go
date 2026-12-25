package decide

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/testpasskey"
)

func loginRequest(r airlock.Request) airlock.Request {
	r.Tool, r.Session = "login/use:login", "agent-a:project-x"
	r.Nodes, r.Groups = []string{"login", "login:use"}, []string{"agents"}
	r.Args = json.RawMessage(`{"entry":"account.example.com","website":"https://account.example.com"}`)
	return r
}

// Das ganze Werkzeug freizugeben hieße: jeder Eintrag im Passwortspeicher.
func TestLoginIsOnlyAllowedOneByOne(t *testing.T) {
	e := newEnv(t, Config{Rules: true, CallGrants: true, Harmless: map[string]struct{}{"login/use:login": {}}})
	r := loginRequest(e.al.reqs[0])
	ls := e.d.Levels(r)
	for _, l := range ls {
		if rule, ok := ParseRule(l); ok && rule.Dir == "allow" && rule.What != "call" {
			t.Error("breite Freigabe:", l)
		}
		// Auch für die Sitzung gilt nur genau dieser Login.
		if rule, ok := ParseRule(l); l == "tool15m" || ok && rule.Who == "session" && rule.What != "call" {
			t.Error(l)
		}
	}
	for _, l := range []Level{"r|allow|agent|call|immer", "r|allow|group:agents|call|15m", "r|allow|everyone|call|immer",
		"r|deny|everyone|call|immer", "r|deny|agent|tool|immer", "r|deny|agent|node:login|15m",
		"r|allow|session|call|15m", "r|deny|session|call|immer"} {
		if !slices.Contains(ls, l) {
			t.Error("fehlt:", l)
		}
	}
	if slices.Contains(ls, "r|allow|group:others|call|15m") {
		t.Error("fremde Gruppe")
	}
	// Auch wenn die Argumente nicht wie ein Login aussehen, bleibt die Grenze.
	r.Args = json.RawMessage(`{"x":1}`)
	if ls := e.d.Levels(r); slices.Contains(ls, "r|allow|agent|tool|15m") || slices.Contains(ls, "r|allow|agent|node:login|15m") {
		t.Error(ls)
	}
	r.Escalated = true
	for _, l := range e.d.Levels(r) {
		if strings.HasPrefix(string(l), "r|allow") {
			t.Error("eskaliert:", l)
		}
	}
}

func TestManyOnlyForOneCall(t *testing.T) {
	for _, l := range []Level{"r|allow|everyone|tool|15m", "r|allow|group:a|node:login|15m", "r|allow|group:|call|15m"} {
		if _, ok := ParseRule(l); ok {
			t.Error("angenommen:", l)
		}
	}
	e := newEnv(t, Config{Rules: true})
	if ls := e.d.Levels(e.al.reqs[0]); slices.ContainsFunc(ls, func(l Level) bool { return strings.Contains(string(l), "everyone") }) {
		t.Error("alle Clients ohne Login:", ls)
	}
}

func TestLoginForGroupGoesThroughPasskey(t *testing.T) {
	e := newEnv(t, Config{Rules: true})
	i := slices.IndexFunc(e.al.reqs, func(r airlock.Request) bool { return r.ID == "r2" })
	e.al.reqs[i] = loginRequest(e.al.reqs[i])
	l := Level("r|allow|group:agents|call|immer")
	if err := e.finish("s1", "r2", e.begin("s1", "r2", l), testpasskey.Opts{}); err != nil {
		t.Fatal(err)
	}
	if g := e.al.approved[0].grant; g.Who != (airlock.Node{Kind: "group", Name: "agents"}) || g.Scope != "call" || g.Deny || g.SessionOnly {
		t.Errorf("%+v", g)
	}
	_, err := e.tryBegin("s1", "r2", "r|allow|agent|tool|15m")
	if err == nil {
		t.Error("ganzes Werkzeug")
	}
}

func TestExactOnlyFromAirlock(t *testing.T) {
	e := newEnv(t, Config{Rules: true, Harmless: map[string]struct{}{"bank/pay:send": {}}})
	r := e.al.reqs[0]
	r.Tool, r.ExactOnly, r.Nodes = "bank/pay:send", true, []string{"bank"}
	ls := e.d.Levels(r)
	if slices.Contains(ls, "tool15m") || slices.Contains(ls, "r|allow|agent|tool|15m") || !slices.Contains(ls, "r|allow|agent|call|15m") || !slices.Contains(ls, "r|deny|agent|node:bank|15m") {
		t.Error(ls)
	}
}
