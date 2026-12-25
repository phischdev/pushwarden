package decide

import (
	"slices"
	"testing"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/binding"
	"github.com/phischdev/pushwarden/internal/testpasskey"
)

// Regel-Stufen aus drei Achsen.

func TestParseRule(t *testing.T) {
	good := []Level{"r|allow|session|call|15m", "r|deny|agent|tool|immer", "r|allow|agent|node:firetv:elevated|15m"}
	for _, l := range good {
		if _, ok := ParseRule(l); !ok {
			t.Error("abgelehnt:", l)
		}
	}
	bad := []Level{"once", "r|allow|session|call", "r|allow|session|call|15m|x", "x|allow|session|call|15m",
		"r|maybe|session|call|15m", "r|allow|alle|call|15m", "r|allow|session|provider|15m", "r|allow|session|node:|15m",
		"r|allow|session|call|1h", "r|allow|session|firetv/*|immer"}
	for _, l := range bad {
		if _, ok := ParseRule(l); ok {
			t.Error("angenommen:", l)
		}
	}
}

func TestRuleLevelsOnlyWithSwitch(t *testing.T) {
	e := newEnv(t, Config{})
	if ls := e.d.Levels(e.al.reqs[0]); !slices.Equal(ls, []Level{binding.Once}) {
		t.Error(ls)
	}
	_, err := e.tryBegin("s1", "r1", "r|allow|agent|tool|15m")
	e.wantErr(err, ErrLevel)
}

func TestRuleLevelsFollowTheRequest(t *testing.T) {
	e := newEnv(t, Config{Rules: true})
	r := e.al.reqs[0]
	ls := e.d.Levels(r)
	if slices.Contains(ls, "r|allow|session|tool|15m") {
		t.Error("ohne Sitzung keine Sitzungs-Stufe")
	}
	if slices.Contains(ls, "r|deny|agent|call|immer") || !slices.Contains(ls, "r|allow|agent|tool|15m") {
		t.Error(ls)
	}
	r.Session, r.Nodes = "agent-a:project-x", []string{"mail", "mail:senden"}
	ls = e.d.Levels(r)
	for _, l := range []Level{"r|allow|session|tool|15m", "r|deny|session|node:mail:senden|immer", "r|allow|agent|node:mail|15m"} {
		if !slices.Contains(ls, l) {
			t.Error("fehlt:", l)
		}
	}
	if slices.Contains(ls, "r|allow|agent|node:firetv|15m") {
		t.Error("Profil, das Airlock nicht angeboten hat")
	}
	// Eskaliert: nur Einmal und Sperren, nie breit freigeben.
	r.Escalated = true
	for _, l := range e.d.Levels(r) {
		if rule, ok := ParseRule(l); ok && rule.Dir == "allow" {
			t.Error("eskaliert, trotzdem freigeben:", l)
		}
	}
}

func TestGrantForRule(t *testing.T) {
	cases := map[Level]airlock.Grant{
		"r|allow|session|call|15m":              {Scope: "call", DurationMS: 900000, SessionOnly: true},
		"r|allow|agent|tool|immer":              {Scope: "tool", DurationMS: durationAlways},
		"r|deny|agent|node:firetv:elevated|15m": {Scope: "node", Node: "firetv:elevated", DurationMS: 900000, Deny: true},
		"r|deny|session|call|immer":             {Scope: "call", DurationMS: durationAlways, SessionOnly: true, Deny: true},
	}
	for l, want := range cases {
		g, err := grantFor(l)
		if err != nil || g == nil || *g != want {
			t.Errorf("%s: %+v %v", l, g, err)
		}
	}
}

func TestBlockGoesThroughPasskeyAndIsLogged(t *testing.T) {
	e := newEnv(t, Config{Rules: true})
	l := Level("r|deny|agent|tool|immer")
	if err := e.finish("s1", "r2", e.begin("s1", "r2", l), testpasskey.Opts{}); err != nil {
		t.Fatal(err)
	}
	e.wantApproves(1)
	if g := e.al.approved[0].grant; g == nil || !g.Deny || g.Scope != "tool" {
		t.Errorf("%+v", g)
	}
	if e.lastResult() != ResultBlocked {
		t.Error(e.lastResult())
	}
}

func TestRuleNeedsTheShownLevel(t *testing.T) {
	// Der Passkey bindet die gewählte Regel: Wer „15 Minuten“ prüft, kann nicht „immer“ schicken.
	e := newEnv(t, Config{Rules: true})
	ca := e.begin("s1", "r2", "r|allow|agent|tool|15m")
	if err := e.finish("s1", "r2", ca, testpasskey.Opts{}); err != nil {
		t.Fatal(err)
	}
	if g := e.al.approved[0].grant; g.DurationMS != 900000 || g.Deny {
		t.Errorf("%+v", g)
	}
}

// Einen Knoten legt Airlock nur als Regel an: für den Client oder die Sitzung, wie Airlock sie nennt.
func TestNodeGrantNamesWho(t *testing.T) {
	r := airlock.Request{AgentID: "a", Session: "a:x", SessionID: "s9"}
	g, _ := grantFor("r|allow|session|node:tv:read|15m")
	if err := nodeWho(g, r); err != nil || g.Who != (airlock.Node{Kind: "session", Name: "a", Session: "s9"}) || g.SessionOnly || g.Node != "tv:read" {
		t.Errorf("%+v %v", g, err)
	}
	g, _ = grantFor("r|deny|agent|node:tv|immer")
	if err := nodeWho(g, r); err != nil || g.Who != (airlock.Node{Kind: "agent", Name: "a"}) || !g.Deny {
		t.Errorf("%+v %v", g, err)
	}
	g, _ = grantFor("r|allow|session|node:tv|15m")
	if err := nodeWho(g, airlock.Request{AgentID: "a", Session: "a:x"}); err == nil {
		t.Error("ohne Airlocks Sitzung")
	}
	g, _ = grantFor("r|allow|session|tool|15m")
	if nodeWho(g, r); g.Who.Kind != "" || !g.SessionOnly {
		t.Error("Werkzeug bleibt an der Anfrage")
	}
}
