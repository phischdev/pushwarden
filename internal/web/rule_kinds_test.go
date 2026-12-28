package web

import (
	"strings"
	"testing"

	"github.com/phischdev/pushwarden/internal/airlock"
)

func TestRuleKinds(t *testing.T) {
	login := airlock.Rule{Kind: airlock.KindAny, Who: []airlock.Node{{Kind: "agent", Name: "a"}},
		What: []airlock.Node{{Kind: "call", Name: "browser-login/login", Login: airlock.Login{Entry: "a.example"}}}}
	for _, c := range []struct {
		rule      airlock.Rule
		who, what string
	}{
		{anyRule("r", false, "agent=mac", "tool=mail/read:list"), "agent", "node node tool"},
		{anyRule("r", true, "session=mac#1", "node=tv:elevated"), "agent session", "node node -"},
		{anyRule("r", true, "everyone", "everything"), "everyone", "node"},
		{anyRule("r", true, "group=agent-a", "call=mail/read:list"), "everyone", "node node tool"},
		{anyRule("r", true, "agent=a agent=b", "tool=mail/read:list tool=mail/read:get"), "everyone", "tool"},
		{anyRule("r", true, "agent=a", "node=tv:control tool=mail/read:list"), "agent", "node"},
		{login, "agent", "node tool call"},
	} {
		v := ruleView{Who: ruleWho(c.rule, ""), What: ruleWhat(c.rule)}
		setKinds(&v, c.rule)
		if who, what := stepKinds(v.Who), stepKinds(v.What); who != c.who || what != c.what {
			t.Errorf("%+v: %q %q, want %q %q", c.rule, who, what, c.who, c.what)
		}
	}
}

func stepKinds(steps []crumbView) string {
	var out []string
	for _, s := range steps {
		if s.Kind == "" {
			s.Kind = "-"
		}
		out = append(out, s.Kind)
	}
	return strings.Join(out, " ")
}
