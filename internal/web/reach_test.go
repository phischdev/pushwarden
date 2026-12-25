package web

import (
	"strings"
	"testing"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
)

func reachPolicy(t *testing.T) airlock.Policy {
	t.Helper()
	var tools []tt
	for _, name := range []string{"tv/control:tap", "tv/control:key", "tv/elevated:install", "mail/read:list", "mail/elevated:send"} {
		service, _, _ := strings.Cut(name, "/")
		inbox := "none"
		if service == "mail" {
			inbox = "ask"
		}
		mac := "ask"
		if name == "mail/elevated:send" {
			mac = "deny"
		}
		tools = append(tools, tt{path: name, agents: map[string]string{"mac": mac, "agent-a": "ask", "agent-a-inbox": inbox}})
	}
	return treeOf(t, []string{"mac", "agent-a", "agent-a-inbox"}, map[string][]string{"agent-a": {"agent-a", "agent-a-inbox"}}, nil, tools...)
}

// node: „kind=name#session“. Ein Werkzeug als kurzer Pfad „mail/read:list“ bekommt Rohnamen und Pfad wie von Airlock.
func node(s string) airlock.Node {
	kind, name, _ := strings.Cut(s, "=")
	name, session, _ := strings.Cut(name, "#")
	n := airlock.Node{Kind: kind, Name: name, Session: session}
	if (kind == "tool" || kind == "call") && strings.Contains(name, ":") {
		n.Name, n.Path = raw(name), strings.ReplaceAll(name, "/", ":")
	}
	return n
}

func anyRule(id string, deny bool, who, what string) airlock.Rule {
	r := airlock.Rule{ID: id, Kind: airlock.KindAny, Deny: deny, CreatedAt: logStart, ExpiresAt: logStart.Add(airlock.MaxRule)}
	for _, w := range strings.Fields(who) {
		r.Who = append(r.Who, node(w))
	}
	for _, w := range strings.Fields(what) {
		r.What = append(r.What, node(w))
	}
	return r
}

func TestClash(t *testing.T) {
	p := reachPolicy(t)
	for _, c := range []struct{ name, allowWho, allowWhat, blockWho, blockWhat, want, rule string }{
		{"getrennt", "agent=mac", "node=tv", "agent=mac", "node=mail", "", ""},
		{"anderer Client", "agent=mac", "node=tv", "agent=agent-a", "everything", "", ""},
		{"Ebene darin", "agent=mac", "node=tv", "agent=mac", "node=tv:elevated", "part Partly blocked: tv › elevated", "b"},
		{"engeres Allow hilft nicht", "agent=mac", "tool=tv/elevated:install", "agent=mac", "node=tv", "none No effect: completely blocked", "b"},
		{"Pause", "agent=mac", "node=tv node=mail:read", "agent=mac", "everything", "none No effect: completely blocked", "b"},
		{"everyone", "agent=mac", "node=tv:control", "everyone", "tool=tv/control:tap", "part Partly blocked: tv › control › tap", "b"},
		{"Gruppe trifft Mitglied", "agent=agent-a-inbox", "node=mail", "group=agent-a", "node=mail:read", "part Partly blocked: mail › read", "b"},
		{"ein Mitglied von mehreren", "group=agent-a", "node=mail:read", "agent=agent-a", "everything", "part Partly blocked: mail › read", "b"},
		{"was der Client nicht hat, zählt nicht", "agent=agent-a-inbox", "node=tv node=mail:read", "everyone", "node=tv", "", ""},
		{"andere Sitzung", "session=mac#1", "node=tv", "session=mac#2", "node=tv", "", ""},
		{"dieselbe Sitzung", "session=mac#1", "node=tv", "session=mac#1", "node=tv", "none No effect: completely blocked", "b"},
		{"Sperre nur für eine Sitzung", "agent=mac", "node=tv:elevated", "session=mac#1", "node=tv", "part Partly blocked: tv › elevated", "b"},
		{"Sperre für den Client trifft die Sitzung", "session=mac#1", "node=tv", "agent=mac", "node=tv", "none No effect: completely blocked", "b"},
		{"fest verboten", "agent=mac", "tool=mail/elevated:send", "agent=mac", "node=tv", "none No effect: completely blocked (set in config)", ""},
	} {
		allow, block := anyRule("a", false, c.allowWho, c.allowWhat), anyRule("b", true, c.blockWho, c.blockWhat)
		got, rule := "", ""
		if v := clash(unitsOf(allow, p), allow.What, []airlock.Rule{allow, block}, p); v != nil {
			got, rule = v.Kind+" "+v.Text, v.Rule
		}
		if got != c.want || rule != c.rule {
			t.Errorf("%s: %q %q, erwartet %q %q", c.name, got, rule, c.want, c.rule)
		}
	}
}

// Zwei Sperren, die sich zusammen zu allem ergänzen.
func TestClashAddsUp(t *testing.T) {
	p := reachPolicy(t)
	allow := anyRule("a", false, "agent=mac", "node=tv")
	list := []airlock.Rule{anyRule("b1", true, "agent=mac", "node=tv:control"), anyRule("b2", true, "everyone", "node=tv:elevated")}
	if v := clash(unitsOf(allow, p), allow.What, list, p); v == nil || v.Kind != "none" {
		t.Errorf("%+v", v)
	}
}

func TestPausing(t *testing.T) {
	p := reachPolicy(t)
	for _, c := range []struct {
		rule airlock.Rule
		want string
	}{
		{anyRule("r", true, "agent=agent-a", "everything"), "agent-a"},
		{anyRule("r", true, "group=agent-a", "everything"), "agent-a agent-a-inbox"},
		{anyRule("r", true, "everyone", "everything"), "mac agent-a agent-a-inbox"},
		{anyRule("r", true, "session=agent-a#1", "everything"), ""},
		{anyRule("r", true, "agent=agent-a", "node=tv"), ""},
		{anyRule("r", false, "agent=agent-a", "everything"), ""},
	} {
		var got []string
		for _, a := range p.Agents {
			if pausing(c.rule, p, a) {
				got = append(got, a)
			}
		}
		if g := strings.Join(got, " "); g != c.want {
			t.Errorf("%+v: %q, erwartet %q", c.rule.Who, g, c.want)
		}
	}
}

func TestAnyRuleWords(t *testing.T) {
	short := anyRule("r", false, "agent=mac group=agent-a", "node=tv:control tool=mail/read:list")
	short.ExpiresAt = logStart.Add(time.Hour)
	for _, c := range []struct {
		rule            airlock.Rule
		text, who, what string
	}{
		{anyRule("r", true, "agent=mac", "everything"), "mac may never use anything", "[mac]", "[everything]"},
		{anyRule("r", true, "everyone", "node=tv:elevated"), "everyone may never use anything under tv › elevated", "[everyone]", "tv elevated [everything]"},
		{short, "mac and all agent-a clients may use everything under tv › control and mail › read › list", "[mac and all agent-a clients]", "[tv › control and mail › read › list]"},
		{anyRule("r", false, "agent=a agent=b agent=c agent=d agent=e", "tool=mail/read:list"), "a, b, c and 2 more may always use mail › read › list", "[a, b, c and 2 more]", "mail read [list]"},
	} {
		if got := ruleText(c.rule, ""); got != c.text {
			t.Errorf("%q, erwartet %q", got, c.text)
		}
		if a, b := marks(ruleWho(c.rule, "")), marks(ruleWhat(c.rule)); a != c.who || b != c.what {
			t.Errorf("%q %q, erwartet %q %q", a, b, c.who, c.what)
		}
	}
}
