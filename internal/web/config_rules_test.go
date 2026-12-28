package web

import (
	"strings"
	"testing"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
)

func TestConfigRules(t *testing.T) {
	agents := []string{"z-all", "part", "group", "split", "one", "asks", "test"}
	var tools []tt
	add := func(name string, base map[string]string) { tools = append(tools, tt{path: name, agents: base}) }
	all := func(base map[string]string) map[string]string {
		for _, a := range agents {
			if base[a] == "" {
				base[a] = "none"
			}
		}
		return base
	}
	add("tv/normal:tap", all(map[string]string{"z-all": "allow", "group": "deny", "split": "allow", "asks": "ask"}))
	add("tv/normal:key", all(map[string]string{"z-all": "allow", "group": "deny", "split": "allow", "asks": "ask"}))
	add("tv/admin:install", all(map[string]string{"z-all": "allow", "part": "allow", "split": "deny", "asks": "ask"}))
	add("tv/admin:run", all(map[string]string{"z-all": "allow", "part": "allow", "split": "deny", "one": "allow", "asks": "ask"}))
	add("tv/admin:wipe", all(map[string]string{"z-all": "allow", "split": "ask"}))
	add("mail/read:list", all(map[string]string{"z-all": "allow", "group": "deny"}))
	p := treeOf(t, agents, nil, nil, tools...)

	var got []string
	for _, r := range buildConfigRules(p, nil) {
		got = append(got, strings.TrimSpace(r.Text+" "+strings.Join(r.Tools, ",")))
		single := strings.HasSuffix(r.Text, "› run")
		if kind := r.What[len(r.What)-1].Kind; (kind == "tool") != (single || r.Tools != nil) || r.What[0].Kind != "node" {
			t.Errorf("%s: icon %q", r.Text, kind)
		}
	}
	// Only a count needs the names of the tools next to it.
	// Clients that are only asked or have nothing (“asks”, “test”) are left out.
	want := `group may never use tv › normal
group may never use mail
one may always use tv › admin › run
part may always use tv › admin › 2 of 3 tools install,run
split may never use tv › admin › 2 of 3 tools install,run
split may always use tv › normal
z-all may always use every service`
	if g := strings.Join(got, "\n"); g != want {
		t.Errorf("\n%s\nwant\n%s", g, want)
	}
}

// A fixed allow in the configuration must show up in the app, the normal case must not.
func TestConfigRulesRoute(t *testing.T) {
	s := newSite(t, decide.Config{Rules: true})
	s.app.cfg.Airlock = &catalogAirlock{fakeAirlock: s.al, policy: policySample}
	raw := s.b.want(200, "GET", "/api/rules/config", "").Body.String()
	// The test client has no access anywhere, so it is left out.
	if want := `[{"deny":false,"text":"agent-a may always use tv › admin","who":[{"label":"agent-a","on":true,"kind":"agent"}],"what":[{"label":"tv","kind":"node"},{"label":"admin","on":true,"kind":"node"}]}]`; strings.TrimSpace(raw) != want {
		t.Errorf("%s", raw)
	}
}

// Airlock's tree lists only clients that have the service and never says “none”. Its “deny” is a real ban.
func TestConfigRulesShowBansWithoutNone(t *testing.T) {
	p := treeOf(t, []string{"a", "b"}, nil, nil, tt{path: "tv/x:y", agents: map[string]string{"a": "deny", "b": "allow"}})
	if got := buildConfigRules(p, nil); len(got) != 2 || !got[0].Deny || got[0].Who[0].Label != "a" || got[1].Deny {
		t.Errorf("%+v", got)
	}
}

// Two levels can look the same on the page after truncation. The clash has to follow the tools, not the text.
func TestConfigRuleClashFollowsTools(t *testing.T) {
	long := strings.Repeat("x", nameLimit)
	p := treeOf(t, []string{"a"}, nil, nil,
		tt{path: "tv/" + long + "1:tap", agents: map[string]string{"a": "allow"}},
		tt{path: "tv/" + long + "2:key", agents: map[string]string{"a": "allow"}},
		tt{path: "tv/other:odd", agents: map[string]string{"a": "ask"}},
		tt{path: "tv/other:none", agents: map[string]string{"a": "none"}})
	var got []string
	for _, r := range buildConfigRules(p, []airlock.Rule{anyRule("b", true, "agent=a", "node=tv:"+long+"1")}) {
		kind := "free"
		if r.Clash != nil {
			kind = r.Clash.Kind
		}
		got = append(got, kind)
	}
	if g := strings.Join(got, " "); g != "none free" {
		t.Error(g)
	}
}
