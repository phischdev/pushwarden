package web

import (
	"strings"
	"testing"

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
		got = append(got, r.Text)
	}
	// Wer nur gefragt wird oder nichts hat („asks“, „test“), kommt nicht vor.
	want := `group may never use tv › normal
group may never use mail
one may always use tv › admin › run
part may always use tv › admin › 2 of 3 tools
split may never use tv › admin › 2 of 3 tools
split may always use tv › normal
z-all may always use everything`
	if g := strings.Join(got, "\n"); g != want {
		t.Errorf("\n%s\nerwartet\n%s", g, want)
	}
}

// Ein festes Allow in der Konfiguration muss in der App auftauchen, der Normalfall nicht.
func TestConfigRulesRoute(t *testing.T) {
	s := newSite(t, decide.Config{Rules: true})
	s.app.cfg.Airlock = &catalogAirlock{fakeAirlock: s.al, policy: policySample}
	raw := s.b.want(200, "GET", "/api/rules/config", "").Body.String()
	// Der Testagent hat nirgends Zugriff und kommt darum nicht vor.
	if want := `[{"deny":false,"text":"agent-a may always use tv › admin","who":[{"label":"agent-a","on":true}],"what":[{"label":"tv"},{"label":"admin","on":true}]}]`; strings.TrimSpace(raw) != want {
		t.Errorf("%s", raw)
	}
}

// Älteres Airlock: „deny“ heißt dort meist nur „hat er nicht“. Ein festes Allow bleibt trotzdem sichtbar.
func TestConfigRulesWithoutNone(t *testing.T) {
	p := treeOf(t, []string{"a", "b"}, nil, nil, tt{path: "tv/x:y", agents: map[string]string{"a": "deny", "b": "allow"}})
	if got := buildConfigRules(p, nil); len(got) != 1 || got[0].Deny || got[0].Who[0].Label != "b" {
		t.Errorf("%+v", got)
	}
}
