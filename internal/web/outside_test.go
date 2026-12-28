package web

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
)

// loginSetup: what our Airlock fork answers for the shipped login example (internal/airlock/outside_test.go).
func loginSetup(t *testing.T) airlock.Policy {
	t.Helper()
	data, err := os.ReadFile("../airlock/testdata/policy-login.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := airlock.ParsePolicy(data)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConfigRulesWithoutAService(t *testing.T) {
	var got []string
	for _, r := range buildConfigRules(loginSetup(t), nil) {
		line := strings.TrimSpace(r.Text + " " + strings.Join(r.Tools, ","))
		if r.Note != "" {
			line += " (" + r.Note + ")"
		}
		if r.Clash != nil {
			line += " | " + r.Clash.Text
		}
		got = append(got, line)
	}
	want := `blocked may never use browser-login › elevated
browser-login may always use secrets › 3 tools get,refresh,resolve (allow)
by-name may never use secrets › get (deny)
by-name may always use browser-login › find (allow)
by-name may always use secrets › 3 tools refresh,resolve,search (allow)
my-agent may always use browser-login › read`
	want = strings.NewReplacer("(allow)", "("+outsideAllow+")", "(deny)", "("+outsideDeny+")").Replace(want)
	if g := strings.Join(got, "\n"); g != want {
		t.Errorf("\n%s", g)
	}
}

// What the user blocks counts for these tools too, and an approval by the user does not claim more than it does.
func TestClashWithoutAService(t *testing.T) {
	p := loginSetup(t)
	clashOf := func(rules ...airlock.Rule) string {
		for _, r := range buildConfigRules(p, rules) {
			if r.agent == "browser-login" && r.Clash != nil {
				return r.Clash.Kind + ": " + r.Clash.Text
			}
		}
		return ""
	}
	if g := clashOf(); g != "" {
		t.Error(g)
	}
	if g := clashOf(anyRule("b", true, "agent=browser-login", "tool=secrets/get")); g != "part: Partly blocked: secrets › get" {
		t.Error(g)
	}
	if g := clashOf(anyRule("b", true, "agent=browser-login", "everything")); g != "none: No effect: completely blocked" {
		t.Error(g)
	}
	allow := anyRule("a", false, "agent=by-name", "everything")
	if c := reachOf(allow, nil, p); c == nil || !strings.Contains(c.Text, "secrets › get (set in config)") {
		t.Errorf("%+v", c)
	}
}

func TestClientsWithoutAService(t *testing.T) {
	s := newSite(t, decide.Config{Rules: true})
	s.app.cfg.Airlock = &clientsAirlock{fakeAirlock: s.al, policy: loginSetup(t), asked: make(chan string, 10)}
	nodes := *parse[[]clientNode](t, s.b.want(200, "GET", "/api/clients", ""))
	var got []string
	for _, n := range nodes {
		var has []string
		for _, o := range n.Detail.Outside {
			has = append(has, o.Text)
		}
		got = append(got, n.Name+": "+strings.Join(has, ", "))
	}
	want := []string{"blocked: ", "browser-login: secrets › 3 tools", "by-name: browser-login › find, secrets › 4 tools", "my-agent: "}
	if !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	if d := nodes[1].Detail; len(d.Services) != 0 || len(d.Fixed) != 1 || d.Fixed[0].Note == "" {
		t.Errorf("%+v", d)
	}
}

func TestCatalogMarksWhatAClientCanCall(t *testing.T) {
	tools := map[string]string{"secrets/get": "", "secrets/odd": "", "browser-login/find": "", "probe/echo": ""}
	v := buildCatalog(loginSetup(t), tools, airlock.Health{Providers: map[string]string{"secrets": "ok"}})
	if want := []unsortedView{{Name: "secrets/get", Callable: true}, {Name: "secrets/odd"}}; !slices.Equal(v.Unsorted, want) {
		t.Errorf("%+v", v.Unsorted)
	}
	if !slices.Contains(v.Connections, connectionView{"secrets", "ok"}) {
		t.Errorf("%+v", v.Connections)
	}
}
