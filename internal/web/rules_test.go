package web

import (
	"context"
	"slices"
	"testing"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
)

// Rules with three axes in the panel. rules_view_test.go tests the Rules tab.

type ruleAirlock struct {
	*fakeAirlock
	rules   []airlock.Rule
	revoked []string
	err     error  // answer to revoking
	lost    bool   // the rule is gone despite err
	onLift  func() // called while revoking
}

func (f *ruleAirlock) Rules(context.Context) ([]airlock.Rule, error) { return f.rules, nil }
func (f *ruleAirlock) RevokeGrant(_ context.Context, id string) error {
	f.revoked = append(f.revoked, id)
	if f.onLift != nil {
		f.onLift()
	}
	if f.lost {
		f.rules = slices.DeleteFunc(slices.Clone(f.rules), func(r airlock.Rule) bool { return r.ID == id })
	}
	return f.err
}

func TestRuleChoicesAreBreadcrumbs(t *testing.T) {
	r := request("r1", "firetv/elevated:install-apk", `{"path":"/a.apk","replace":true}`)
	r.Session = "agent-a:project-x"
	r.Nodes = []string{"firetv", "firetv:elevated"}
	s := newSite(t, decide.Config{Rules: true}, r)
	v := s.first()
	if v.Rules == nil {
		t.Fatal("no rule choices")
	}
	var who, what []string
	for _, c := range v.Rules.Who {
		who = append(who, c.Key+"="+c.Label)
	}
	for _, c := range v.Rules.What {
		what = append(what, c.Key+"="+c.Label)
	}
	if !slices.Equal(who, []string{"everyone=everyone", "agent=agent-a", "session=this session"}) || v.Rules.Who[1].Claimed || !v.Rules.Who[2].Claimed {
		t.Errorf("%+v", v.Rules.Who)
	}
	if !slices.Equal(what, []string{"node:firetv=firetv", "node:firetv:elevated=elevated", "tool=install-apk", "call=args"}) || v.Args.Total != 2 {
		t.Error(what, v.Args.Total)
	}
	// Without arguments, “exactly these” would say nothing.
	r.Args = []byte(`{}`)
	if w := ruleChoices(r).What; w[len(w)-1].Key != "tool" {
		t.Error(w)
	}
	// The session is in the Who row, not again under “claimed”.
	for _, g := range v.Groups {
		for _, f := range g.Facts {
			if f.Label == "Session" {
				t.Errorf("twice: %+v", g)
			}
		}
	}
	var never bool
	for _, l := range v.Levels {
		if l.Level == "r|deny|session|node:firetv:elevated|always" {
			never = l.Rule && l.Deny && l.Label == "agent-a (only in session project-x) may never use anything under firetv › elevated"
		}
	}
	if !never {
		t.Error("“never” level missing or mislabeled")
	}
	if v.Chain != "agent-a › project-x" {
		t.Error(v.Chain)
	}
}

func TestNoRuleChoicesWithoutSwitch(t *testing.T) {
	s := newSite(t, decide.Config{}, request("r1", "mail/send", `{}`))
	if v := s.first(); v.Rules != nil {
		t.Errorf("%+v", v.Rules)
	}
}

func TestRulesNeedLogin(t *testing.T) {
	s := newSite(t, decide.Config{Rules: true})
	anon := s.browser()
	anon.want(401, "GET", "/api/rules", "")
	anon.want(401, "DELETE", "/api/rules/g1", "")
}

func TestChainDropsRepeatedAgent(t *testing.T) {
	r := request("r1", "x", `{}`)
	if c := chainText(r); c != "" {
		t.Error(c)
	}
	r.Session = "agent-a:project-x"
	if c := chainText(r); c != "agent-a › project-x" {
		t.Error(c)
	}
}

// An approval on a level names what it also covers through includes; a block does not follow includes.
func TestNodeRuleSaysWhatItIncludes(t *testing.T) {
	r := request("r1", "mj/tv__install_apk", `{}`)
	r.Path, r.Nodes = "tv:elevated:install-apk", []string{"tv", "tv:elevated"}
	r.Includes = map[string][]string{"tv:elevated": {"tv:write", "tv:read"}}
	s := newSite(t, decide.Config{Rules: true}, r)
	v := s.first()
	labels := map[string]string{}
	for _, l := range v.Levels {
		labels[l.Level] = l.Label
	}
	if got := labels["r|allow|agent|node:tv:elevated|always"]; got != "agent-a may always use everything under tv › elevated (including write and read)" {
		t.Error(got)
	}
	if got := labels["r|deny|agent|node:tv:elevated|always"]; got != "agent-a may never use anything under tv › elevated" {
		t.Error(got)
	}
	if v.Tool != "tv › elevated › install-apk" || v.Groups[0].Facts[1] != (factView{"Server tool", "mj/tv__install_apk"}) {
		t.Errorf("%+v", v)
	}
	g := airlock.Rule{Kind: airlock.KindAny, Who: []airlock.Node{{Kind: "agent", Name: "agent-a"}}, What: []airlock.Node{{Kind: "node", Name: "tv:elevated"}},
		Includes: map[string][]string{"tv:elevated": {"tv:read"}}, CreatedAt: start, ExpiresAt: start.Add(tenYears)}
	if got := ruleText(g, ""); got != "agent-a may always use everything under tv › elevated (including read)" {
		t.Error(got)
	}
}

func TestActiveRuleShowsIncludes(t *testing.T) {
	g := airlock.Rule{ID: "a", Kind: airlock.KindAny, Who: []airlock.Node{{Kind: "agent", Name: "a"}}, What: []airlock.Node{{Kind: "node", Name: "tv:elevated"}},
		Includes: map[string][]string{"tv:elevated": {"tv:write", "tv:read"}}, CreatedAt: start, ExpiresAt: start.Add(tenYears / 1000)}
	if v := viewRules([]airlock.Rule{g}, nil, nil, nil, nil)[0]; v.Includes != "write and read" {
		t.Error(v.Includes)
	}
	g.Deny = true
	if v := viewRules([]airlock.Rule{g}, nil, nil, nil, nil)[0]; v.Includes != "" {
		t.Error("a block does not follow includes")
	}
}

// A request started by another call names the way there, verified by Airlock.
func TestRequestNamesWhatStartedIt(t *testing.T) {
	chain := []airlock.Step{{Agent: "agent-a", Tool: "browser-login/login"}}
	if got := chainFact(chain); got != "agent-a › browser-login › login" {
		t.Error(got)
	}
	chain = []airlock.Step{{Agent: "agent-a", Tool: "mj/x", Path: "tv:read:x"}, {Agent: "agent-a", Tool: "mj/y"}, {Agent: "browser-login", Tool: "store/get", Path: "secrets:get:get"}}
	if got := chainFact(chain); got != "agent-a › tv › read › x › mj › y › browser-login › secrets › get › get" {
		t.Error(got)
	}
	r := request("r1", "store/get", `{}`)
	r.Chain = []airlock.Step{{Agent: "agent-a", Tool: "browser-login/login"}}
	s := newSite(t, decide.Config{Rules: true}, r)
	if f := fact(t, s.first(), "verified", "Started by"); f != "agent-a › browser-login › login" {
		t.Error(f)
	}
}
