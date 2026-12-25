package web

import (
	"slices"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
	"github.com/phischdev/pushwarden/internal/store"
	"github.com/phischdev/pushwarden/internal/testpasskey"
)

const tenYears = 10 * 365 * 24 * time.Hour

func TestRulesAreGroupedByWhatWasChosen(t *testing.T) {
	rule := func(id string, age, life time.Duration, session bool) airlock.Rule {
		c := start.Add(-age)
		return airlock.Rule{ID: id, RequestID: "req-" + id, AgentID: "agent-a", Kind: "tool", Target: "firetv/elevated:install-apk", SessionOnly: session, CreatedAt: c, ExpiresAt: c.Add(life)}
	}
	noEnd := rule("no-end", 0, 0, false)
	noEnd.ExpiresAt = time.Time{}
	list := []airlock.Rule{
		rule("always-old", 9*365*24*time.Hour+300*24*time.Hour, tenYears+3*time.Millisecond, false), // läuft bald ab, bleibt aber „always“
		rule("late", time.Minute, 15*time.Minute, false),
		rule("session", time.Hour, tenYears, true),
		rule("soon", 10*time.Minute, 15*time.Minute, true), // Sitzung und Ende: gehört nach oben
		rule("long", 0, 400*24*time.Hour, false),           // lang, aber nicht „always“
		noEnd,
	}
	log := []store.LogEntry{{RequestID: "req-session", Level: "r|allow|session|tool|immer", SessionID: "s1", AgentSession: "agent-a:project-x"},
		{RequestID: "req-soon", Level: "once", SessionID: "s1"}}
	var got []string
	views := viewRules(list, list, log, map[string]string{"s1": "iPhone"}, nil)
	for _, v := range views {
		got = append(got, v.Group+":"+v.ID)
		if (v.Expires != nil) != (v.Group == groupTime) {
			t.Errorf("%s: Ende %v", v.ID, v.Expires)
		}
	}
	want := []string{"time:soon", "time:late", "time:long", "session:session", "always:no-end", "always:always-old"}
	if !slices.Equal(got, want) {
		t.Fatalf("%v\nerwartet %v", got, want)
	}
	s := views[3]
	if s.By != "iPhone" || marks(s.Who) != "agent-a [project-x]" || marks(s.What) != "firetv elevated [install-apk]" || s.Text != "agent-a (only in session project-x) may always use firetv › elevated › install-apk" {
		t.Errorf("%+v", s)
	}
	if v := views[0]; v.By != "" || v.Who[1].Label != "one session" {
		t.Errorf("%+v", v)
	}
}

func TestRuleSaysHowFarItReaches(t *testing.T) {
	g := airlock.Rule{ID: "g", AgentID: "agent-a", Kind: "node", Target: "firetv:elevated", Deny: true, CreatedAt: start, ExpiresAt: start.Add(tenYears)}
	v := viewRules([]airlock.Rule{g}, nil, nil, nil, nil)[0]
	if marks(v.What) != "firetv elevated [everything]" || v.Text != "agent-a may never use anything under firetv › elevated" {
		t.Errorf("%q %q", marks(v.What), v.Text)
	}
	g.Deny, g.ExpiresAt = false, start.Add(15*time.Minute)
	if v := viewRules([]airlock.Rule{g}, nil, nil, nil, nil)[0]; v.Text != "agent-a may use everything under firetv › elevated for a limited time" {
		t.Error(v.Text)
	}
	g.Kind, g.Target = "call", "mail/elevated:send"
	if v := viewRules([]airlock.Rule{g}, nil, nil, nil, nil)[0]; !v.Exact || marks(v.What) != "mail elevated [send]" {
		t.Errorf("%+v", v)
	}
}

func blockSite(t *testing.T) (*site, *ruleAirlock) {
	s := newSite(t, decide.Config{Rules: true}, request("r1", "x", `{}`))
	ra := &ruleAirlock{fakeAirlock: s.al, rules: []airlock.Rule{
		{ID: "block", AgentID: "agent-a", Kind: "tool", Target: "a/b:c", Deny: true, CreatedAt: start, ExpiresAt: start.Add(tenYears)},
		{ID: "other", AgentID: "agent-a", Kind: "tool", Target: "a/b:d", Deny: true, CreatedAt: start, ExpiresAt: start.Add(tenYears)},
		{ID: "allow", AgentID: "agent-a", Kind: "tool", Target: "a/b:e", CreatedAt: start, ExpiresAt: start.Add(tenYears)},
	}}
	s.app.cfg.Airlock = ra
	return s, ra
}

func (s *site) unblock(id string) string {
	s.t.Helper()
	return s.assert(parse[protocol.CredentialAssertion](s.t, s.b.want(200, "POST", "/api/rules/"+id+"/unblock/begin", "")))
}

func TestLiftingABlockNeedsThePasskey(t *testing.T) {
	s, ra := blockSite(t)
	const finish = "/api/rules/block/unblock/finish"
	s.fail(403, "passkey", "DELETE", "/api/rules/block", "")
	s.fail(403, "ceremony", "POST", finish, "{}")
	// Fremder Schlüssel, ohne Nutzerprüfung, Bestätigung für eine andere Sperre oder für eine Anfrage.
	ca := func() *protocol.CredentialAssertion {
		return parse[protocol.CredentialAssertion](t, s.b.want(200, "POST", "/api/rules/block/unblock/begin", ""))
	}
	s.fail(403, "ceremony", "POST", finish, string(body(testpasskey.New(t).Assert(t, ca(), testpasskey.Opts{}))))
	s.fail(403, "ceremony", "POST", finish, string(body(s.key.Assert(t, ca(), testpasskey.Opts{NoUV: true}))))
	ca()
	s.fail(403, "ceremony", "POST", finish, s.unblock("other"))
	ca()
	s.fail(403, "ceremony", "POST", finish, s.assert(s.begin(s.first(), "once")))
	late := s.unblock("block")
	s.advance(3 * time.Minute)
	s.fail(403, "ceremony", "POST", finish, late)
	if len(ra.revoked) != 0 {
		t.Fatal(ra.revoked)
	}

	proof := s.unblock("block")
	s.b.want(200, "POST", finish, proof)
	s.fail(403, "ceremony", "POST", finish, proof)
	if !slices.Equal(ra.revoked, []string{"block"}) {
		t.Fatal(ra.revoked)
	}
	log, err := s.st.Log(t.Context(), 10)
	if err != nil || !slices.ContainsFunc(log, func(e store.LogEntry) bool {
		return e.Result == decide.ResultUnblocked && e.Tool == "a/b:c" && e.Agent == "agent-a"
	}) {
		t.Errorf("%+v %v", log, err)
	}
}

func TestRevokingAnApprovalNeedsNoPasskey(t *testing.T) {
	s, ra := blockSite(t)
	s.b.want(200, "DELETE", "/api/rules/allow", "")
	if !slices.Equal(ra.revoked, []string{"allow"}) {
		t.Fatal(ra.revoked)
	}
	s.fail(404, "gone", "DELETE", "/api/rules/unknown", "")
	s.fail(404, "gone", "POST", "/api/rules/allow/unblock/begin", "")
	if l, _ := s.st.Log(t.Context(), 1); l[0].Result != decide.ResultRevoked {
		t.Errorf("%+v", l[0])
	}
}

func TestNoUnblockDuringEmergencyStop(t *testing.T) {
	s, ra := blockSite(t)
	before := s.unblock("block")
	s.b.want(200, "POST", "/api/halt", "")
	s.b.do("POST", "/api/rules/block/unblock/finish", []byte(before))
	s.fail(423, "halted", "POST", "/api/rules/block/unblock/begin", "")
	if slices.Contains(ra.revoked, "block") {
		t.Fatal(ra.revoked)
	}
}
