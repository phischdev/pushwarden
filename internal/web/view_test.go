package web

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
)

func TestShowsVerifiedAndClaimed(t *testing.T) {
	r := request("r1", "mail/send", `{}`)
	r.Reason, r.Note, r.Escalated, r.EscalationReason = "because\nI must", "please", true, "unusual recipient"
	s := newSite(t, decide.Config{}, r)
	v := s.first()
	if fact(t, v, "verified", "Agent") != "agent-a" || fact(t, v, "claimed by the agent", "Reason") != "because\nI must" || fact(t, v, "claimed by the agent", "Note") != "please" {
		t.Fatalf("%+v", v.Groups)
	}
	if v.Tool != "mail/send" || !strings.Contains(v.Escalation, "unusual recipient") || !v.Expires.Equal(start.Add(5*time.Minute)) {
		t.Fatalf("%+v", v)
	}
	s.al.set(func(f *fakeAirlock) { f.reqs[0].Reason, f.reqs[0].Note, f.reqs[0].Escalated = "", "", false })
	if v = s.first(); len(v.Groups) != 1 || v.Escalation != "" {
		t.Fatalf("%+v", v)
	}
}

// Airlock holds back what a read returned (review_result). It approves that only where the result was shown, and
// Warden never gets it.
func TestHeldResultCanOnlyBeDenied(t *testing.T) {
	held := request("r1", "mail/read", `{}`)
	held.Kind = "result"
	v := newSite(t, harmless("mail/read"), held).first()
	if v.Kind != "Read result" || len(v.Levels) != 0 || v.Deny != "Deny" {
		t.Errorf("%+v", v)
	}
	if len(v.Notices) != 1 || !strings.Contains(v.Notices[0], "result is held back") {
		t.Errorf("%q", v.Notices)
	}
}

func TestButtonsPerRequest(t *testing.T) {
	esc := request("r2", "fire/key", `{}`)
	esc.Escalated = true
	plan := request("r3", "fire/key", `{}`)
	plan.Kind = "plan"
	cfg := harmless("fire/key")
	cfg.CallGrants = true
	s := newSite(t, cfg, request("r1", "fire/key", `{}`), esc, plan)
	rs := s.state().Requests
	if got := labels(rs[0]); !slices.Equal(got, []string{"Once", "This session", "15 minutes", "Whole tool, 15 minutes"}) {
		t.Fatal(got)
	}
	for i, l := range rs[0].Levels {
		if l.Primary != (i == 0) {
			t.Fatalf("preselection: %+v", l)
		}
	}
	if got := labels(rs[1]); !slices.Equal(got, []string{"Once"}) {
		t.Fatal(got)
	}
	if len(rs[2].Levels) != 0 || len(rs[2].Notices) == 0 {
		t.Fatalf("%+v", rs[2])
	}
	for _, r := range rs {
		if r.Deny != "Deny" {
			t.Fatal(r.Deny)
		}
	}
}

func TestScopeTextAndCoveredCount(t *testing.T) {
	cfg := harmless("fire/key")
	cfg.CallGrants = true
	s := newSite(t, cfg, request("r1", "fire/key", `{"k":1}`), request("r2", "fire/key", `{"k":1}`), request("r3", "fire/key", `{"k":2}`))
	ls := s.first().Levels
	if ls[0].Covered != 0 {
		t.Fatalf("%+v", ls[0])
	}
	for i, n := range []int{1, 1, 2} {
		l := ls[i+1]
		if l.Covered != n || !strings.Contains(l.CoveredText, fmt.Sprint(n)) || strings.Contains(l.CoveredText, "up to") != (l.Level == "session") {
			t.Errorf("%+v", l)
		}
		if l.Level != "tool15m" && !strings.Contains(l.Scope, "only this exact request") {
			t.Errorf("%+v", l)
		}
	}
	for _, w := range []string{"agent-a", "fire/key", "all arguments, all sessions"} {
		if !strings.Contains(ls[3].Scope, w) {
			t.Errorf("%q missing: %s", w, ls[3].Scope)
		}
	}
}

func TestToolButtonOnlyForHarmless(t *testing.T) {
	s := newSite(t, harmless("fire/key"), request("r1", "fire/key", `{}`), request("r2", "fire/keys", `{}`))
	rs := s.state().Requests
	if !slices.Contains(labels(rs[0]), "Whole tool, 15 minutes") || !slices.Equal(labels(rs[1]), []string{"Once"}) {
		t.Fatal(labels(rs[0]), labels(rs[1]))
	}
	s.fail(403, "level", "POST", "/api/requests/r2/begin", beginBody("tool15m", rs[1].Shown))
}

func TestTimedButtonsHiddenWithoutCallGrants(t *testing.T) {
	s := newSite(t, decide.Config{}, request("r1", "mail/send", `{}`))
	v := s.first()
	if !slices.Equal(labels(v), []string{"Once"}) {
		t.Fatal(labels(v))
	}
	for _, l := range []string{"session", "15m", "tool15m", "nonsense", ""} {
		s.fail(403, "level", "POST", "/api/requests/r1/begin", beginBody(l, v.Shown))
	}
}

func TestExpiredIsNotOffered(t *testing.T) {
	s := newSite(t, decide.Config{}, request("r1", "x", `{}`))
	v := s.first()
	s.advance(5 * time.Minute)
	if x := s.first(); len(x.Levels) != 0 || !strings.Contains(strings.Join(x.Notices, " "), "expired") {
		t.Fatalf("%+v", x)
	}
	s.fail(409, "done", "POST", "/api/requests/r1/begin", beginBody("once", v.Shown))
}

func TestOldestFirst(t *testing.T) {
	old := request("old", "x", `{}`)
	old.CreatedAt = start.Add(-time.Minute)
	s := newSite(t, decide.Config{}, request("new", "x", `{}`), old)
	if rs := s.state().Requests; rs[0].ID != "old" || rs[1].ID != "new" {
		t.Fatal(rs[0].ID)
	}
}

func TestAirlockDownBanner(t *testing.T) {
	s := newSite(t, decide.Config{}, request("r1", "x", `{}`))
	v := s.first()
	s.al.set(func(f *fakeAirlock) { f.err = airlock.ErrUnavailable })
	st := s.state()
	if st.Airlock || len(st.Requests) != 0 || !strings.Contains(notice(st, "airlock_down"), "Airlock is unreachable") {
		t.Fatalf("%+v", st)
	}
	s.fail(503, "airlock_down", "POST", "/api/requests/r1/begin", beginBody("once", v.Shown))
	s.fail(503, "airlock_down", "GET", "/api/requests/r1/args", "")
	s.al.set(func(f *fakeAirlock) { f.err = nil; f.denyErr = airlock.ErrUnavailable })
	if msg := s.fail(502, "deny_unclear", "POST", "/api/requests/r1/deny", ""); !strings.Contains(msg, "denial") {
		t.Fatal(msg)
	}
	if st = s.state(); !st.Airlock || notice(st, "airlock_down") != "" {
		t.Fatalf("%+v", st)
	}
}

func TestSessionEndHint(t *testing.T) {
	s := newSite(t, decide.Config{})
	s.advance(25*24*time.Hour - time.Second)
	if n := notice(s.state(), "session_ends"); n != "" {
		t.Fatal(n)
	}
	s.advance(time.Second)
	if n := notice(s.state(), "session_ends"); !strings.Contains(n, "Please sign in again, or notifications will stop") {
		t.Fatal(n)
	}
	if notice(s.state(), "reserve") == "" {
		t.Fatal("backup hint missing")
	}
	s.register()
	if notice(s.state(), "reserve") != "" {
		t.Fatal("hint despite a backup")
	}
}
