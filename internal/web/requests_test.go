package web

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
)

func TestDecisionErrorsAreSentences(t *testing.T) {
	for _, c := range []struct {
		err    error
		status int
		code   string
	}{
		{airlock.ErrNoSession, 409, "no_session"}, {airlock.ErrScopeUnsupported, 409, "scope"}, {airlock.ErrGone, 409, "done"},
		{airlock.ErrUnavailable, 409, "unclear"}, {errors.New("airlock: SECRET intern"), 502, "refused"},
	} {
		s := newSite(t, decide.Config{}, request("r1", "x", `{}`))
		v := s.first()
		s.al.set(func(f *fakeAirlock) { f.approveErr = c.err })
		msg := s.fail(c.status, c.code, "POST", "/api/requests/r1/finish", s.assert(s.begin(v, "once")))
		if strings.Contains(msg, "SECRET") || strings.Contains(msg, "decide:") || strings.Contains(msg, "airlock:") || !strings.HasSuffix(msg, ".") {
			t.Errorf("raw error: %q", msg)
		}
	}
}

func TestNoSessionMessage(t *testing.T) {
	s := newSite(t, decide.Config{CallGrants: true}, request("r1", "x", `{}`))
	v := s.first()
	s.al.set(func(f *fakeAirlock) { f.approveErr = airlock.ErrNoSession })
	msg := s.fail(409, "no_session", "POST", "/api/requests/r1/finish", s.assert(s.begin(v, "session")))
	if !strings.Contains(msg, "no session") || !strings.Contains(msg, "“Once”") {
		t.Fatal(msg)
	}
	// “Once” still works afterwards.
	s.al.set(func(f *fakeAirlock) { f.approveErr = nil })
	s.b.want(200, "POST", "/api/requests/r1/finish", s.assert(s.begin(s.first(), "once")))
}

func TestApproveAndDenyRoundTrip(t *testing.T) {
	s := newSite(t, decide.Config{}, request("r1", "x", `{}`), request("r2", "y", `{}`))
	v := s.first()
	w := s.b.want(200, "POST", "/api/requests/r1/finish", s.assert(s.begin(v, "once")))
	if a := parse[answer](t, w); a.Message != "Approved." || !slices.Equal(s.al.approved, []string{"r1"}) {
		t.Fatalf("%+v", a)
	}
	s.fail(409, "done", "POST", "/api/requests/r1/begin", beginBody("once", v.Shown))
	s.b.want(200, "POST", "/api/requests/r2/deny", "")
	s.fail(409, "done", "POST", "/api/requests/r2/deny", "")
	if n := len(s.state().Requests); n != 0 {
		t.Fatal(n)
	}
	s.fail(404, "done", "GET", "/api/requests/r1/args", "")
	if es, err := s.st.Log(t.Context(), 10); err != nil || len(es) != 3 || es[1].Result != decide.ResultDenied || es[2].Result != decide.ResultApproved || es[1].SessionID != s.id || es[2].SessionID != s.id {
		t.Fatalf("%+v %v", es, err)
	}
}

func TestUnclearIsOnlyDeniable(t *testing.T) {
	s := newSite(t, decide.Config{}, request("r1", "x", `{}`))
	v := s.first()
	s.al.set(func(f *fakeAirlock) { f.approveErr = airlock.ErrUnavailable })
	s.fail(409, "unclear", "POST", "/api/requests/r1/finish", s.assert(s.begin(v, "once")))
	if v = s.first(); len(v.Levels) != 0 || !strings.Contains(strings.Join(v.Notices, " "), "unclear") {
		t.Fatalf("%+v", v)
	}
	s.b.want(200, "POST", "/api/requests/r1/deny", "")
}

func TestHaltAndResume(t *testing.T) {
	s := newSite(t, decide.Config{}, request("r1", "x", `{}`))
	v := s.first()
	s.fail(409, "not_halted", "POST", "/api/resume/begin", "")
	s.b.want(200, "POST", "/api/halt", "")
	s.al.set(func(f *fakeAirlock) { f.reqs = []airlock.Request{request("r1", "x", `{}`)} })
	st := s.state()
	if !st.Halted || notice(st, "halted") == "" || len(st.Requests) != 1 || len(st.Requests[0].Levels) != 0 {
		t.Fatalf("%+v", st)
	}
	s.fail(423, "halted", "POST", "/api/requests/r1/begin", beginBody("once", v.Shown))
	s.fail(403, "ceremony", "POST", "/api/resume/finish", "{}")
	ca := parse[protocol.CredentialAssertion](t, s.b.want(200, "POST", "/api/resume/begin", ""))
	s.b.want(200, "POST", "/api/resume/finish", s.assert(ca))
	if st = s.state(); st.Halted || len(st.Requests[0].Levels) != 1 {
		t.Fatalf("%+v", st)
	}
}

func TestHaltIncompleteMessages(t *testing.T) {
	s := newSite(t, decide.Config{})
	s.al.grants = airlock.ErrUnavailable
	if msg := s.fail(502, "halt_incomplete", "POST", "/api/halt", ""); !strings.Contains(msg, "Emergency stop is on") || !strings.Contains(msg, "again") {
		t.Fatal(msg)
	}
	// Lifted on another device while this one was still denying or revoking.
	code, _, msg := haltFailure(errors.Join(airlock.ErrUnavailable, decide.ErrHaltLifted))
	if code != 409 || !strings.Contains(msg, "was lifted") || !strings.Contains(msg, "Not everything") || strings.Contains(msg, "is on") {
		t.Fatal(code, msg)
	}
}

// What arrived during the emergency stop rings only after it is lifted.
func TestResumeWakesPusher(t *testing.T) {
	s := newSite(t, decide.Config{})
	s.b.want(204, "POST", "/api/push", subscriptionJSON("web.push.apple.com"))
	s.b.want(200, "POST", "/api/halt", "")
	s.advance(10 * time.Second) // the pusher's pause at startup
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { s.pusher.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	r := request("r1", "x", `{}`)
	s.al.set(func(f *fakeAirlock) { f.reqs = []airlock.Request{r} })
	s.pusher.NotifyNew(t.Context(), []string{"r1"})
	select {
	case <-s.pushes:
		t.Fatal("push despite the emergency stop")
	case <-time.After(200 * time.Millisecond):
	}
	ca := parse[protocol.CredentialAssertion](t, s.b.want(200, "POST", "/api/resume/begin", ""))
	s.b.want(200, "POST", "/api/resume/finish", s.assert(ca))
	select {
	case <-s.pushes:
	case <-time.After(time.Second):
		t.Fatal("no push after lifting")
	}
}
