package web

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
	"github.com/phischdev/pushwarden/internal/push"
	"github.com/phischdev/pushwarden/internal/store"
	"github.com/phischdev/pushwarden/internal/testpasskey"
)

const hookToken = "HOOK-TOKEN-TEST"

type fakeAirlock struct {
	mu                               sync.Mutex
	reqs                             []airlock.Request
	err, approveErr, denyErr, grants error
	approved                         []string
	incomplete                       bool
}

func (f *fakeAirlock) Pending(context.Context) ([]airlock.Request, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reqs), f.err
}

func (f *fakeAirlock) Approve(_ context.Context, id string, _ *airlock.Grant) (airlock.Approved, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.approveErr != nil {
		return airlock.Approved{}, f.approveErr
	}
	f.approved = append(f.approved, id)
	f.reqs = slices.DeleteFunc(f.reqs, func(r airlock.Request) bool { return r.ID == id })
	return airlock.Approved{IDs: []string{id}, Incomplete: f.incomplete}, nil
}

func (f *fakeAirlock) Deny(_ context.Context, id, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.denyErr != nil {
		return f.denyErr
	}
	n := len(f.reqs)
	f.reqs = slices.DeleteFunc(f.reqs, func(r airlock.Request) bool { return r.ID == id })
	if len(f.reqs) == n {
		return airlock.ErrGone
	}
	return nil
}

func (f *fakeAirlock) Grants(context.Context) ([]string, error) {
	return nil, f.grants
}
func (f *fakeAirlock) RevokeGrant(context.Context, string) error { return nil }

func (f *fakeAirlock) set(fn func(*fakeAirlock)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

type site struct {
	*env
	al     *fakeAirlock
	dec    *decide.Decider
	pusher *push.Pusher
	events *Events
	app    *App
	kick   chan struct{}
	key    *testpasskey.Key
	b      *browser
	id     string
	pushes pushLog
}

// pushLog ersetzt den Push-Dienst.
type pushLog chan string

func (p pushLog) Do(r *http.Request) (*http.Response, error) {
	p <- r.URL.Host
	return &http.Response{StatusCode: 201, Body: http.NoBody}, nil
}

func request(id, tool, args string) airlock.Request {
	return airlock.Request{ID: id, AgentID: "agent-a", Tool: tool, Kind: "call", Mode: "sync",
		Args: json.RawMessage(args), CreatedAt: start, ExpiresAt: start.Add(5 * time.Minute)}
}

func newSite(t *testing.T, cfg decide.Config, reqs ...airlock.Request) *site {
	t.Helper()
	s := &site{env: newEnv(t), al: &fakeAirlock{reqs: reqs}, events: NewEvents(), kick: make(chan struct{}, 1), pushes: make(pushLog, 10)}
	cfg.Now = s.time
	var err error
	if s.dec, err = decide.New(s.st, s.al, s.a.wa, cfg); err != nil {
		t.Fatal(err)
	}
	if s.pusher, err = push.New(t.Context(), s.st, s.al, s.dec, push.Config{Subject: origin, Now: s.time, HTTP: s.pushes}); err != nil {
		t.Fatal(err)
	}
	s.a.cfg.OnSessionEnd = func(id string) { s.pusher.Forget(id); s.events.EndSession(id) }
	s.app = NewApp(AppConfig{Auth: s.a, Store: s.st, Airlock: s.al, Decider: s.dec, Pusher: s.pusher,
		Events: s.events, HookToken: hookToken, Kick: s.kick})
	s.h = s.app.Handler()
	s.key = s.register()
	s.b = s.browser()
	s.id = s.b.login(s.key)
	return s
}

func harmless(tools ...string) decide.Config {
	c := decide.Config{Harmless: map[string]struct{}{}}
	for _, t := range tools {
		c.Harmless[t] = struct{}{}
	}
	return c
}

func (s *site) state() *stateView {
	s.t.Helper()
	return parse[stateView](s.t, s.b.want(200, "GET", "/api/requests", ""))
}

func (s *site) first() requestView {
	s.t.Helper()
	st := s.state()
	if len(st.Requests) == 0 {
		s.t.Fatal("keine Anfrage")
	}
	return st.Requests[0]
}

func (s *site) fail(status int, code, method, path, body string) string {
	s.t.Helper()
	e := parse[apiError](s.t, s.b.want(status, method, path, body))
	if e.Code != code || e.Error == "" {
		s.t.Fatalf("%s: %+v, erwartet %s", path, e, code)
	}
	return e.Error
}

func beginBody(level, shown string) string {
	return fmt.Sprintf(`{"level":%q,"shown":%q}`, level, shown)
}

func (s *site) begin(r requestView, level string) *protocol.CredentialAssertion {
	s.t.Helper()
	return parse[protocol.CredentialAssertion](s.t, s.b.want(200, "POST", "/api/requests/"+r.ID+"/begin", beginBody(level, r.Shown)))
}

func (s *site) assert(ca *protocol.CredentialAssertion) string {
	return string(body(s.key.Assert(s.t, ca, testpasskey.Opts{})))
}

func fact(t *testing.T, r requestView, trust, label string) string {
	t.Helper()
	for _, g := range r.Groups {
		for _, f := range g.Facts {
			if f.Label == label {
				if g.Title != trust {
					t.Fatalf("%s steht unter %q", label, g.Title)
				}
				return f.Value
			}
		}
	}
	t.Fatalf("%s fehlt: %+v", label, r.Groups)
	return ""
}

func labels(r requestView) []string {
	var out []string
	for _, l := range r.Levels {
		out = append(out, l.Label)
	}
	return out
}

func TestEscapesHTMLArgs(t *testing.T) {
	const evil = `<script>alert(1)</script>`
	s := newSite(t, decide.Config{}, request("r1", "mail/send", `{"`+evil+`":"`+evil+`","n":{"x":"`+evil+`"}}`))
	w := s.b.want(200, "GET", "/api/requests", "")
	if strings.Contains(w.Body.String(), "<script") || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal(w.Header(), w.Body)
	}
	f := parse[stateView](t, w).Requests[0].Args.Fields
	if f[0].Key != evil || f[0].Value != evil || !strings.Contains(f[1].Value, evil) {
		t.Fatalf("Text verändert: %+v", f)
	}
}

func TestMarksControlAndBidiChars(t *testing.T) {
	for in, want := range map[string]string{
		"a\u202eb": "a⟨U+202E⟩b", "a\u2066b": "a⟨U+2066⟩b", "\u200b": "⟨U+200B⟩", "\ufeff": "⟨U+FEFF⟩",
		"\x00\x1b[31m": "⟨U+0000⟩⟨U+001B⟩[31m", "a\rb": "a⟨U+000D⟩b", "\u2028": "⟨U+2028⟩", "\u00a0": "⟨U+00A0⟩",
		"\U000e0041": "⟨U+E0041⟩", "\u3164": "⟨U+3164⟩", "\u2800": "⟨U+2800⟩", "\ufe01": "⟨U+FE01⟩", "\ufffd": "⟨U+FFFD⟩",
		"\xff": "⟨Byte FF⟩", "ÄÖ ß 漢 😀 ❤\ufe0f": "ÄÖ ß 漢 😀 ❤\ufe0f", "a\ufe0f": "a⟨U+FE0F⟩",
		"e\u0301\u0301\u0301\u0301": "e\u0301\u0301⟨U+0301⟩⟨U+0301⟩",
	} {
		if got, cut := visible(in, true, 0); got != want || cut {
			t.Errorf("%q: %q, erwartet %q", in, got, want)
		}
	}
	if got, _ := visible("a\n\tb", true, 0); got != "a\n\tb" {
		t.Errorf("%q", got)
	}
	// Ausgeschriebene und rohe Zeichen, auch verschachtelt und in Schlüsseln.
	r := request("r1", "x\u202ey", "{\"a\\u202e\":\"1\\u202e2\",\"n\":[\"3\u202e4\"]}")
	r.AgentID, r.Reason, r.Note, r.Escalated, r.EscalationReason = "h\u202e", "g\u202e", "n\u202e", true, "e\u202e"
	s := newSite(t, decide.Config{}, r)
	if raw := s.b.want(200, "GET", "/api/requests", "").Body.String(); strings.Contains(raw, "\u202e") || strings.Count(raw, "⟨U+202E⟩") < 8 {
		t.Fatal(raw)
	}
}

func TestTruncatesHugeArgs(t *testing.T) {
	huge := strings.Repeat("ä", 500_000)
	r := request("r1", "mail/send", `{"text":"`+huge+`","to":"opfer@example.com"}`)
	s := newSite(t, decide.Config{}, r)
	v := s.first()
	size := 0
	for _, f := range v.Args.Fields {
		size += len(f.Value)
	}
	if !v.Args.Truncated || !strings.Contains(v.Args.Hint, "truncated") || size > argLimit {
		t.Fatal(v.Args.Hint, size)
	}
	// Ein langes Feld darf kein anderes verdrängen.
	if f := v.Args.Fields; !f[0].Cut || f[1].Cut || f[1].Value != "opfer@example.com" || len(f[0].Value) < argLimit/2 {
		t.Fatalf("%v", v.Args.Hint)
	}
	full := parse[argsAnswer](t, s.b.want(200, "GET", "/api/requests/r1/args", ""))
	if full.Args.Truncated || full.Args.Fields[0].Value != huge || full.Shown != v.Shown {
		t.Fatal("nicht vollständig")
	}
	// Der Fingerabdruck gilt fürs Ganze: Eine Änderung hinter der Kürzung fällt auf.
	s.al.set(func(f *fakeAirlock) {
		f.reqs[0].Args = json.RawMessage(`{"text":"` + huge + `!","to":"opfer@example.com"}`)
	})
	s.fail(409, "changed", "POST", "/api/requests/r1/begin", beginBody("once", v.Shown))
}

func TestManyFieldsAndLinesAreTruncated(t *testing.T) {
	var b strings.Builder
	for i := range 1000 {
		fmt.Fprintf(&b, `"k%d":%d,`, i, i)
	}
	s := newSite(t, decide.Config{}, request("r1", "x", `{`+b.String()+`"to":1}`), request("r2", "x", `{"t":"`+strings.Repeat(`\n`, 5000)+`"}`))
	rs := s.state().Requests
	if a := rs[0].Args; !a.Truncated || len(a.Fields) != maxFields || !strings.Contains(a.Hint, "961 more fields") {
		t.Fatal(len(a.Fields), a.Hint)
	}
	if a := rs[1].Args; !a.Truncated || strings.Count(a.Fields[0].Value, "\n") > maxLines {
		t.Fatal(a.Hint)
	}
	if a := parse[argsAnswer](t, s.b.want(200, "GET", "/api/requests/r1/args", "")).Args; a.Truncated || len(a.Fields) != 1001 {
		t.Fatal(len(a.Fields))
	}
}

func TestArgsReadable(t *testing.T) {
	s := newSite(t, decide.Config{}, request("r1", "x", `{"z":"Zeile 1\nZeile 2","a":12345678901234567890.10,"b":true,"c":null,"d":["x\ny"],"e":""}`),
		request("r2", "x", `["a"]`), request("r3", "x", ``), request("r4", "x", `{}`), request("r5", "x", `{"a":1,"a":2}`),
		request("r6", "x", `{"a":`+strings.Repeat("[", 5000)+strings.Repeat("]", 5000)+`}`))
	rs := s.state().Requests
	want := []argField{{Key: "z", Type: "text", Value: "Zeile 1\nZeile 2"}, {Key: "a", Type: "number", Value: "12345678901234567890.10"},
		{Key: "b", Type: "yes/no", Value: "true"}, {Key: "c", Type: "empty", Value: "null"}, {Key: "d", Type: "list", Value: "[\n  \"x\\ny\"\n]"},
		{Key: "e", Type: "text", Value: ""}}
	if !slices.Equal(rs[0].Args.Fields, want) {
		t.Fatalf("%+v", rs[0].Args.Fields)
	}
	if f := rs[1].Args.Fields; len(f) != 1 || f[0].Key != "" || f[0].Type != "list" {
		t.Fatalf("%+v", f)
	}
	if len(rs[2].Args.Fields) != 0 || len(rs[3].Args.Fields) != 0 {
		t.Fatal("erfundene Felder")
	}
	// Doppelte Schlüssel: beide sichtbar, nicht freigebbar.
	if r := rs[4]; len(r.Args.Fields) != 2 || len(r.Levels) != 0 || r.Shown != "" || !strings.Contains(strings.Join(r.Notices, " "), "only deny") {
		t.Fatalf("%+v", r)
	}
}

func TestShowsVerifiedAndClaimed(t *testing.T) {
	r := request("r1", "mail/send", `{}`)
	r.Reason, r.Note, r.Escalated, r.EscalationReason = "weil\nich muss", "bitte", true, "ungewöhnlicher Empfänger"
	s := newSite(t, decide.Config{}, r)
	v := s.first()
	if fact(t, v, "verified", "Agent") != "agent-a" || fact(t, v, "claimed by the agent", "Reason") != "weil\nich muss" || fact(t, v, "claimed by the agent", "Note") != "bitte" {
		t.Fatalf("%+v", v.Groups)
	}
	if v.Tool != "mail/send" || !strings.Contains(v.Escalation, "ungewöhnlicher Empfänger") || !v.Expires.Equal(start.Add(5*time.Minute)) {
		t.Fatalf("%+v", v)
	}
	s.al.set(func(f *fakeAirlock) { f.reqs[0].Reason, f.reqs[0].Note, f.reqs[0].Escalated = "", "", false })
	if v = s.first(); len(v.Groups) != 1 || v.Escalation != "" {
		t.Fatalf("%+v", v)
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
			t.Fatalf("Vorauswahl: %+v", l)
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
			t.Errorf("%q fehlt: %s", w, ls[3].Scope)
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
	for _, l := range []string{"session", "15m", "tool15m", "quatsch", ""} {
		s.fail(403, "level", "POST", "/api/requests/r1/begin", beginBody(l, v.Shown))
	}
}

func TestRedactedArgsAreLabeled(t *testing.T) {
	s := newSite(t, decide.Config{}, request("r1", "x", `{"key":"[REDACTED]","n":{"token":"[REDACTED]"}}`))
	f := s.first().Args.Fields
	if !strings.Contains(f[0].Value, "hidden by Airlock") || !strings.Contains(f[1].Value, "hidden by Airlock") || strings.Contains(f[1].Value, "REDACTED") {
		t.Fatalf("%+v", f)
	}
}

func TestWarnsOnRedactedArgs(t *testing.T) {
	// Auch wenn die Stelle hinter der Kürzung liegt.
	s := newSite(t, decide.Config{}, request("r1", "x", `{"a":"`+strings.Repeat("a", 20000)+`[REDACTED]"}`), request("r2", "x", `{}`))
	rs := s.state().Requests
	if !strings.Contains(strings.Join(rs[0].Notices, " "), "not visible") || len(rs[1].Notices) != 0 {
		t.Fatalf("%+v / %+v", rs[0].Notices, rs[1].Notices)
	}
}

func TestUnknownToolNameWithNewlineIsShownEscaped(t *testing.T) {
	s := newSite(t, decide.Config{}, request("r1", "harmlos\nAgent: admin", `{"a\nb":1}`), request("r2", strings.Repeat("x", 5000), `{}`))
	rs := s.state().Requests
	if rs[0].Tool != "harmlos⟨U+000A⟩Agent: admin" || rs[0].Args.Fields[0].Key != "a⟨U+000A⟩b" {
		t.Fatalf("%q", rs[0].Tool)
	}
	if len(rs[1].Tool) > 400 || !strings.Contains(rs[1].Tool, "truncated") {
		t.Fatal(len(rs[1].Tool))
	}
}

func TestDecisionErrorsAreSentences(t *testing.T) {
	for _, c := range []struct {
		err    error
		status int
		code   string
	}{
		{airlock.ErrNoSession, 409, "no_session"}, {airlock.ErrScopeUnsupported, 409, "scope"}, {airlock.ErrGone, 409, "done"},
		{airlock.ErrUnavailable, 409, "unclear"}, {errors.New("airlock: GEHEIM intern"), 502, "refused"},
	} {
		s := newSite(t, decide.Config{}, request("r1", "x", `{}`))
		v := s.first()
		s.al.set(func(f *fakeAirlock) { f.approveErr = c.err })
		msg := s.fail(c.status, c.code, "POST", "/api/requests/r1/finish", s.assert(s.begin(v, "once")))
		if strings.Contains(msg, "GEHEIM") || strings.Contains(msg, "decide:") || strings.Contains(msg, "airlock:") || !strings.HasSuffix(msg, ".") {
			t.Errorf("Rohfehler: %q", msg)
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
	// Danach geht „Einmal“ weiterhin.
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
	if raw := s.b.want(200, "GET", "/api/log", "").Body.String(); !strings.Contains(raw, "approved") || !strings.Contains(raw, "denied") || !strings.Contains(raw, "iPhone") {
		t.Fatal(raw)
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
	old := request("alt", "x", `{}`)
	old.CreatedAt = start.Add(-time.Minute)
	s := newSite(t, decide.Config{}, request("neu", "x", `{}`), old)
	if rs := s.state().Requests; rs[0].ID != "alt" || rs[1].ID != "neu" {
		t.Fatal(rs[0].ID)
	}
}

func notice(s *stateView, code string) string {
	for _, n := range s.Notices {
		if n.Code == code {
			return n.Text
		}
	}
	return ""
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
	// Auf einem anderen Gerät aufgehoben, während hier noch abgelehnt oder widerrufen wurde.
	code, _, msg := haltFailure(errors.Join(airlock.ErrUnavailable, decide.ErrHaltLifted))
	if code != 409 || !strings.Contains(msg, "was lifted") || !strings.Contains(msg, "Not everything") || strings.Contains(msg, "is on") {
		t.Fatal(code, msg)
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
		t.Fatal("Hinweis auf Reserve fehlt")
	}
	s.register()
	if notice(s.state(), "reserve") != "" {
		t.Fatal("Hinweis trotz Reserve")
	}
}

const csp = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"

func TestCSPHeader(t *testing.T) {
	s := newSite(t, decide.Config{})
	for _, p := range []string{"/", "/app.js", "/sw.js", "/api/requests", "/api/gibtesnicht", "/hook", "/gibtesnicht"} {
		h := s.b.do("GET", p, nil).Header()
		if h.Get("Content-Security-Policy") != csp || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") != "no-referrer" || h.Get("Strict-Transport-Security") != "" {
			t.Errorf("%s: %v", p, h)
		}
		if strings.HasPrefix(p, "/api/") != (h.Get("Cache-Control") == "no-store") {
			t.Errorf("%s: Cache-Control %q", p, h.Get("Cache-Control"))
		}
	}
}

func TestStaticFiles(t *testing.T) {
	s := newSite(t, decide.Config{})
	for p, ct := range map[string]string{
		"/": "text/html; charset=utf-8", "/app.js": "text/javascript; charset=utf-8", "/logic.js": "text/javascript; charset=utf-8", "/passkey.js": "text/javascript; charset=utf-8", "/pull.js": "text/javascript; charset=utf-8", "/log.js": "text/javascript; charset=utf-8", "/clients.js": "text/javascript; charset=utf-8", "/logpages.js": "text/javascript; charset=utf-8", "/search.js": "text/javascript; charset=utf-8", "/rules.js": "text/javascript; charset=utf-8", "/catalog.js": "text/javascript; charset=utf-8",
		"/sw.js": "text/javascript; charset=utf-8", "/app.css": "text/css; charset=utf-8", "/manifest.webmanifest": "application/manifest+json",
		"/icon-192.png": "image/png", "/icon-512.png": "image/png", "/apple-touch-icon.png": "image/png",
	} {
		// Ohne Anmeldung erreichbar, enthält aber auch keine Daten.
		w := s.browser().want(200, "GET", p, "")
		if w.Header().Get("Content-Type") != ct || w.Header().Get("Cache-Control") != "no-cache" || w.Header().Get("ETag") == "" {
			t.Errorf("%s: %v", p, w.Header())
		}
		r := httptest.NewRequest("GET", p, nil)
		r.Header.Set("If-None-Match", w.Header().Get("ETag"))
		w2 := httptest.NewRecorder()
		s.h.ServeHTTP(w2, r)
		if w2.Code != 304 {
			t.Errorf("%s: %d", p, w2.Code)
		}
	}
	var m struct{ Icons []struct{ Src string } }
	if err := json.Unmarshal(s.b.want(200, "GET", "/manifest.webmanifest", "").Body.Bytes(), &m); err != nil || len(m.Icons) == 0 {
		t.Fatal(err)
	}
	for _, i := range m.Icons {
		s.b.want(200, "GET", i.Src, "")
	}
}

func TestAppRoutesNeedSession(t *testing.T) {
	s := newSite(t, decide.Config{}, request("r1", "x", `{"a":"GEHEIM"}`))
	for _, r := range s.app.routes() {
		m, p, _ := strings.Cut(r.pattern, " ")
		w := s.browser().want(401, m, strings.ReplaceAll(p, "{id}", "r1"), "{}")
		if strings.Contains(w.Body.String(), "GEHEIM") {
			t.Error(p)
		}
	}
}

func TestPostNeedsOwnOrigin(t *testing.T) {
	s := newSite(t, decide.Config{}, request("r1", "x", `{}`))
	n := 0
	for _, r := range s.app.routes() {
		m, p, _ := strings.Cut(r.pattern, " ")
		if m == "GET" {
			continue
		}
		n++
		for _, o := range []string{"", "https://evil.example", "null"} {
			s.b.origin = o
			s.b.want(403, m, strings.ReplaceAll(p, "{id}", "r1"), "{}")
		}
	}
	if n < 9 || len(s.al.reqs) != 1 {
		t.Fatal(n)
	}
}

func (s *site) hook(remote, auth string, body io.Reader) int {
	r := httptest.NewRequest("POST", "/hook", body)
	r.RemoteAddr = remote
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	r.Header.Set("X-Forwarded-For", "127.0.0.1")
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, r)
	return w.Code
}

func TestHookRejectsRemoteAndBadToken(t *testing.T) {
	s := newSite(t, decide.Config{})
	const good, local = "Bearer " + hookToken, "127.0.0.1:5555"
	for _, c := range [][2]string{{"100.64.0.1:1", good}, {"172.18.0.1:1", good}, {"", good}, {"@", good}, {local, ""}, {local, hookToken},
		{local, "Bearer "}, {local, good + "x"}, {local, "bearer falsch"}} {
		if st := s.hook(c[0], c[1], nil); st != 403 {
			t.Errorf("%v: %d", c, st)
		}
	}
	if len(s.kick) != 0 {
		t.Fatal("ausgelöst")
	}
	// Der zweite Aufruf darf nicht hängen, obwohl niemand abholt.
	for _, remote := range []string{local, "[::1]:1", "[::ffff:127.0.0.1]:1"} {
		if st := s.hook(remote, good, strings.NewReader(strings.Repeat("x", 1<<20))); st != 204 {
			t.Fatal(st)
		}
	}
	if len(s.kick) != 1 {
		t.Fatal("nicht ausgelöst")
	}
	s.app.cfg.HookToken = ""
	s.h = s.app.Handler()
	for _, auth := range []string{good, "Bearer "} {
		if st := s.hook(local, auth, nil); st != 404 && st != 405 {
			t.Fatal(st)
		}
	}
}

func subscriptionJSON(host string) string {
	k, _ := ecdh.P256().GenerateKey(rand.Reader)
	b64 := base64.RawURLEncoding.EncodeToString
	return fmt.Sprintf(`{"endpoint":"https://%s/abc","expirationTime":null,"keys":{"p256dh":%q,"auth":%q}}`, host, b64(k.PublicKey().Bytes()), b64(make([]byte, 16)))
}

func TestPushPresenceAndSeen(t *testing.T) {
	s := newSite(t, decide.Config{}, request("r1", "x", `{}`))
	if st := s.state(); st.PushKey != s.pusher.PublicKey() || st.PushKey == "" {
		t.Fatal(st.PushKey)
	}
	s.b.want(204, "POST", "/api/push", subscriptionJSON("web.push.apple.com"))
	if ss, err := s.st.Sessions(t.Context(), s.time()); err != nil || !ss[0].HasPush {
		t.Fatal(ss, err)
	}
	if msg := s.fail(400, "push", "POST", "/api/push", subscriptionJSON("evil.example")); strings.Contains(msg, "push:") {
		t.Fatal(msg)
	}
	s.b.want(204, "POST", "/api/presence", `{"tab":"t1","foreground":true}`)
	s.b.want(400, "POST", "/api/presence", `{"foreground":true}`)
	s.b.want(400, "POST", "/api/presence", `{"tab":"t1"}`)
	s.b.want(204, "POST", "/api/requests/r1/seen", "")
	ps, err := s.st.PushState(t.Context())
	if err != nil || ps["r1"] == nil || !slices.Equal(ps["r1"].Seen, []string{s.id}) {
		t.Fatal(ps, err)
	}
}

// live verbindet sich wie ein Browser mit einem echten Server, dessen Zeitlimits kürzer sind als die Verbindung.
func (s *site) live(t *testing.T) (*httptest.Server, func() (*http.Response, *bufio.Scanner)) {
	srv := httptest.NewUnstartedServer(s.h)
	srv.Config.ReadTimeout, srv.Config.WriteTimeout = 300*time.Millisecond, 300*time.Millisecond
	srv.Start()
	t.Cleanup(srv.Close)
	t.Cleanup(s.events.Close)
	return srv, func() (*http.Response, *bufio.Scanner) {
		t.Helper()
		r, _ := http.NewRequest("GET", srv.URL+"/api/events", nil)
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: s.b.cookies[SessionCookie]})
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp, bufio.NewScanner(resp.Body)
	}
}

func next(t *testing.T, sc *bufio.Scanner) string {
	t.Helper()
	got := make(chan string, 1)
	go func() {
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), "data:") || strings.HasPrefix(sc.Text(), "event:") {
				got <- sc.Text()
				return
			}
		}
		got <- "ENDE"
	}()
	select {
	case s := <-got:
		return s
	case <-time.After(5 * time.Second):
		t.Fatal("kein Ereignis")
		return ""
	}
}

func TestEventsOutliveServerTimeouts(t *testing.T) {
	s := newSite(t, decide.Config{}, request("r1", "x", `{"a":"GEHEIM"}`))
	_, connect := s.live(t)
	resp, sc := connect()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal(resp.StatusCode, resp.Header)
	}
	// Gleich nach dem Verbinden neu laden, damit in der Lücke nichts verloren geht.
	if got := next(t, sc); got != "data: neu" {
		t.Fatal(got)
	}
	time.Sleep(900 * time.Millisecond)
	s.events.Changed()
	if got := next(t, sc); got != "data: neu" {
		t.Fatal(got)
	}
	s.b.want(200, "POST", "/api/requests/r1/deny", "")
	if got := next(t, sc); got != "data: neu" {
		t.Fatal(got)
	}
	s.b.want(204, "POST", "/api/logout", "")
	if got := next(t, sc); got != "ENDE" {
		t.Fatal(got)
	}
}

func TestEventsLimitAndClose(t *testing.T) {
	s := newSite(t, decide.Config{})
	_, connect := s.live(t)
	var scs []*bufio.Scanner
	for range maxStreams + 1 {
		_, sc := connect()
		next(t, sc)
		scs = append(scs, sc)
	}
	// Die älteste Verbindung weicht und soll sich nicht gleich wieder melden.
	if got := next(t, scs[0]); got != "event: voll" {
		t.Fatal(got)
	}
	next(t, scs[0])
	if got := next(t, scs[0]); got != "ENDE" {
		t.Fatal(got)
	}
	s.events.Close()
	for _, sc := range scs[1:] {
		if got := next(t, sc); got != "ENDE" {
			t.Fatal(got)
		}
	}
	if resp, _ := connect(); resp.StatusCode != 503 {
		t.Fatal(resp.StatusCode)
	}
}

func TestEventsEndWithSession(t *testing.T) {
	e := NewEvents()
	sub, ok := e.add("a")
	other, _ := e.add("b")
	if !ok {
		t.Fatal()
	}
	e.EndSession("a")
	select {
	case <-sub.done:
	default:
		t.Fatal("offen")
	}
	select {
	case <-other.done:
		t.Fatal("fremde Sitzung beendet")
	default:
	}
	e.remove(sub)
	e.remove(other)
	if len(e.subs) != 0 {
		t.Fatal("nicht aufgeräumt")
	}
}

func TestLogShowsNamesNotIDs(t *testing.T) {
	s := newSite(t, decide.Config{})
	if err := s.st.AppendLog(t.Context(), store.LogEntry{At: start, Agent: "h\u202e", Tool: "t", Level: "tool15m", SessionID: s.id, Result: "freigegeben"},
		store.LogEntry{At: start, SessionID: "weg", Result: "x"}, store.LogEntry{At: start, Result: "y"}); err != nil {
		t.Fatal(err)
	}
	es := *parse[[]logView](t, s.b.want(200, "GET", "/api/log", ""))
	if len(es) != 3 || es[2].Agent != "h⟨U+202E⟩" || es[2].Level != "Whole tool, 15 minutes" || es[2].Session != "iPhone" || es[1].Session != "ended session" || es[0].Session != "" {
		t.Fatalf("%+v", es)
	}
}

func TestWatchSignalsEveryChange(t *testing.T) {
	al := &fakeAirlock{}
	e := NewEvents()
	src := e.Watch(al)
	sub, _ := e.add("a")
	step := func(want bool, fn func(*fakeAirlock)) {
		t.Helper()
		al.set(fn)
		src.Pending(t.Context())
		if got := len(sub.changed) == 1; got != want {
			t.Fatalf("gemeldet: %v", got)
		}
		select {
		case <-sub.changed:
		default:
		}
	}
	step(true, func(*fakeAirlock) {})
	step(true, func(f *fakeAirlock) { f.reqs = []airlock.Request{request("a", "x", "{}"), request("b", "x", "{}")} })
	step(false, func(f *fakeAirlock) { slices.Reverse(f.reqs) })
	step(true, func(f *fakeAirlock) { f.reqs = f.reqs[:1] })
	step(true, func(f *fakeAirlock) { f.err = airlock.ErrUnavailable })
	step(false, func(*fakeAirlock) {})
	step(true, func(f *fakeAirlock) { f.err = nil })
}

// Was während des Notfall-Aus dazukam, klingelt erst nach dem Aufheben.
func TestResumeWakesPusher(t *testing.T) {
	s := newSite(t, decide.Config{})
	s.b.want(204, "POST", "/api/push", subscriptionJSON("web.push.apple.com"))
	s.b.want(200, "POST", "/api/halt", "")
	s.advance(10 * time.Second) // Startpause des Pushers
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { s.pusher.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	r := request("r1", "x", `{}`)
	s.al.set(func(f *fakeAirlock) { f.reqs = []airlock.Request{r} })
	s.pusher.NotifyNew(t.Context(), []string{"r1"})
	select {
	case <-s.pushes:
		t.Fatal("Push trotz Notfall-Aus")
	case <-time.After(200 * time.Millisecond):
	}
	ca := parse[protocol.CredentialAssertion](t, s.b.want(200, "POST", "/api/resume/begin", ""))
	s.b.want(200, "POST", "/api/resume/finish", s.assert(ca))
	select {
	case <-s.pushes:
	case <-time.After(time.Second):
		t.Fatal("kein Push nach dem Aufheben")
	}
}

func TestMarksMixedScripts(t *testing.T) {
	for in, want := range map[string]string{
		"s\u0435nd": "s⟨\u0435 U+0435⟩nd", "mail/s\u0435nd_x": "mail/s⟨\u0435 U+0435⟩nd_x", "p\u03b1y": "p⟨\u03b1 U+03B1⟩y",
		// Markiert wird, was im Wort in der Minderheit ist.
		"\u043f\u0440\u0438\u0432e\u0442":            "\u043f\u0440\u0438\u0432⟨e U+0065⟩\u0442",
		"\u043f\u0440\u0438\u0432\u0435\u0442 hello": "\u043f\u0440\u0438\u0432\u0435\u0442 hello", "\u03b1-Strahlung": "\u03b1-Strahlung", "Grüße": "Grüße",
	} {
		got, _ := visible(in, true, 0)
		if got != want || mixedScripts(in, false) != (got != in) {
			t.Errorf("%q: %q, erwartet %q", in, got, want)
		}
	}
	const hint = "Contains look-alike foreign characters"
	huge := strings.Repeat("a ", 20000)
	s := newSite(t, decide.Config{}, request("r1", "s\u0435nd", `{}`), request("r2", "x", "{\"p\u0430th\":1}"), request("r3", "x", "{\"a\":\"b\u0430\"}"),
		request("r4", "x", "{\"a\":{\"b\":[\"b\u0430\"]}}"), request("r5", "x", "{\"a\":\""+huge+"b\u0430\"}"),
		request("r6", "x", "{\"a\":\"\u043f\u0440\u0438\u0432\u0435\u0442\",\"b\":[\"x\\n\u043f\u0440\u0438\u0432\"]}"))
	for i, r := range s.state().Requests {
		if got := strings.Contains(strings.Join(r.Notices, " "), hint); got != (i < 5) {
			t.Errorf("%s: %v %+v", r.ID, got, r.Args.Fields)
		}
	}
}

func TestFetchSiteMustBeSameOrigin(t *testing.T) {
	s := newSite(t, decide.Config{}, request("r1", "x", `{}`))
	do := func(method, path string, site ...string) int {
		r := httptest.NewRequest(method, path, strings.NewReader("{}"))
		r.Header.Set("Origin", origin)
		r.Header["Sec-Fetch-Site"] = site
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: s.b.cookies[SessionCookie]})
		w := httptest.NewRecorder()
		s.h.ServeHTTP(w, r)
		return w.Code
	}
	for _, site := range [][]string{{"cross-site"}, {"same-site"}, {"none"}, {""}, {"same-origin", "cross-site"}} {
		for _, p := range [][2]string{{"GET", "/api/requests"}, {"GET", "/api/events"}, {"GET", "/api/sessions"}, {"POST", "/api/requests/r1/deny"}, {"POST", "/api/login/begin"}} {
			if c := do(p[0], p[1], site...); c != 403 {
				t.Errorf("%v %v: %d", site, p, c)
			}
		}
		if c := do("GET", "/", site...); c != 200 {
			t.Errorf("Seite: %d", c)
		}
	}
	if do("GET", "/api/requests", "same-origin") != 200 || do("GET", "/api/requests") != 200 {
		t.Error("eigene Seite abgewiesen")
	}
}

func flood(agent string, from, n int) []airlock.Request {
	var out []airlock.Request
	for i := range n {
		r := request(fmt.Sprintf("%s-%d", agent, from+i), "fire/key", fmt.Sprintf(`{"key":"up","n":%d}`, i%7))
		r.AgentID, r.CreatedAt = agent, start.Add(time.Duration(from+i)*time.Millisecond)
		out = append(out, r)
	}
	return out
}

func ids(s *stateView) (all []string, perAgent map[string]int) {
	perAgent = map[string]int{}
	for _, r := range s.Requests {
		all = append(all, r.ID)
		a, _, _ := strings.Cut(r.ID, "-")
		perAgent[a]++
	}
	return all, perAgent
}

func TestFloodIsLimitedFairlyAndStable(t *testing.T) {
	s := newSite(t, decide.Config{CallGrants: true}, append(flood("boese", 0, 200), flood("agentx", 1000, 2)...)...)
	st := s.state()
	first, n := ids(st)
	if len(first) > maxShown || n["agentx"] != 2 || n["boese"] < maxShown/2 || first[0] != "boese-0" || st.More != 202-len(first) {
		t.Fatal(len(first), n, st.More)
	}
	// Die Anzahl mit freigegebener gilt über alle, nicht nur über die gezeigten.
	if c := st.Requests[0].Levels[2].Covered; c != 28 {
		t.Fatal(c)
	}
	// Auch ein Agent, der erst nach der Flut kommt, findet Platz, und nichts Gezeigtes verschwindet.
	s.al.set(func(f *fakeAirlock) {
		f.reqs = append(f.reqs, flood("boese", 2000, 300)...)
		f.reqs = append(f.reqs, flood("neu", 9000, 1)...)
	})
	second, n := ids(s.state())
	if n["neu"] != 1 || len(second) > maxShown {
		t.Fatal(n)
	}
	for _, id := range first {
		if !slices.Contains(second, id) {
			t.Fatalf("%s verschwunden", id)
		}
	}
	// Andere Geräte sehen dieselbe Auswahl.
	other := s.browser()
	other.login(s.key)
	if third, _ := ids(parse[stateView](t, other.want(200, "GET", "/api/requests", ""))); !slices.Equal(third, second) {
		t.Fatal("andere Auswahl")
	}
	// Entscheiden rückt nach.
	for i := range 10 {
		s.b.want(200, "POST", fmt.Sprintf("/api/requests/boese-%d/deny", i), "")
	}
	if fourth, n := ids(s.state()); n["boese"] < 36 || slices.Contains(fourth, "boese-0") || len(fourth) > maxShown {
		t.Fatal(n)
	}
	// Ein Aussetzer von Airlock verwirft die Auswahl nicht.
	before, _ := ids(s.state())
	s.al.set(func(f *fakeAirlock) { f.err = airlock.ErrUnavailable })
	s.state()
	s.al.set(func(f *fakeAirlock) { f.err = nil })
	if after, _ := ids(s.state()); !slices.Equal(before, after) {
		t.Fatal("Auswahl verloren")
	}
}

// Wächst die Flut langsam, darf sie die Reserve für andere ebenso wenig aufbrauchen.
func TestSlowFloodLeavesRoom(t *testing.T) {
	var sel selection
	for n := 1; n < 100; n++ {
		sel.pick(sel.begin(), flood("boese", 0, n))
	}
	reqs := append(flood("boese", 0, 99), flood("neu", 9000, 1)...)
	if got := sel.pick(sel.begin(), reqs); len(got) > maxShown || got[len(got)-1].AgentID != "neu" {
		t.Fatal(len(got))
	}
}

func TestLateAnswerKeepsSelection(t *testing.T) {
	var sel selection
	old, fresh := flood("a", 0, 1), flood("a", 0, 2)
	slow, quick := sel.begin(), sel.begin()
	sel.pick(quick, fresh)
	sel.pick(slow, old) // Antwort von vor der zweiten Anfrage
	if !sel.shown["a-1"] {
		t.Fatal("durch veraltete Antwort verloren")
	}
}

func TestFewRequestsAreAllShown(t *testing.T) {
	s := newSite(t, decide.Config{}, flood("a", 0, 30)...)
	if st := s.state(); len(st.Requests) != 30 || st.More != 0 {
		t.Fatal(len(st.Requests), st.More)
	}
}

// Läuft nur, wenn node im Pfad liegt (Dev-Shell).
func TestPageLogic(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node fehlt")
	}
	if out, err := exec.CommandContext(t.Context(), node, "--test", "testdata/logic.test.mjs", "testdata/log.test.mjs", "testdata/clients.test.mjs", "testdata/logpages.test.mjs", "testdata/rules.test.mjs", "testdata/catalog.test.mjs").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
