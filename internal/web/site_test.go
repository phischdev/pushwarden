package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
	"github.com/phischdev/pushwarden/internal/push"
	"github.com/phischdev/pushwarden/internal/testpasskey"
)

const hookToken = "HOOK-TOKEN-TEST"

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

// pushLog replaces the push service.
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
		s.t.Fatal("no request")
	}
	return st.Requests[0]
}

func (s *site) fail(status int, code, method, path, body string) string {
	s.t.Helper()
	e := parse[apiError](s.t, s.b.want(status, method, path, body))
	if e.Code != code || e.Error == "" {
		s.t.Fatalf("%s: %+v, want %s", path, e, code)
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
					t.Fatalf("%s is listed under %q", label, g.Title)
				}
				return f.Value
			}
		}
	}
	t.Fatalf("%s missing: %+v", label, r.Groups)
	return ""
}

func labels(r requestView) []string {
	var out []string
	for _, l := range r.Levels {
		out = append(out, l.Label)
	}
	return out
}

func notice(s *stateView, code string) string {
	for _, n := range s.Notices {
		if n.Code == code {
			return n.Text
		}
	}
	return ""
}
