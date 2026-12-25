package web

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
)

type pauseAirlock struct {
	*clientsAirlock
	err     error // Antwort auf das Anlegen
	lost    bool  // die Regel entsteht trotz err
	asks    int
	revoked []string
}

func (f *pauseAirlock) RevokeGrant(_ context.Context, id string) error {
	f.revoked = append(f.revoked, id)
	return nil
}

func (f *pauseAirlock) PauseClient(_ context.Context, agent, mark string) error {
	f.asks++
	if f.err == nil || f.lost {
		r := anyRule("new", true, "agent="+agent, "everything")
		r.Label = mark
		f.rules = append(f.rules, r)
	}
	return f.err
}

func pauseSite(t *testing.T) (*site, *pauseAirlock) {
	t.Helper()
	s := newSite(t, decide.Config{Rules: true})
	f := &pauseAirlock{clientsAirlock: &clientsAirlock{fakeAirlock: s.al, policy: manyClients(t), asked: make(chan string, 200)}}
	s.app.cfg.Airlock = f
	return s, f
}

func clientNamed(t *testing.T, s *site, name string) *clientDetail {
	t.Helper()
	var nodes []clientNode
	if err := json.Unmarshal(s.b.want(200, "GET", "/api/clients", "").Body.Bytes(), &nodes); err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		for _, c := range append(n.Children, n) {
			if c.Name == name {
				return c.Detail
			}
		}
	}
	t.Fatal(name + " fehlt")
	return nil
}

func TestPauseAndResume(t *testing.T) {
	s, f := pauseSite(t)
	if clientNamed(t, s, "agent-a-inbox").Paused != nil {
		t.Fatal("schon pausiert")
	}
	s.b.want(200, "POST", "/api/clients/agent-a-inbox/pause", "")
	d := clientNamed(t, s, "agent-a-inbox")
	if d.Paused == nil || d.Paused.Rule != "new" || len(d.Rules) != 1 || d.Rules[0].Text != "agent-a-inbox may never use anything" || d.Rules[0].By != "iPhone" {
		t.Errorf("%+v %+v", d.Paused, d.Rules)
	}
	if clientNamed(t, s, "agent-a").Paused != nil {
		t.Error("trifft auch andere")
	}
	// Zweimal pausieren legt keine zweite Regel an, sonst wäre der Client nach einmal Aufheben noch gesperrt.
	s.b.want(409, "POST", "/api/clients/agent-a-inbox/pause", "")
	if f.asks != 1 {
		t.Errorf("%d Regeln angelegt", f.asks)
	}
	// Aufheben geht nicht ohne Passkey.
	s.b.want(403, "DELETE", "/api/rules/new", "")
	if len(f.revoked) != 0 {
		t.Error("ohne Passkey aufgehoben")
	}
	// Mit Passkey schon, und im Protokoll steht, wer wieder darf.
	proof := s.unblock("new")
	s.b.want(200, "POST", "/api/rules/new/unblock/finish", proof)
	es, _ := s.app.cfg.Store.Log(t.Context(), 10)
	if !slices.Equal(f.revoked, []string{"new"}) || len(es) != 2 || es[0].Result != decide.ResultUnblocked || es[0].Agent != "agent-a-inbox" || es[0].Tool != "everything" {
		t.Errorf("%v %+v", f.revoked, es)
	}
	es = es[1:]
	if len(es) != 1 || es[0].Result != decide.ResultPaused || es[0].Agent != "agent-a-inbox" {
		t.Errorf("%+v", es)
	}
	s.app.cfg.Airlock = &auditStub{fakeAirlock: s.al}
	p := parse[activityPage](t, s.b.want(200, "GET", "/api/activity?kind=event", ""))
	if len(p.Items) != 2 || p.Items[1].Outcome != "client paused" || p.Items[1].Who[0].Label != "agent-a-inbox" {
		t.Errorf("%+v", p.Items)
	}
}

func TestPauseUnknownClient(t *testing.T) {
	s, f := pauseSite(t)
	s.b.want(404, "POST", "/api/clients/agent-a-unknown/pause", "")
	if f.asks != 0 {
		t.Error("Airlock gefragt")
	}
	for _, m := range []string{"GET", "PUT", "DELETE"} {
		if w := s.b.do(m, "/api/clients/agent-a/pause", nil); w.Code != 405 {
			t.Errorf("%s: %d", m, w.Code)
		}
	}
}

// Die Verbindung bricht nach dem Absenden ab: Warden sieht nach, statt zu raten oder doppelt anzulegen.
func TestPauseAfterLostAnswer(t *testing.T) {
	s, f := pauseSite(t)
	f.err, f.lost = airlock.ErrUnavailable, true
	s.b.want(200, "POST", "/api/clients/agent-a/pause", "")
	s, f = pauseSite(t)
	f.err = airlock.ErrUnavailable
	if raw := s.b.want(503, "POST", "/api/clients/agent-a/pause", "").Body.String(); !strings.Contains(raw, "check whether") {
		t.Error(raw)
	}
	if es, _ := s.app.cfg.Store.Log(t.Context(), 10); len(es) != 0 {
		t.Errorf("behauptet eine Pause: %+v", es)
	}
}

// Eine Sperre für die ganze Gruppe lässt sich nicht bei einem einzelnen Client aufheben.
func TestPausedByAGroup(t *testing.T) {
	s, f := pauseSite(t)
	f.rules = []airlock.Rule{anyRule("g", true, "group=agent-a", "everything")}
	if d := clientNamed(t, s, "agent-a-inbox"); d.Paused == nil || d.Paused.Rule != "" || d.Paused.Text != "all agent-a clients may never use anything" {
		t.Errorf("%+v", d.Paused)
	}
}

func TestLogNamesTheRule(t *testing.T) {
	s := newSite(t, decide.Config{Rules: true})
	row := func(id int64, req, result, code string) airlock.AuditRow {
		return airlock.AuditRow{ID: id, At: logStart, AgentID: "mac", Tool: "tv/control:tap", Result: result, RequestID: req, Approval: code}
	}
	f := &pauseAirlock{clientsAirlock: &clientsAirlock{fakeAirlock: s.al, rules: []airlock.Rule{anyRule("r1", true, "agent=mac", "node=tv")}}}
	s.app.cfg.Airlock = struct {
		*pauseAirlock
		ActivitySource
	}{f, &auditStub{fakeAirlock: s.al, rows: []airlock.AuditRow{row(1, "a", "received", ""), row(2, "a", "hitl_denied", "rule:r1"), row(3, "b", "received", ""),
		row(4, "b", "hitl_granted", "rule:gone"), row(5, "b", "success", ""), row(6, "c", "received", ""), row(7, "c", "success", "")}}}
	var got []string
	for _, v := range parse[activityPage](t, s.b.want(200, "GET", "/api/activity", "")).Items {
		got = append(got, v.ID+" "+v.Outcome+" "+v.Rule)
	}
	if g := strings.Join(got, "|"); g != "c allowed |b allowed A rule that no longer exists.|a blocked mac may never use anything under tv." {
		t.Error(g)
	}
}
