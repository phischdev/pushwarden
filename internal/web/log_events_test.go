package web

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
	"github.com/phischdev/pushwarden/internal/store"
)

func eventLog() []store.LogEntry {
	at := func(sec int) time.Time { return logStart.Add(time.Duration(sec) * time.Second) }
	return []store.LogEntry{
		{At: at(700), SessionID: "s1", Result: decide.ResultPasskeyCode},
		{At: at(650), SessionID: "s1", Agent: "agent-a", Tool: "firetv/elevated:install-apk", Result: decide.ResultApproved},
		{At: at(500), SessionID: "gone", Agent: "agent-a", Tool: "firetv/elevated", Result: decide.ResultRevoked},
		{At: at(400), Result: decide.ResultSwept},
		{At: at(-50), SessionID: "s1", Result: "Notfall-Aus"}, // deutsche Fassung von früher
	}
}

func TestEventsBetweenCalls(t *testing.T) {
	calls := []activityView{
		logCall("a", 900, "agent-a", "firetv/elevated:install-apk", "approved"),
		logCall("b", 600, "agent-a", "mail/read:x", "allowed"),
		logCall("c", 0, "agent-a", "mail/read:x", "allowed"),
	}
	events := buildEvents(eventLog(), map[string]string{"s1": "iPhone"})
	got := func(query string, next cursor) string {
		v, _ := url.ParseQuery(query)
		q, _ := parseActivityQuery(v)
		c := newCut(calls, q, time.Time{}, true)
		at := len(calls)
		if next != (cursor{}) {
			at = 2 // die Seite endet nach b
		}
		p := finishPage(c, at, airlock.AuditRow{}, newest, eventsBefore(buildEvents(eventLog(), map[string]string{"s1": "iPhone"}), newest, q))
		var out []string
		for _, i := range p.Items {
			if i.Kind == kindEvent {
				out = append(out, i.Outcome)
			} else {
				out = append(out, i.ID)
			}
		}
		return strings.Join(out, "|")
	}
	const code, revoked, swept, halt = decide.ResultPasskeyCode, decide.ResultRevoked, decide.ResultSwept, decide.ResultHalt
	for _, c := range []struct {
		query string
		next  cursor
		want  string
	}{
		{"", cursor{}, "a|" + code + "|b|" + revoked + "|" + swept + "|c|" + halt},
		{"", cursor{1, 1}, "a|" + code + "|b"}, // ältere Ereignisse stehen auf der nächsten Seite
		{"kind=auto-approved", cursor{}, "b|c"},
		{"q=passkey", cursor{}, code},
		{"q=firetv", cursor{}, "a|" + revoked},
		{"you=1", cursor{}, code + "|" + revoked + "|" + halt}, // was Warden selbst tat, zählt nicht als die des Nutzers
	} {
		if g := got(c.query, c.next); g != c.want {
			t.Errorf("%q %v: %s, erwartet %s", c.query, c.next, g, c.want)
		}
	}
	if events[0].By != "iPhone" || events[1].By != "ended session" || events[2].By != "" {
		t.Errorf("Gerät: %q %q %q", events[0].By, events[1].By, events[2].By)
	}
	if len(events[0].Who) != 0 || len(events[0].What) != 0 || len(events[1].What) != 2 || events[1].Who[0].Label != "agent-a" {
		t.Errorf("%+v %+v", events[0], events[1])
	}
	seen := map[string]bool{}
	for _, e := range events {
		if seen[e.ID] {
			t.Error("ID doppelt: " + e.ID)
		}
		seen[e.ID] = true
	}
}

// Der Filter „Events“ braucht Airlock nicht: Gerade wenn es hakt, soll ein Notfall-Aus zu sehen sein.
func TestEventsWithoutAirlock(t *testing.T) {
	s := newSite(t, decide.Config{Rules: true})
	s.app.cfg.Airlock = downAirlock{s.al}
	if err := s.app.cfg.Store.AppendLog(t.Context(), store.LogEntry{At: s.app.now(), Result: decide.ResultHalt}); err != nil {
		t.Fatal(err)
	}
	p := parse[activityPage](t, s.b.want(200, "GET", "/api/activity?kind=event", ""))
	if len(p.Items) != 1 || p.Items[0].Outcome != decide.ResultHalt || p.Next != "" {
		t.Errorf("%+v", p)
	}
	if w := s.b.do("GET", "/api/activity", nil); w.Code == 200 {
		t.Error("ohne Airlock darf das ganze Log nicht leer und heil aussehen")
	}
}

type downAirlock struct{ *fakeAirlock }

func (downAirlock) AuditPage(context.Context, int64, int) ([]airlock.AuditRow, bool, error) {
	return nil, false, airlock.ErrUnavailable
}

func (downAirlock) AuditCalls(context.Context, []string) ([]airlock.AuditRow, error) {
	return nil, airlock.ErrUnavailable
}
