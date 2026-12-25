package web

import (
	"fmt"
	"net/url"
	"testing"
	"time"
)

var logStart = time.Date(2026, 12, 18, 1, 19, 0, 0, time.UTC)

// logCall: sec Sekunden nach logStart.
func logCall(id string, sec int, agent, tool, outcome string) activityView {
	return activityView{ID: id, At: logStart.Add(time.Duration(sec) * time.Second), Agent: agent, Tool: tool, Outcome: outcome, Kind: kindOf(outcome),
		Who: whoPath(agent, ""), What: whatPath(tool)}
}

// whole: alles auf einer Seite.
func whole(calls []activityView, q activityQuery) []activityView {
	return newCut(calls, q, time.Time{}, true).items(len(calls))
}

func itemIDs(items []activityView) string {
	s := ""
	for _, v := range items {
		s += v.ID
		if v.Burst != nil {
			s += fmt.Sprintf("*%d", v.Burst.Count)
		}
		s += " "
	}
	return s
}

func TestEveryOutcomeHasOneKind(t *testing.T) {
	for _, o := range []string{"allowed", "approved", "denied", "blocked", "error", "timeout", "aborted", "running", "waiting"} {
		if kinds[o] == "" {
			t.Errorf("%s fehlt", o)
		}
	}
	if kindOf("neu in Airlock") != "open" {
		t.Error("Unbekanntes verschwindet")
	}
}

func TestActivityFilterAndSearch(t *testing.T) {
	a := logCall("a", 900, "agent-a", "firetv/elevated:install-apk", "approved")
	a.By, a.Reason = "iPhone, App", "Neue Testversion"
	calls := []activityView{a,
		logCall("b", 600, "claude-laptop", "notion/read:search", "allowed"),
		logCall("c", 300, "agent-a", "mail/read:list-emails", "blocked"),
		logCall("d", 0, "claude-laptop", "notion/write:create-pages", "error"),
	}
	for _, c := range []struct{ query, want string }{
		{"", "a b c d "},
		{"kind=approved", "a "},
		{"kind=auto-approved", "b "},
		{"kind=auto-blocked", "c "},
		{"kind=failed", "d "},
		{"kind=denied", ""},
		{"you=1", "a "},
		{"q=notion", "b d "},
		{"q=NOTION+write", "d "},
		{"q=write+notion", "d "},
		{"q=testversion", "a "},
		{"q=iphone", "a "},
		{"q=auto-blocked", "c "},
		{"q=agent-a&kind=auto-blocked", "c "},
		{"q=agent-a+notion", ""},
	} {
		v, _ := url.ParseQuery(c.query)
		q, _ := parseActivityQuery(v)
		if got := itemIDs(whole(calls, q)); got != c.want {
			t.Errorf("%q: %q, erwartet %q", c.query, got, c.want)
		}
	}
}

func TestActivityBursts(t *testing.T) {
	var calls []activityView
	add := func(v activityView) { calls = append([]activityView{v}, calls...) }
	add(logCall("early", -60, "agent-a", "mail/read:x", "blocked"))
	for i := range 395 {
		add(logCall(fmt.Sprintf("h%d", i), i/33, "agent-a", fmt.Sprintf("area%d/read:t", i%12), "blocked"))
		if i == 200 {
			add(logCall("other", i/33, "claude-laptop", "notion/read:search", "allowed"))
		}
	}
	mine := logCall("mine", 13, "agent-a", "firetv/elevated:x", "approved")
	mine.By = "iPhone"
	add(mine)
	for i := range 4 {
		add(logCall(fmt.Sprintf("few%d", i), 14, "agent-a", "firetv/control:x", "allowed"))
	}

	p := whole(calls, activityQuery{})
	if got, want := itemIDs(p), "few3 few2 few1 few0 mine h0*395 other early "; got != want {
		t.Fatalf("%q, erwartet %q", got, want)
	}
	b := p[5]
	if b.Burst.SpanMS != 11000 || len(b.Burst.Areas) != 3 || b.Burst.MoreAreas != 9 || b.Burst.Open || b.Agent != "agent-a" {
		t.Errorf("%+v", b.Burst)
	}
	if open := newCut(calls[:100], activityQuery{}, calls[99].At, false).items(100); !open[5].Burst.Open {
		t.Error("abgeschnittene Folge behauptet, vollständig zu sein")
	}

	// Aufgeklappt: genau diese Aufrufe, einzeln.
	in := newCut(calls, activityQuery{}, time.Time{}, true).burst("h0")
	if len(in.Items) != 395 || in.Items[0].ID != "h394" || in.Items[0].Burst != nil {
		t.Errorf("aufgeklappt: %d", len(in.Items))
	}
}

func TestBurstsNeverHideDecisionsAndErrors(t *testing.T) {
	for _, outcome := range []string{"approved", "denied", "error", "timeout", "aborted", "running", "waiting"} {
		var calls []activityView
		for i := range 20 {
			v := logCall(fmt.Sprint(i), -i, "agent-a", "a/b:c", outcome)
			if outcome == "approved" || outcome == "denied" {
				v.By = "iPhone"
			}
			calls = append(calls, v)
		}
		if p := whole(calls, activityQuery{}); len(p) != 20 {
			t.Errorf("%s: %d Einträge", outcome, len(p))
		}
	}
}
