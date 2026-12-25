package web

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/store"
)

func TestGroupsBurstsButNothingImportant(t *testing.T) {
	var rows []airlock.AuditRow
	id := int64(0)
	add := func(sec float64, agent, tool, result string) {
		id++
		rows = append(rows, airlock.AuditRow{ID: id, At: start.Add(time.Duration(sec * float64(time.Second))), AgentID: agent, Tool: tool, Result: result, RequestID: fmt.Sprint(id)})
	}
	for i := range 4 { // zu wenige
		add(float64(i), "agent-a", "home/read:a", "success")
	}
	for i := range 395 {
		add(100+float64(i)*0.03, "agent-a", fmt.Sprintf("mail/read:t%d", i), "denied")
	}
	add(113, "agent-a", "mail/read:x", "error")
	for i := range 6 { // in der Mitte eine Entscheidung
		add(200+float64(i), "claude-laptop", "notion/read:fetch", "success")
	}
	for i := range 6 { // zu weit auseinander
		add(300+float64(i)*30, "agent-a", "mail/read:y", "denied")
	}
	add(600, "agent-a", "mail/read:z", "received")
	i := slices.IndexFunc(rows, func(r airlock.AuditRow) bool { return r.At.Equal(start.Add(203 * time.Second)) })
	rows[i].Approval = "p"
	decisions := []store.LogEntry{{RequestID: "p", At: start.Add(203 * time.Second), Agent: "claude-laptop", Tool: "notion/read:fetch", Level: "once", SessionID: "s", Result: "approved"}}
	all := buildActivity(rows, decisions, nil)
	got := whole(all, activityQuery{})
	groups, errs, chosen, calls := 0, 0, 0, 0
	for _, v := range got {
		calls++
		if v.Burst != nil {
			groups++
			calls += v.Burst.Count - 1
			if v.Burst.Count != 395 || v.Outcome != "blocked" || marks(v.What) != "mail read" || v.Burst.SpanMS != 11820 {
				t.Errorf("%d %s %q %d", v.Burst.Count, v.Outcome, marks(v.What), v.Burst.SpanMS)
			}
			for _, c := range newCut(all, activityQuery{}, time.Time{}, true).burst(v.ID).Items {
				if c.Chosen != nil || c.Outcome != "blocked" {
					t.Fatal(c)
				}
			}
		}
		if v.Outcome == "error" {
			errs++
		}
		if v.Chosen != nil {
			chosen++
		}
	}
	if groups != 1 || errs != 1 || chosen != 1 || calls != len(rows) || got[0].Outcome != "waiting" {
		t.Fatalf("Gruppen %d, Fehler %d, entschieden %d, gezählt %d von %d", groups, errs, chosen, calls, len(rows))
	}
}

// Derselbe Aufruf mehrfach kurz hintereinander: Die Freigabe gehört zu dem, der auf sie gewartet hat.
func TestDecisionGoesToTheCallThatWaited(t *testing.T) {
	at := func(ms int) time.Time { return start.Add(time.Duration(ms) * time.Millisecond) }
	row := func(id int64, ms int, req, result string) airlock.AuditRow {
		return airlock.AuditRow{ID: id, At: at(ms), AgentID: "a", Tool: "mail/read:x", Result: result, RequestID: req}
	}
	rows := []airlock.AuditRow{row(1, 0, "wait", "received"), row(2, 100, "free1", "received"), row(3, 110, "free1", "dispatched"), row(4, 900, "free1", "success"),
		row(5, 3020, "wait", "dispatched"), row(6, 60000, "wait", "success"), row(7, 3500, "free2", "received"), row(8, 3510, "free2", "success")}
	for _, v := range buildActivity(rows, []store.LogEntry{{At: at(3000), Agent: "a", Tool: "mail/read:x", Level: "once", SessionID: "s", Result: "approved"}}, nil) {
		if (v.Chosen != nil) != (v.ID == "wait") {
			t.Errorf("%s: %+v", v.ID, v.Chosen)
		}
	}
}

// Eine Regel hat entschieden, kurz nachdem der Nutzer denselben Aufruf freigab: Das bleibt „auto“.
func TestRuleIsNotAnApproval(t *testing.T) {
	at := func(ms int) time.Time { return start.Add(time.Duration(ms) * time.Millisecond) }
	row := func(id int64, ms int, req, result, code string) airlock.AuditRow {
		return airlock.AuditRow{ID: id, At: at(ms), AgentID: "a", Tool: "mail/read:x", Result: result, RequestID: req, Approval: code}
	}
	rows := []airlock.AuditRow{row(1, 0, "mine", "received", ""), row(2, 1, "mine", "hitl_pending", "p1"), row(3, 3000, "mine", "success", ""),
		row(4, 2000, "rule", "received", ""), row(5, 3000, "rule", "hitl_granted", "rule:g1"), row(6, 3001, "rule", "success", "")}
	got := buildActivity(rows, []store.LogEntry{{RequestID: "p1", At: at(2990), Agent: "a", Tool: "mail/read:x", Result: "approved"},
		{RequestID: "weg", At: at(2990), Agent: "a", Tool: "mail/read:x", Result: "approved"}}, nil)
	for _, v := range got {
		if want := map[string]string{"mine": "approved", "rule": "allowed"}[v.ID]; v.Outcome != want {
			t.Errorf("%s: %s", v.ID, v.Outcome)
		}
	}
}
