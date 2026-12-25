package web

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
)

// A call chain is listed under its cause, over several levels; what a login covered keeps its label.
func TestChainNestsSeveralSteps(t *testing.T) {
	at := func(s int) time.Time { return start.Add(time.Duration(s) * time.Second) }
	row := func(id int64, s int, agent, tool, req, caused, covered string) airlock.AuditRow {
		return airlock.AuditRow{ID: id, At: at(s), AgentID: agent, Tool: tool, Result: "success", RequestID: req, CausedBy: caused, CoveredBy: covered, TraceID: "t"}
	}
	rows := []airlock.AuditRow{
		row(5, 4, "browser-login", "store/get", "D", "B", "A"),
		row(4, 3, "vault", "vault/read", "C", "B", ""),
		row(3, 2, "browser-login", "store/resolve", "B", "A", ""),
		row(2, 1, "agent-a", "other/x", "X", "", ""),
		row(1, 0, "agent-a", "login/login", "A", "", ""),
		row(0, 0, "agent-a", "y/z", "O", "gone", ""),
	}
	all := nest(buildActivity(rows, nil, nil))
	var top []string
	for _, v := range all {
		top = append(top, v.Agent+" "+v.Tool)
	}
	if strings.Join(top, ", ") != "agent-a other › x, agent-a login › login, agent-a y › z" {
		t.Fatal(top)
	}
	login := all[1]
	if len(login.Covered) != 1 || login.Covered[0].Tool != "store › resolve" || len(login.Covered[0].Covered) != 2 {
		t.Fatalf("%+v", login.Covered)
	}
	steps := login.Covered[0].Covered
	if steps[0].Tool != "vault › read" || steps[1].Tool != "store › get" || !steps[1].Receipt || steps[0].Receipt {
		t.Errorf("%+v", steps)
	}
	if all[2].Rule != "Started by a call that is no longer in the log." {
		t.Error(all[2].Rule)
	}
	if !strings.Contains(searchText(login), "vault") {
		t.Error("search does not find the steps below")
	}
}

// chainStub: Airlock with the patch call-chain.
type chainStub struct{ *auditStub }

func (s chainStub) AuditCaused(_ context.Context, ids []string) ([]airlock.AuditRow, error) {
	var out []airlock.AuditRow
	for _, r := range s.rows {
		if r.CausedBy != "" && slices.Contains(ids, r.CausedBy) {
			out = append(out, r)
		}
	}
	return out, nil
}

func countSteps(items []activityView, seen map[string]int) {
	for _, v := range items {
		seen[v.ID]++
		countSteps(v.Covered, seen)
	}
}

// However deep a chain is and however many pages it spans, every call of it appears exactly once.
func TestDeepChainIsComplete(t *testing.T) {
	const depth = 20
	for _, apart := range []int{0, 50} {
		s := chainStub{&auditStub{}}
		add := func(id, cause string) {
			n := int64(len(s.rows) + 1)
			s.rows = append(s.rows, airlock.AuditRow{ID: n, At: logStart.Add(time.Duration(n) * time.Minute), AgentID: "a", Tool: "x/y:z", Result: "error", RequestID: id, CausedBy: cause})
		}
		for i := range depth {
			cause := ""
			if i > 0 {
				cause = fmt.Sprint("step", i-1)
			}
			add(fmt.Sprint("step", i), cause)
			for k := range apart {
				add(fmt.Sprintf("other%d-%d", i, k), "")
			}
		}
		items, _ := readAll(t, pager{items: 20, chunk: 30, budget: 4000}, s, activityQuery{}, nil)
		seen := map[string]int{}
		countSteps(items, seen)
		for i := range depth {
			if n := seen[fmt.Sprint("step", i)]; n != 1 {
				t.Errorf("%d apart: step %d appears %d times", apart, i, n)
			}
		}
		if len(items) != 1+depth*apart {
			t.Errorf("%d apart: %d entries", apart, len(items))
		}
	}
}

// Calls that name each other as their cause must not vanish, not even next to healthy ones.
func TestCircularCallsStayVisible(t *testing.T) {
	row := func(id int64, req, cause string) airlock.AuditRow {
		return airlock.AuditRow{ID: id, At: logStart, AgentID: "a", Tool: "x/y:z", Result: "success", RequestID: req, CausedBy: cause}
	}
	seen := map[string]int{}
	all := nest(buildActivity([]airlock.AuditRow{row(5, "below", "B"), row(4, "C", "B"), row(3, "B", "A"), row(2, "A", "C"), row(1, "fine", "")}, nil, nil))
	countSteps(all, seen)
	for _, id := range []string{"A", "B", "C", "below", "fine"} {
		if seen[id] != 1 {
			t.Errorf("%s appears %d times", id, seen[id])
		}
	}
	if len(all) != 4 {
		t.Errorf("%+v", all)
	}
}
