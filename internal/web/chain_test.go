package web

import (
	"strings"
	"testing"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
)

// Eine Aufrufkette steht unter ihrem Auslöser, über mehrere Stufen; was ein Login gedeckt hat, bleibt so beschriftet.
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
		t.Error("Suche findet Unterschritte nicht")
	}
}
