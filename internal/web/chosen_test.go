package web

import (
	"strings"
	"testing"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/store"
)

// marks: the steps as text, chosen ones in brackets.
func marks(cs []crumbView) string {
	var out []string
	for _, c := range cs {
		if c.On {
			c.Label = "[" + c.Label + "]"
		}
		out = append(out, c.Label)
	}
	return strings.Join(out, " ")
}

func TestLogShowsWhatWasChosen(t *testing.T) {
	const tool = "firetv/elevated:install-apk"
	for _, c := range []struct{ level, session, result, outcome, who, what, time, text string }{
		{"once", "agent-a:project-x", "approved", "success", "agent-a [project-x]", "firetv elevated [install-apk]", "once", "You approved only this one call."},
		{"", "agent-a:project-x", "denied", "hitl_denied", "agent-a [project-x]", "firetv elevated [install-apk]", "once", "You denied only this one call."},
		{"r|allow|session|node:firetv:elevated|15m", "agent-a:project-x", "approved", "success", "agent-a [project-x]", "firetv [elevated] install-apk", "15 min", "You chose: agent-a (only in session project-x) may use everything under firetv › elevated for 15 min."},
		{"r|allow|agent|node:firetv|always", "agent-a:project-x", "approved", "success", "[agent-a] project-x", "[firetv] elevated install-apk", "always", "You chose: agent-a may always use everything under firetv."},
		{"r|deny|agent|tool|always", "", "denied and blocked", "hitl_denied", "[agent-a]", "firetv elevated [install-apk]", "always", "You chose: agent-a may never use firetv › elevated › install-apk."},
		{"", "", "denied by emergency stop", "hitl_denied", "agent-a", "firetv elevated install-apk", "", "You pressed Emergency stop."},
		// entries of early versions: German, without a session
		{"once", "", "approved", "success", "[agent-a]", "firetv elevated [install-apk]", "once", "You approved only this one call."},
		{"", "", "denied", "hitl_denied", "[agent-a]", "firetv elevated [install-apk]", "once", "You denied only this one call."},
	} {
		rows := []airlock.AuditRow{{ID: 1, At: start, AgentID: "agent-a", Tool: tool, Result: c.outcome, RequestID: "x", Approval: "p"}}
		v := buildActivity(rows, []store.LogEntry{{RequestID: "p", At: start.Add(time.Second), Agent: "agent-a", Tool: tool, Level: c.level, AgentSession: c.session, SessionID: "s", Result: c.result}}, nil)[0]
		if v.Chosen == nil || marks(v.Who) != c.who || marks(v.What) != c.what || v.Chosen.Time != c.time || v.Chosen.Text != c.text {
			t.Errorf("%s %s: %q %q %+v", c.level, c.result, marks(v.Who), marks(v.What), v.Chosen)
		}
	}
	// Without a decision: only the path, nothing marked.
	v := buildActivity([]airlock.AuditRow{{ID: 1, At: start, AgentID: "agent-a", Tool: tool, Result: "success", RequestID: "x"}}, nil, nil)[0]
	if v.Chosen != nil || marks(v.Who) != "agent-a" || marks(v.What) != "firetv elevated install-apk" {
		t.Fatalf("%+v", v)
	}
}
