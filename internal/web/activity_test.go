package web

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/store"
)

func TestBuildActivity(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 2, 0, 0, 0, time.UTC)
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	tool := "firetv/elevated:list-build-profiles"
	rows := []airlock.AuditRow{
		// newest first, as Airlock returns them
		{ID: 9, At: at(80), AgentID: "agent-a", Tool: "ha:GetLiveContext", Result: "success", RequestID: "auto", DurationMS: 40},
		{ID: 8, At: at(80), AgentID: "agent-a", Tool: "ha:GetLiveContext", Result: "dispatched", RequestID: "auto"},
		{ID: 7, At: at(79), AgentID: "agent-a", Tool: "ha:GetLiveContext", Result: "received", RequestID: "auto"},
		{ID: 6, At: at(70), AgentID: "agent-a", Tool: tool, Result: "hitl_denied", RequestID: "no"},
		{ID: 5, At: at(60), AgentID: "agent-a", Tool: tool, Result: "received", RequestID: "no", Reason: "(no reason given)"},
		{ID: 4, At: at(52), AgentID: "agent-a", Tool: tool, Result: "success", RequestID: "yes", DurationMS: 52000},
		{ID: 3, At: at(52), AgentID: "agent-a", Tool: tool, Result: "dispatched", RequestID: "yes"},
		{ID: 2, At: at(0), AgentID: "agent-a", Tool: tool, Result: "received", RequestID: "yes", Reason: "Test"},
		{ID: 1, At: at(-10), AgentID: "agent-a", Tool: "tv_old", Result: "denied", RequestID: "old"},
	}
	decisions := []store.LogEntry{
		{At: at(71), Agent: "agent-a", Tool: tool, SessionID: "s1", Result: "denied"},
		{At: at(51), Agent: "agent-a", Tool: tool, SessionID: "s1", Result: "approved"},
	}
	got := buildActivity(rows, decisions, map[string]string{"s1": "iPhone"})
	want := []struct{ id, outcome, by, reason string }{
		{"auto", "allowed", "", ""},
		{"no", "denied", "iPhone", ""},
		{"yes", "approved", "iPhone", "Test"},
		{"old", "blocked", "", ""},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d calls, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		g := got[i]
		if g.ID != w.id || g.Outcome != w.outcome || g.By != w.by || g.Reason != w.reason {
			t.Errorf("call %d = %+v, want %+v", i, g, w)
		}
	}
	if got[2].DurationMS != 52000 || !got[2].At.Equal(at(0)) {
		t.Errorf("duration/start wrong: %+v", got[2])
	}
}

func TestActivityOpenCalls(t *testing.T) {
	now := time.Date(2026, 12, 16, 2, 0, 0, 0, time.UTC)
	rows := []airlock.AuditRow{
		{ID: 3, At: now, AgentID: "a", Tool: "x", Result: "dispatched", RequestID: "run"},
		{ID: 2, At: now, AgentID: "a", Tool: "x", Result: "received", RequestID: "run"},
		{ID: 1, At: now, AgentID: "a", Tool: "y", Result: "received", RequestID: "wait"},
	}
	got := buildActivity(rows, nil, nil)
	if got[0].Outcome != "running" || got[1].Outcome != "waiting" {
		t.Fatalf("got %+v", got)
	}
}

// Airlock's placeholder text is not a reason.
func TestPlaceholderIsNoReason(t *testing.T) {
	for _, text := range []string{"(no reason given)"} {
		v := buildActivity([]airlock.AuditRow{{ID: 1, AgentID: "a", Tool: "x", Result: "received", RequestID: "r", Reason: text}}, nil, nil)
		if v[0].Reason != "" || reasonText(text) != "(no reason given)" {
			t.Errorf("%q: %q %q", text, v[0].Reason, reasonText(text))
		}
	}
}

// The log shows the parameters of every call as on the request; without Airlock's own field, and redacted values
// stay redacted.
func TestLogShowsParameters(t *testing.T) {
	rows := []airlock.AuditRow{{ID: 1, At: start, AgentID: "agent-a", Tool: "mail/send", Result: "success", RequestID: "x",
		Args: json.RawMessage(`{"to":"a@b","token":"[REDACTED]","_airlock":{"reason":"because"},"body":"` + strings.Repeat("x", 3000) + `"}`)}}
	v := buildActivity(rows, nil, nil)[0]
	if v.Args == nil || len(v.Args.Fields) != 3 || v.Args.Fields[0].Key != "to" || v.Args.Fields[1].Value != `"[hidden by Airlock]"` && v.Args.Fields[1].Value != "[hidden by Airlock]" ||
		!v.Args.Truncated || !v.Args.Fields[2].Cut {
		t.Fatalf("%+v", v.Args)
	}
	rows[0].Args = json.RawMessage(`{"_airlock":{"reason":"because"}}`)
	if v := buildActivity(rows, nil, nil)[0]; v.Args != nil {
		t.Error("only _airlock means no parameters")
	}
}

// A held read ran, but the agent only gets its result if the user shares it.
func TestOutcomeOfHeldResult(t *testing.T) {
	for last, want := range map[string]string{"result_shared": "allowed", "result_withheld": "blocked"} {
		var c call
		for _, r := range []string{"received", "dispatched", "success", last} {
			c.rows = append(c.rows, airlock.AuditRow{Result: r})
		}
		if got := outcome(c); got != want {
			t.Errorf("%s: %s, want %s", last, got, want)
		}
	}
}
