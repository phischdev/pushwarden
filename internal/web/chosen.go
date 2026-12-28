package web

import (
	"strings"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/binding"
	"github.com/phischdev/pushwarden/internal/decide"
	"github.com/phischdev/pushwarden/internal/store"
)

// crumbView: one step in the path of Who or What. On marks what the decision applied to.
type crumbView struct {
	Label string `json:"label"`
	On    bool   `json:"on,omitempty"`
	// Claimed: only claimed by the agent (the session).
	Claimed bool `json:"claimed,omitempty"`
	// Kind picks the icon in the Rules tab: everyone, agent, session, node, tool or call.
	Kind string `json:"kind,omitempty"`
}

// chosenView: what the user decided, on the same axes as the panel.
type chosenView struct {
	Time string `json:"time,omitempty"` // once, 15 min, always
	Text string `json:"text"`
}

func whoPath(agent, session string) []crumbView {
	out := []crumbView{{Label: short(agent, nameLimit)}}
	if session != "" {
		out = append(out, crumbView{Label: short(sessionName(airlock.Request{AgentID: agent, Session: session}), nameLimit), Claimed: true})
	}
	return out
}

// whatPath: "firetv:elevated:install-apk" -> firetv, elevated, install-apk
func whatPath(tool string) []crumbView {
	var out []crumbView
	for _, p := range strings.Split(pathText(tool), " › ") {
		out = append(out, crumbView{Label: short(p, nameLimit)})
	}
	return out
}

// choose fills in what e decided: the chosen steps, the duration and a sentence. path is the tool to display, as
// in the tool tree; empty means e.Tool.
func choose(v *activityView, e store.LogEntry, login airlock.Login, path string) {
	if e.AgentSession != "" {
		v.Who = whoPath(e.Agent, e.AgentSession)
	}
	result := e.Result
	if result == decide.ResultHaltDenied {
		v.Chosen = &chosenView{Text: "You pressed Emergency stop."}
		return
	}
	last := len(v.What) - 1
	rule, ok := decide.ParseRule(decide.Level(e.Level))
	if !ok {
		v.Who[len(v.Who)-1].On, v.What[last].On = true, true
		c := &chosenView{Time: "once", Text: "You approved only this one call."}
		if deniedResult(result) {
			c.Text = "You denied only this one call."
		} else if l := levelLabels[binding.Level(e.Level)]; l != "" && e.Level != string(binding.Once) {
			c.Time, c.Text = l, "You approved: "+l+"."
		}
		v.Chosen = c
		return
	}
	who := 0
	if rule.Who == "session" {
		who = len(v.Who) - 1
	} else if many, ok := manyName(rule.Who); ok {
		v.Who = append([]crumbView{{Label: many}}, v.Who...)
	}
	v.Who[who].On = true
	if node, ok := strings.CutPrefix(rule.What, ruleNode); ok {
		last = min(last, len(whatPath(node))-1)
	} else if rule.What == "tool" && login != (airlock.Login{}) {
		last-- // the login entry comes after it
	}
	v.What[last].On = true
	t := "15 min"
	if rule.Dur == "always" {
		t = "always"
	}
	v.Chosen = &chosenView{Time: t, Text: "You chose: " + ruleLabel(withLogin(airlock.Request{AgentID: e.Agent, Tool: e.Tool, Path: path, Session: e.AgentSession}, login), rule) + "."}
}
