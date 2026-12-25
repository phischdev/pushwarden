package web

import (
	"strings"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/binding"
	"github.com/phischdev/pushwarden/internal/decide"
	"github.com/phischdev/pushwarden/internal/store"
)

// crumbView: ein Glied im Pfad Who oder What. On: hierauf galt die Entscheidung.
type crumbView struct {
	Label string `json:"label"`
	On    bool   `json:"on,omitempty"`
	// Claimed: vom Agenten nur behauptet (die Sitzung).
	Claimed bool `json:"claimed,omitempty"`
}

// chosenView: was der Nutzer entschieden hat, auf denselben Achsen wie das Bedienfeld.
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

// choose trägt in v ein, was e entschieden hat: die gewählten Glieder, die Dauer und einen Satz.
// path: das Werkzeug zum Anzeigen, wie im Werkzeugbaum; leer heißt e.Tool.
func choose(v *activityView, e store.LogEntry, login airlock.Login, path string) {
	if e.AgentSession != "" {
		v.Who = whoPath(e.Agent, e.AgentSession)
	}
	result := resultText(e.Result)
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
		last-- // dahinter steht noch der Eintrag
	}
	v.What[last].On = true
	t := "15 min"
	if rule.Dur == "immer" {
		t = "always"
	}
	v.Chosen = &chosenView{Time: t, Text: "You chose: " + ruleLabel(withLogin(airlock.Request{AgentID: e.Agent, Tool: e.Tool, Path: path, Session: e.AgentSession}, login), rule) + "."}
}
