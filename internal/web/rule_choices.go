package web

import (
	"strings"

	"github.com/phischdev/pushwarden/internal/airlock"
)

// ruleChoices: both rows as breadcrumbs from broad to narrow: Who “everyone › agent-a › project-x”, What “firetv ›
// elevated › install-apk › args”. The page preselects the narrowest.
func ruleChoices(r airlock.Request) *rulesView {
	// Nodes of the tool tree, broad first; "
	// " separates the axes in a rule level.
	var ns []string
	for _, n := range r.Nodes {
		if !strings.Contains(n, "|") {
			ns = append(ns, ruleNode+n)
		}
	}
	if r.OneByOne() {
		return exactChoices(r, ns)
	}
	rv := &rulesView{Who: []choiceView{{Key: "everyone", Label: "everyone"}, {Key: "agent", Label: short(r.AgentID, nameLimit)}}}
	if r.Session != "" {
		rv.Who = append(rv.Who, sessionChoice())
	}
	for _, p := range ns {
		rv.What = append(rv.What, choiceView{Key: p, Label: short(lastPart(p), nameLimit)})
	}
	rv.What = append(rv.What, choiceView{Key: "tool", Label: short(lastPart(r.Display()), nameLimit)})
	// The narrowest step: only with exactly these arguments. Without arguments it would say the same as the tool.
	if len(splitArgs(r.Args)) > 0 {
		rv.What = append(rv.What, choiceView{Key: "call", Label: "args"})
	}
	return rv
}

// sessionChoice: the last crumb of Who if the agent sends a session. The chain above names it.
func sessionChoice() choiceView {
	return choiceView{Key: "session", Label: "this session", Claimed: true}
}
