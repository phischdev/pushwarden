package web

import (
	"strings"

	"github.com/phischdev/pushwarden/internal/airlock"
)

// ruleChoices: both rows as breadcrumbs from broad to narrow: Who “agent-a › project-x”, What “firetv › elevated ›
// list-build-profiles”. The page preselects the narrowest.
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
	rv := &rulesView{Who: []choiceView{{Key: "agent", Label: short(r.AgentID, nameLimit)}}}
	if r.Session != "" {
		rv.Who = append(rv.Who, sessionChoice())
	}
	for _, p := range ns {
		rv.What = append(rv.What, choiceView{Key: p, Label: short(lastPart(p), nameLimit)})
	}
	// The tool is the narrowest step: a separate “call” (same arguments) would be the same.
	rv.What = append(rv.What, choiceView{Key: "tool", Label: short(lastPart(r.Display()), nameLimit)})
	return rv
}

// sessionChoice: the last crumb of Who if the agent sends a session. The chain above names it.
func sessionChoice() choiceView {
	return choiceView{Key: "session", Label: "this session", Claimed: true}
}
