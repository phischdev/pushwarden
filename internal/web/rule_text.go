package web

import (
	"strings"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
)

// ruleNode marks a node in a rule level (decide).
const ruleNode = "node:"

// includesText: what an approval on the node also covers through includes, in words (“read and write”).
func includesText(inc []string) string {
	var names []string
	for _, n := range inc {
		names = append(names, short(lastPart(n), nameLimit))
	}
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// ruleLabel says in one sentence what the rule does, e.g. “agent-a may use everything under firetv › elevated for
// 15 min”.
func ruleLabel(r airlock.Request, rule decide.Rule) string {
	s := ruleSentence(r, rule)
	if rule.Dur != "always" {
		s = strings.TrimSuffix(s, limitedTime) + " for 15 min"
	}
	return s
}

// limitedTime: how long an existing rule still holds is shown next to it, so the sentence names no duration.
const limitedTime = " for a limited time"

func ruleSentence(r airlock.Request, rule decide.Rule) string {
	tool := short(pathText(r.Display()), nameLimit)
	what := map[string]string{"call": "exactly this call of " + tool, "tool": tool}[rule.What]
	if what == "" {
		node := strings.TrimPrefix(rule.What, ruleNode)
		what = "everything under "
		if rule.Dir == "deny" {
			what = "anything under "
		}
		what += short(pathText(node), nameLimit)
		// An approval follows includes, a block does not.
		if inc := includesText(r.Includes[node]); inc != "" && rule.Dir == "allow" {
			what += " (including " + inc + ")"
		}
	}
	who := short(r.AgentID, nameLimit)
	if rule.Who == "session" {
		who += " (only in session " + short(sessionName(r), nameLimit) + ")"
	}
	if many, ok := manyName(rule.Who); ok {
		who = many
	}
	use := " use "
	if l, ok := loginOf(r); ok && rule.What == "call" {
		use, what = " sign in to ", loginName(l)
	}
	switch {
	case rule.Dir == "allow" && rule.Dur == "always":
		return who + " may always" + use + what
	case rule.Dir == "allow":
		return who + " may" + use + what + limitedTime
	case rule.Dur == "always":
		return who + " may never" + use + what
	}
	return who + " may not" + use + what + limitedTime
}
