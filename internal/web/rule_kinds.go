package web

import (
	"slices"

	"github.com/phischdev/pushwarden/internal/airlock"
)

// setKinds says what every step of a rule is, so that the Rules tab shows the same icons as the request card.
func setKinds(v *ruleView, g airlock.Rule) {
	for i := range v.Who {
		switch {
		case v.Who[i].Claimed:
			v.Who[i].Kind = "session"
		case len(v.Who) > 1 || len(g.Who) == 1 && g.Who[0].Kind == "agent":
			v.Who[i].Kind = "agent"
		default:
			v.Who[i].Kind = "everyone" // a group or several clients too
		}
	}
	for i := range v.What {
		v.What[i].Kind = "node"
	}
	last := len(v.What) - 1
	switch {
	case last < 0:
	case ruleLogin(g) != (airlock.Login{}):
		v.What[last].Kind = "call"
		if last > 0 {
			v.What[last-1].Kind = "tool"
		}
	case len(g.What) > 0 && !slices.ContainsFunc(g.What, func(n airlock.Node) bool { return n.Kind != "tool" && n.Kind != "call" }):
		v.What[last].Kind = "tool"
	case last > 0:
		v.What[last].Kind = "" // “everything” stands for the group before it
	}
}
