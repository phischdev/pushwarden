package web

import (
	"fmt"
	"strings"

	"github.com/phischdev/pushwarden/internal/airlock"
)

// Worte für Regeln über Listen von Knoten. Freigaben an einer Anfrage beschreiben view.go und rules.go.

func whoName(n airlock.Node) string {
	switch n.Kind {
	case "everyone":
		return "everyone"
	case "group":
		return groupLabel(n.Name)
	case "session":
		return "one session of " + short(n.Name, nameLimit)
	}
	return short(n.Name, nameLimit)
}

func whatName(n airlock.Node, deny bool) string {
	every := "everything"
	if deny {
		every = "anything"
	}
	switch n.Kind {
	case "everything":
		return every
	case "node", "profile", "provider":
		return every + " under " + short(pathText(n.Name), nameLimit)
	case "call":
		return "exactly one call of " + short(pathText(n.Display()), nameLimit)
	}
	return short(pathText(n.Display()), nameLimit)
}

// includedText: „ (including read and write)“, wenn eine Freigabe auf einem Knoten über includes mehr einschließt.
func includedText(g airlock.Rule) string {
	if g.Deny {
		return ""
	}
	var inc []string
	for _, n := range g.What {
		inc = append(inc, g.Includes[n.Name]...)
	}
	if t := includesText(inc); t != "" {
		return " (including " + t + ")"
	}
	return ""
}

func named(nodes []airlock.Node, name func(airlock.Node) string) string {
	const show = 3
	var out []string
	for _, n := range nodes[:min(show, len(nodes))] {
		out = append(out, name(n))
	}
	switch n := len(nodes) - show; {
	case n > 0:
		return strings.Join(out, ", ") + fmt.Sprintf(" and %d more", n)
	case len(out) > 1:
		return strings.Join(out[:len(out)-1], ", ") + " and " + out[len(out)-1]
	}
	return strings.Join(out, "")
}

func anyText(g airlock.Rule) string {
	verb := map[[2]bool]string{{false, false}: " may use ", {false, true}: " may always use ", {true, false}: " may not use ", {true, true}: " may never use "}[[2]bool{g.Deny, groupOf(g) != groupTime}]
	if l := ruleLogin(g); l != (airlock.Login{}) {
		return named(g.Who, whoName) + strings.Replace(verb, " use ", " sign in to ", 1) + loginName(l)
	}
	return named(g.Who, whoName) + verb + named(g.What, func(n airlock.Node) string { return whatName(n, g.Deny) }) + includedText(g)
}

func whoCrumbs(nodes []airlock.Node) []crumbView {
	if len(nodes) == 1 && nodes[0].Kind == "session" {
		return []crumbView{{Label: short(nodes[0].Name, nameLimit)}, {Label: "one session", On: true, Claimed: true}}
	}
	return []crumbView{{Label: named(nodes, whoName), On: true}}
}

func whatCrumbs(nodes []airlock.Node) []crumbView {
	if len(nodes) != 1 {
		return []crumbView{{Label: named(nodes, func(n airlock.Node) string { return short(pathText(n.Display()), nameLimit) }), On: true}}
	}
	if nodes[0].Kind == "everything" {
		return []crumbView{{Label: "everything", On: true}}
	}
	out := whatPath(nodes[0].Display())
	if l := nodes[0].Login; l != (airlock.Login{}) {
		out = loginPath(nodes[0].Name, l)
	}
	if nodes[0].Kind == "node" || nodes[0].Kind == "profile" {
		out = append(out, crumbView{Label: "everything"})
	}
	out[len(out)-1].On = true
	return out
}

// ruleAgent und ruleTool: kurz fürs Protokoll.
func ruleAgent(g airlock.Rule) string {
	if g.AgentID != "" {
		return g.AgentID
	}
	return named(g.Who, whoName)
}

func ruleTool(g airlock.Rule) string {
	if g.Kind == airlock.KindAny {
		return named(g.What, func(n airlock.Node) string {
			if n.Kind == "everything" {
				return n.Kind
			}
			return n.Display()
		})
	}
	return g.Display()
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
