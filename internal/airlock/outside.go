package airlock

import (
	"cmp"
	"slices"
	"strings"
)

// Tools a client reaches without a service, because its own entry in airlock.yaml names them. The tree does not
// know them, only Airlock's flat list does. That list has the tools the servers offer right now: while a server is
// offline, its tools are missing.

type wireFlatTool struct {
	Name      string          `json:"name"`
	AliasOf   string          `json:"alias_of"`
	Available bool            `json:"available"`
	ExactOnly bool            `json:"exactOnly"`
	Agents    map[string]Base `json:"agents"`
}

// askingTools: Airlock opens these two by itself for every client that has to ask. They only submit a request and
// wait for the answer, so they are no rule.
var askingTools = []string{"airlock/request_approval", "airlock/await_approval"}

// outside picks from the flat list what the tree does not say. The list repeats every tool of a service, also as an
// alias, so each client counts on its own.
func outside(flat []wireFlatTool, tree []PolicyTool) []PolicyTool {
	type key struct{ tool, agent string }
	inTree, listed := map[key]Decision{}, map[key]Decision{}
	for _, t := range tree {
		for agent, b := range t.Agents {
			if b.Base != DecisionNone {
				inTree[key{t.Original, agent}] = b.Base
			}
		}
	}
	for _, t := range flat {
		for agent, b := range t.Agents {
			listed[key{t.Name, agent}] = b.Base
		}
	}
	var out []PolicyTool
	for _, t := range flat {
		pt := PolicyTool{Original: cmp.Or(t.AliasOf, t.Name), Name: t.Name, Available: t.Available, ExactOnly: t.ExactOnly, Agents: map[string]Base{}}
		for agent, b := range t.Agents {
			at := key{pt.Original, agent}
			switch {
			case b.Base == DecisionNone || b.Base == "":
				continue
			case b.Base == DecisionAllow && slices.Contains(askingTools, pt.Original):
				continue
			case t.AliasOf == "" && inTree[at] != "":
				continue
			// An alias is worth a line only where it does something else than its tool.
			case t.AliasOf != "" && b.Base == cmp.Or(inTree[at], listed[at]):
				continue
			}
			pt.Agents[agent] = b
		}
		if len(pt.Agents) == 0 {
			continue
		}
		provider, leaf, _ := strings.Cut(pt.Original, "/")
		if t.AliasOf != "" {
			leaf = t.Name
		}
		pt.Path = provider + ":" + leaf
		out = append(out, pt)
	}
	slices.SortFunc(out, func(a, b PolicyTool) int { return strings.Compare(a.Path, b.Path) })
	return out
}
