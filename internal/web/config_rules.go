package web

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/phischdev/pushwarden/internal/airlock"
)

// What the configuration always allows or forbids is listed in the Rules tab, so the app hides nothing. The normal
// case (Warden asks, or the client does not have the service) is no rule and is left out. This only changes when
// Airlock restarts, so the page asks when it opens, not regularly.

type configRuleView struct {
	agent string
	Deny  bool        `json:"deny"`
	Text  string      `json:"text"`
	Who   []crumbView `json:"who"`
	What  []crumbView `json:"what"`
	Clash *clashView  `json:"clash,omitempty"`
}

func (a *App) configRules(w http.ResponseWriter, r *http.Request) {
	p, list, err := a.policyAndRules(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, buildConfigRules(p, list))
}

func buildConfigRules(p airlock.Policy, rules []airlock.Rule) []configRuleView {
	out := []configRuleView{}
	root := policyTree(p, nil)
	bases := []airlock.Decision{airlock.DecisionDeny, airlock.DecisionAllow}
	if !tellsNone(p) {
		bases = bases[1:]
	}
	for _, agent := range slices.Sorted(slices.Values(p.Agents)) {
		for _, base := range bases {
			has := map[string]bool{}
			for _, t := range p.Tools {
				// A tool without a level is forbidden until it has one; the catalog shows that under “Unsorted”.
				// Airlock's reason for it is a sentence, not a fixed value, so the level decides.
				if t.Agents[agent].Base == base && t.Level != "" {
					has[t.Original] = true
				}
			}
			for _, c := range cover(root, nil, has) {
				v := configRuleView{agent: agent, Deny: base == airlock.DecisionDeny, Who: []crumbView{{Label: short(agent, nameLimit), On: true}}}
				for _, label := range c.path {
					v.What = append(v.What, crumbView{Label: label})
				}
				v.What[len(v.What)-1].On = true
				v.Text = v.Who[0].Label + map[bool]string{true: " may never use ", false: " may always use "}[v.Deny] + strings.Join(c.path, " › ")
				if !v.Deny {
					v.Clash = clash([]unit{{agent: agent}}, c.tools, rules, p)
				}
				out = append(out, v)
			}
		}
	}
	return out
}

// tellsNone: older Airlock versions also report “deny” for everything a client does not have at all. An explicit
// ban cannot be recognised then, and hundreds of false ones would be listed.
func tellsNone(p airlock.Policy) bool {
	return slices.ContainsFunc(p.Tools, func(t airlock.PolicyTool) bool {
		for _, a := range t.Agents {
			if a.Base == airlock.DecisionNone {
				return true
			}
		}
		return false
	})
}

// covered: a level in words and the tools it stands for.
type covered struct {
	path  []string
	tools []airlock.Node
}

// cover describes the tools in has with as few levels as possible. If only some tools of a group match, it says
// how many.
func cover(n nodeView, path []string, has map[string]bool) []covered {
	hit, total := tally(n, has)
	switch {
	case hit == 0:
		return nil
	case hit == total && len(path) == 0:
		return []covered{{[]string{"everything"}, toolsIn(n, nil)}}
	case hit == total:
		return []covered{{path, toolsIn(n, nil)}}
	}
	var out []covered
	var tools, mine []airlock.Node
	label := ""
	for _, c := range n.Children {
		if len(c.Children) > 0 {
			out = append(out, cover(c, append(slices.Clone(path), c.Label), has)...)
			continue
		}
		tools = toolsIn(c, tools)
		if has[c.Key] {
			mine, label = toolsIn(c, mine), c.Label
		}
	}
	if len(mine) > 1 {
		label = fmt.Sprintf("%d of %d tools", len(mine), len(tools))
	}
	if len(mine) > 0 {
		out = append(out, covered{append(slices.Clone(path), label), mine})
	}
	return out
}

func toolsIn(n nodeView, out []airlock.Node) []airlock.Node {
	if len(n.Children) == 0 {
		return append(out, airlock.Node{Kind: "tool", Name: n.Key})
	}
	for _, c := range n.Children {
		out = toolsIn(c, out)
	}
	return out
}

func tally(n nodeView, has map[string]bool) (hit, total int) {
	if len(n.Children) == 0 {
		if has[n.Key] {
			hit = 1
		}
		return hit, 1
	}
	for _, c := range n.Children {
		h, t := tally(c, has)
		hit, total = hit+h, total+t
	}
	return hit, total
}
