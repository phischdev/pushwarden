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
	// Tools: the names behind “2 of 3 tools”, the only case where What does not say what is meant.
	Tools []string `json:"tools,omitempty"`
	// Note: only for tools without a service (outside.go).
	Note  string     `json:"note,omitempty"`
	Clash *clashView `json:"clash,omitempty"`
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
	// A clash counts only the tools the rule itself is about.
	services, outside := p, p
	services.Outside, outside.Tools = nil, nil
	for _, agent := range slices.Sorted(slices.Values(p.Agents)) {
		for _, base := range []airlock.Decision{airlock.DecisionDeny, airlock.DecisionAllow} {
			has := map[string]bool{}
			for _, t := range p.Tools {
				// A tool without a level is forbidden until it has one; the catalog shows that under “Unsorted”.
				// Airlock's reason for it is a sentence, not a fixed value, so the level decides.
				if t.Agents[agent].Base == base && t.Level != "" {
					has[t.Original] = true
				}
			}
			for _, c := range cover(root, nil, has) {
				out = append(out, configRule(agent, base, c, rules, services))
			}
			outside.Outside = where(p.Outside, func(t airlock.PolicyTool) bool { return t.Agents[agent].Base == base })
			for _, c := range byServer(outside.Outside) {
				v := configRule(agent, base, c, rules, outside)
				v.Note = map[bool]string{true: outsideDeny, false: outsideAllow}[v.Deny]
				out = append(out, v)
			}
		}
	}
	return out
}

func configRule(agent string, base airlock.Decision, c covered, rules []airlock.Rule, p airlock.Policy) configRuleView {
	v := configRuleView{agent: agent, Deny: base == airlock.DecisionDeny, Tools: c.names, Who: []crumbView{{Label: short(agent, nameLimit), On: true, Kind: "agent"}}}
	for _, label := range c.path {
		v.What = append(v.What, crumbView{Label: label, Kind: "node"})
	}
	last := &v.What[len(v.What)-1]
	last.On, last.Kind = true, c.kind
	v.Text = v.Who[0].Label + map[bool]string{true: " may never use ", false: " may always use "}[v.Deny] + strings.Join(c.path, " › ")
	if !v.Deny {
		v.Clash = clash([]unit{{agent: agent}}, c.tools, rules, p)
	}
	return v
}

// covered: a level in words and the tools it stands for.
type covered struct {
	path  []string
	tools []airlock.Node
	names []string // only if the path counts the tools instead of naming them
	kind  string   // of the last step: node or tool, like crumbView.Kind
}

// cover describes the tools in has with as few levels as possible. If only some tools of a group match, it says
// how many and names them.
func cover(n nodeView, path []string, has map[string]bool) []covered {
	hit, total := tally(n, has)
	switch {
	case hit == 0:
		return nil
	case hit == total && len(path) == 0:
		return []covered{{path: []string{"every service"}, tools: toolsIn(n, nil), kind: "node"}}
	case hit == total:
		return []covered{{path: path, tools: toolsIn(n, nil), kind: "node"}}
	}
	var out []covered
	var tools, mine []airlock.Node
	var names []string
	for _, c := range n.Children {
		if len(c.Children) > 0 {
			out = append(out, cover(c, append(slices.Clone(path), c.Label), has)...)
			continue
		}
		tools = toolsIn(c, tools)
		if has[c.Key] {
			mine, names = toolsIn(c, mine), append(names, c.Label)
		}
	}
	switch len(mine) {
	case 0:
	case 1:
		out = append(out, covered{path: append(slices.Clone(path), names[0]), tools: mine, kind: "tool"})
	default:
		label := fmt.Sprintf("%d of %d tools", len(mine), len(tools))
		out = append(out, covered{path: append(slices.Clone(path), label), tools: mine, names: names, kind: "tool"})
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
