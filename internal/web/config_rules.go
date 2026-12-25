package web

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/phischdev/pushwarden/internal/airlock"
)

// Was die Konfiguration fest erlaubt oder verbietet, steht im Reiter „Rules“ unter „Always“, damit die App nichts
// verschweigt. Der Normalfall (fragt, oder der Client hat den Dienst nicht) ist keine Regel und kommt nicht vor.
// Das ändert sich nur mit einem Neustart von Airlock; die Seite fragt beim Öffnen, nicht im Takt.

type configRuleView struct {
	Deny  bool        `json:"deny"`
	Text  string      `json:"text"`
	Who   []crumbView `json:"who"`
	What  []crumbView `json:"what"`
	Clash *clashView  `json:"clash,omitempty"`
}

func (a *App) configRules(w http.ResponseWriter, r *http.Request) {
	src, ok := a.cfg.Airlock.(interface {
		RuleSource
		policySource
	})
	if !ok {
		writeJSON(w, http.StatusNotImplemented, apiError{"The rules are not available here.", "internal"})
		return
	}
	p, err := src.Policy(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	list, err := src.Rules(r.Context())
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
				// Nicht Eingeordnetes (ohne Ebene) ist verboten, bis es eine hat; das zeigt der Katalog unter „Unsorted“. Airlocks
				// Grund dafür ist ein Satz, kein fester Wert, darum zählt die Ebene.
				if t.Agents[agent].Base == base && t.Level != "" {
					has[t.Original] = true
				}
			}
			for _, path := range cover(root, nil, has) {
				v := configRuleView{Deny: base == airlock.DecisionDeny, Who: []crumbView{{Label: short(agent, nameLimit), On: true}}}
				for _, p := range path {
					v.What = append(v.What, crumbView{Label: p})
				}
				v.What[len(v.What)-1].On = true
				v.Text = v.Who[0].Label + map[bool]string{true: " may never use ", false: " may always use "}[v.Deny] + strings.Join(path, " › ")
				if !v.Deny {
					v.Clash = clash([]unit{{agent: agent}}, under(root, path, has), rules, p)
				}
				out = append(out, v)
			}
		}
	}
	return out
}

// tellsNone: Ein Airlock bis e2057ba-w6 meldet „deny“ auch für alles, was der Client gar nicht hat. Dann lässt sich
// ein ausdrückliches Verbot nicht erkennen, und es stünden hunderte falsche da.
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

// under: die Werkzeuge in has, die hinter einem Pfad aus cover stecken.
func under(root nodeView, path []string, has map[string]bool) []airlock.Node {
	var out []airlock.Node
	var walk func(n nodeView, rest []string)
	walk = func(n nodeView, rest []string) {
		if len(n.Children) == 0 {
			if has[n.Key] {
				out = append(out, airlock.Node{Kind: "tool", Name: n.Key})
			}
			return
		}
		found := false
		for _, c := range n.Children {
			if len(rest) > 0 && c.Label == rest[0] {
				found = true
				walk(c, rest[1:])
			}
		}
		// Am Ende des Pfads steht alles darunter oder „12 of 18 tools“.
		for _, c := range n.Children {
			if !found {
				walk(c, nil)
			}
		}
	}
	walk(root, path)
	return out
}

// cover beschreibt die Werkzeuge in has mit möglichst wenigen Ebenen. Trifft es in einer Gruppe nur einen Teil,
// steht da, wie viele.
func cover(n nodeView, path []string, has map[string]bool) [][]string {
	hit, total := tally(n, has)
	switch {
	case hit == 0:
		return nil
	case hit == total && len(path) == 0:
		return [][]string{{"everything"}}
	case hit == total:
		return [][]string{path}
	}
	var out [][]string
	var tools, mine []nodeView
	for _, c := range n.Children {
		if len(c.Children) > 0 {
			out = append(out, cover(c, append(slices.Clone(path), c.Label), has)...)
			continue
		}
		tools = append(tools, c)
		if has[c.Key] {
			mine = append(mine, c)
		}
	}
	switch len(mine) {
	case 0:
	case 1:
		out = append(out, append(slices.Clone(path), mine[0].Label))
	default:
		out = append(out, append(slices.Clone(path), fmt.Sprintf("%d of %d tools", len(mine), len(tools))))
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
