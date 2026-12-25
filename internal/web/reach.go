package web

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
)

// Wen und was eine Regel trifft, und wo eine Sperre eine Freigabe schneidet. Das steht nur hier. Eine Sperre gewinnt
// immer, darum ist das der einzige mögliche Konflikt.

// unit: ein Client oder eine einzelne Sitzung davon.
type unit struct{ agent, session string }

func unitsOf(r airlock.Rule, p airlock.Policy) []unit {
	var out []unit
	add := func(u unit) {
		if !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	for _, n := range r.Who {
		switch n.Kind {
		case "everyone":
			for _, a := range p.Agents {
				add(unit{agent: a})
			}
		case "group":
			for _, a := range p.Groups[n.Name] {
				add(unit{agent: a})
			}
		case "agent", "session":
			add(unit{n.Name, n.Session})
		}
	}
	return out
}

// covers: Der Knoten trifft dieses Werkzeug. Eine Freigabe auf einer Ebene folgt includes, eine Sperre nicht (Airlock
// rechnet genauso, airlock.Policy.Covers). Für „call“ (nur genau dieser Aufruf) und „tier“ lässt sich das nicht am
// Werkzeug ablesen; als Sperre zählen sie hier nicht.
func covers(p airlock.Policy, n airlock.Node, t airlock.PolicyTool, deny bool) bool {
	switch n.Kind {
	case "everything":
		return true
	case "node":
		return p.Covers(n.Name, t, deny)
	case "tool":
		return n.Name == t.Original
	case "provider":
		return strings.HasPrefix(t.Original, n.Name+"/")
	}
	return false
}

func hits(p airlock.Policy, what []airlock.Node, t airlock.PolicyTool, deny bool) bool {
	return slices.ContainsFunc(what, func(n airlock.Node) bool { return covers(p, n, t, deny) })
}

// concerns: Die Regel gilt für den Client oder eine seiner Sitzungen.
func concerns(r airlock.Rule, p airlock.Policy, agent string) bool {
	return slices.ContainsFunc(unitsOf(r, p), func(u unit) bool { return u.agent == agent })
}

// pausing: Die Regel sperrt den ganzen Client.
func pausing(r airlock.Rule, p airlock.Policy, agent string) bool {
	return r.Deny && slices.ContainsFunc(r.What, func(n airlock.Node) bool { return n.Kind == "everything" }) && slices.Contains(unitsOf(r, p), unit{agent: agent})
}

type clashView struct {
	Kind string `json:"kind"` // part oder none (gar keine Wirkung)
	Text string `json:"text"`
	// Rule: die erste Sperre, die dahintersteckt; leer, wenn es die Konfiguration ist.
	Rule string `json:"rule,omitempty"`
}

// clash: was von einer Freigabe übrig bleibt. Werkzeuge, die ein Client gar nicht hat, zählen nicht mit.
func clash(units []unit, what []airlock.Node, rules []airlock.Rule, p airlock.Policy) *clashView {
	type block struct {
		airlock.Rule
		units []unit
	}
	var blocks []block
	for _, r := range rules {
		if r.Deny {
			blocks = append(blocks, block{r, unitsOf(r, p)})
		}
	}
	calls := what
	onlyCalls := !slices.ContainsFunc(what, func(n airlock.Node) bool { return n.Kind != "call" })
	// sameLogin: Die Sperre gilt genau dem Login, den diese Freigabe erlaubt.
	sameLogin := func(b []airlock.Node, t airlock.PolicyTool) bool {
		return onlyCalls && slices.ContainsFunc(b, func(n airlock.Node) bool {
			return n.Kind == "call" && n.Name == t.Original && n.Login != (airlock.Login{}) && slices.Contains(calls, n)
		})
	}
	// Auch eine Freigabe für genau einen Aufruf hängt an ihrem Werkzeug.
	what = slices.Clone(what)
	for i := range what {
		if what[i].Kind == "call" {
			what[i].Kind = "tool"
		}
	}
	lost, kept, by := map[string]bool{}, false, ""
	for _, t := range p.Tools {
		if !hits(p, what, t, false) {
			continue
		}
		for _, u := range units {
			switch t.Agents[u.agent].Base {
			case airlock.DecisionNone, "":
				continue
			case airlock.DecisionDeny:
				if tellsNone(p) {
					lost[t.Original] = true
				}
				continue
			}
			whole := false
			for _, b := range blocks {
				if !hits(p, b.What, t, true) && !sameLogin(b.What, t) {
					continue
				}
				for _, x := range b.units {
					if x.agent != u.agent || u.session != "" && x.session != "" && x.session != u.session {
						continue
					}
					lost[t.Original] = true
					if by == "" {
						by = b.ID
					}
					// Eine Sperre für eine einzelne Sitzung nimmt dem Client nur diese.
					whole = whole || x.session == "" || x.session == u.session
				}
			}
			kept = kept || !whole
		}
	}
	if len(lost) == 0 {
		return nil
	}
	v := &clashView{Kind: "part", Rule: by}
	if !kept {
		v.Kind, v.Text = "none", "No effect: completely blocked"
	} else {
		v.Text = "Partly blocked: " + listed(cover(policyTree(p, nil), nil, lost))
	}
	if by == "" {
		v.Text += " (set in config)"
	}
	return v
}

// reachOf: clash für eine Freigabe aus Warden. Manche Werkzeuge gibt Airlock nur Aufruf für Aufruf frei (Logins). Eine
// breitere Regel wirkt dort nicht, also darf sie auch nicht so aussehen.
func reachOf(g airlock.Rule, rules []airlock.Rule, p airlock.Policy) *clashView {
	units := unitsOf(g, p)
	if slices.ContainsFunc(g.What, func(n airlock.Node) bool { return n.Kind == "call" }) {
		return clash(units, g.What, rules, p)
	}
	asks, rest := map[string]bool{}, p
	rest.Tools = slices.DeleteFunc(slices.Clone(p.Tools), func(t airlock.PolicyTool) bool {
		if t.ExactOnly && hits(p, g.What, t, g.Deny) && slices.ContainsFunc(units, func(u unit) bool { return has(t, u.agent) }) {
			asks[t.Original] = true
		}
		return t.ExactOnly
	})
	if len(asks) > 0 && !slices.ContainsFunc(rest.Tools, func(t airlock.PolicyTool) bool {
		return hits(p, g.What, t, g.Deny) && slices.ContainsFunc(units, func(u unit) bool { return has(t, u.agent) })
	}) {
		return &clashView{Kind: "none", Text: "No effect: these calls are approved one at a time"}
	}
	if c := clash(units, g.What, rules, rest); c != nil || len(asks) == 0 {
		return c
	}
	return &clashView{Kind: "part", Text: "Still asks you: " + listed(cover(policyTree(p, nil), nil, asks))}
}

// listed nennt höchstens zwei Ebenen, der Rest ist eine Zahl.
func listed(paths [][]string) string {
	const show = 2
	var out []string
	for _, path := range paths[:min(show, len(paths))] {
		out = append(out, strings.Join(path, " › "))
	}
	s := strings.Join(out, ", ")
	if n := len(paths) - show; n > 0 {
		s += " and " + plural(n, "more", "more")
	}
	return s
}

// policyCache: „Active“ fragt alle paar Sekunden, Airlock rechnet an der Policy aber spürbar. Sie ändert sich nur mit
// der Konfiguration.
type policyCache struct {
	mu sync.Mutex
	at time.Time
	p  airlock.Policy
}

const policyAge = time.Minute

type policySource interface {
	Policy(ctx context.Context) (airlock.Policy, error)
}

func (c *policyCache) get(ctx context.Context, src policySource, now time.Time) (airlock.Policy, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.at.IsZero() && now.Sub(c.at) < policyAge {
		return c.p, nil
	}
	p, err := src.Policy(ctx)
	if err == nil {
		c.p, c.at = p, now
	}
	return p, err
}
