package web

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
)

// Who and what a rule applies to, and where a block cuts into an approval. This logic lives only here. A block
// always wins, so that is the only possible conflict.

// unit: a client or a single session of it.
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

// covers: the node applies to this tool. An approval on a level follows includes, a block does not (Airlock
// computes it the same way, airlock.Policy.Covers). For “call” (only this exact call) and “tier” the tool alone
// cannot tell; as blocks they do not count here.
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

// concerns: the rule applies to the client or one of its sessions.
func concerns(r airlock.Rule, p airlock.Policy, agent string) bool {
	return slices.ContainsFunc(unitsOf(r, p), func(u unit) bool { return u.agent == agent })
}

// pausing: the rule blocks the whole client.
func pausing(r airlock.Rule, p airlock.Policy, agent string) bool {
	return r.Deny && slices.ContainsFunc(r.What, func(n airlock.Node) bool { return n.Kind == "everything" }) && slices.Contains(unitsOf(r, p), unit{agent: agent})
}

type clashView struct {
	Kind string `json:"kind"` // part or none (no effect at all)
	Text string `json:"text"`
	// Rule: the first block behind it; empty if it is the configuration.
	Rule string `json:"rule,omitempty"`
}

// clash: what is left of an approval. Tools a client does not have do not count.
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
	// sameLogin: the block applies to exactly the login this approval allows.
	sameLogin := func(b []airlock.Node, t airlock.PolicyTool) bool {
		return onlyCalls && slices.ContainsFunc(b, func(n airlock.Node) bool {
			return n.Kind == "call" && n.Name == t.Original && n.Login != (airlock.Login{}) && slices.Contains(calls, n)
		})
	}
	// An approval for one exact call also depends on its tool.
	what = slices.Clone(what)
	for i := range what {
		if what[i].Kind == "call" {
			what[i].Kind = "tool"
		}
	}
	lost, kept, by := map[string]bool{}, false, ""
	for _, t := range slices.Concat(p.Tools, p.Outside) {
		if !hits(p, what, t, false) {
			continue
		}
		for _, u := range units {
			switch t.Agents[u.agent].Base {
			case airlock.DecisionNone, "":
				continue
			case airlock.DecisionDeny:
				// Tools without a level are forbidden for everyone, that is no ban of this client.
				if t.Service == "" || t.Level != "" {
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
					// A block for a single session takes only that session from the client.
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
		v.Text = "Partly blocked: " + inWords(p, lost)
	}
	if by == "" {
		v.Text += " (set in config)"
	}
	return v
}

// reachOf: clash for an approval from Warden. Airlock approves some tools only call by call (logins). A broader
// rule has no effect there, so it must not look as if it had.
func reachOf(g airlock.Rule, rules []airlock.Rule, p airlock.Policy) *clashView {
	units := unitsOf(g, p)
	if slices.ContainsFunc(g.What, func(n airlock.Node) bool { return n.Kind == "call" }) {
		return clash(units, g.What, rules, p)
	}
	asks, rest := map[string]bool{}, p
	broad := func(t airlock.PolicyTool) bool {
		if t.ExactOnly && hits(p, g.What, t, g.Deny) && slices.ContainsFunc(units, func(u unit) bool { return has(t, u.agent) }) {
			asks[t.Original] = true
		}
		return !t.ExactOnly
	}
	rest.Tools, rest.Outside = where(p.Tools, broad), where(p.Outside, broad)
	if len(asks) > 0 && !slices.ContainsFunc(slices.Concat(rest.Tools, rest.Outside), func(t airlock.PolicyTool) bool {
		return hits(p, g.What, t, g.Deny) && slices.ContainsFunc(units, func(u unit) bool { return has(t, u.agent) })
	}) {
		return &clashView{Kind: "none", Text: "No effect: these calls are approved one at a time"}
	}
	if c := clash(units, g.What, rules, rest); c != nil || len(asks) == 0 {
		return c
	}
	return &clashView{Kind: "part", Text: "Still asks you: " + inWords(p, asks)}
}

// listed names at most two levels; the rest is a number.
func listed(levels []covered) string {
	const show = 2
	var out []string
	for _, c := range levels[:min(show, len(levels))] {
		out = append(out, strings.Join(c.path, " › "))
	}
	s := strings.Join(out, ", ")
	if n := len(levels) - show; n > 0 {
		s += " and " + plural(n, "more", "more")
	}
	return s
}

// policyAge: the Rules tab asks every few seconds, but computing the policy costs Airlock noticeable time. It only
// changes with the configuration.
const policyAge = time.Minute

type policySource interface {
	Policy(ctx context.Context) (airlock.Policy, error)
}

type policyCache struct{ sharedCache[airlock.Policy] }

func (c *policyCache) get(ctx context.Context, src policySource, now time.Time) (airlock.Policy, error) {
	return c.sharedCache.get(ctx, "", now, func(age time.Duration) bool { return age < policyAge }, src.Policy)
}
