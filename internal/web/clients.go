package web

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/store"
)

// The clients: who works through Warden, what they have, and which rules affect them. Read-only. Airlock's
// configuration says which clients exist and which group they belong to; nothing is guessed, not even from the
// name.

type ClientsSource interface {
	Rules(ctx context.Context) ([]airlock.Rule, error)
	Policy(ctx context.Context) (airlock.Policy, error)
	LastCall(ctx context.Context, agent string) (time.Time, error)
}

// clientNode: a group or a client.
type clientNode struct {
	Key   string `json:"key"`   // “g:agent-a” or “a:agent-a-inbox”
	Label string `json:"label"` // in the tree, without the group name in front
	Name  string `json:"name"`  // complete and unique
	// Children: only for groups. A group with one member is still a group; new members join by themselves.
	Children []clientNode `json:"children,omitempty"`
	// Detail: only for clients.
	Detail *clientDetail `json:"detail,omitempty"`
}

type clientDetail struct {
	Services []serviceView `json:"services"`
	// Outside: what the client reaches without a service.
	Outside []outsideView `json:"outside"`
	Rules   []ruleView    `json:"rules"`
	// Fixed: what the configuration always allows or forbids this client.
	Fixed []configRuleView `json:"fixed"`
	// Active: start of the last call; missing if the audit log has none.
	Active *time.Time `json:"active,omitempty"`
	// Paused: a block on everything. Rule is set only if the block applies to this client alone and can be lifted
	// here.
	Paused *pausedView `json:"paused,omitempty"`
}

type pausedView struct {
	Rule string `json:"rule,omitempty"`
	Text string `json:"text"`
}

type serviceView struct {
	Label string `json:"label"`
	Has   int    `json:"has"`
	Of    int    `json:"of"`
	// Groups: only those the client has something from.
	Groups []serviceView `json:"groups,omitempty"`
}

func (a *App) clients(w http.ResponseWriter, r *http.Request) {
	p, list, err := a.policyAndRules(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	decisions, names, err := a.history(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	nodes := clientTree(p)
	active, err := lastCalls(r.Context(), a.cfg.Airlock, nodes)
	if err != nil {
		a.fail(w, err)
		return
	}
	root, fixed := policyTree(p, nil), buildConfigRules(p, list)
	fill(nodes, func(agent string) *clientDetail {
		d := &clientDetail{Services: servicesOf(root, p, agent), Outside: outsideOf(p, agent), Rules: rulesFor(agent, p, list, decisions, names),
			Fixed: slices.DeleteFunc(slices.Clone(fixed), func(c configRuleView) bool { return c.agent != agent })}
		d.Paused = pausedBy(list, p, agent)
		if at := active[agent]; !at.IsZero() {
			d.Active = &at
		}
		return d
	})
	writeJSON(w, http.StatusOK, nodes)
}

const clientKey, groupKey = "a:", "g:"

// clientTree: groups, and clients without a group, by name. A client without a single tool it may call is left out. A
// client in several groups is listed under the first.
func clientTree(p airlock.Policy) []clientNode {
	groups := map[string][]string{}
	for _, agent := range slices.Sorted(slices.Values(p.Agents)) {
		if slices.ContainsFunc(slices.Concat(p.Tools, p.Outside), func(t airlock.PolicyTool) bool { return has(t, agent) }) {
			g := groupsOf(p, agent)
			name := ""
			if len(g) > 0 {
				name = g[0]
			}
			groups[name] = append(groups[name], agent)
		}
	}
	out := []clientNode{}
	for group, agents := range groups {
		var members []clientNode
		for _, agent := range agents {
			label := agent
			if group != "" {
				label = strings.TrimPrefix(agent, group+"-")
			}
			members = append(members, clientNode{Key: clientKey + agent, Label: short(label, nameLimit), Name: short(agent, nameLimit)})
		}
		if group == "" {
			out = append(out, members...)
			continue
		}
		out = append(out, clientNode{Key: groupKey + group, Label: short(group, nameLimit), Name: short(group, nameLimit) + " (all clients)", Children: members})
	}
	slices.SortFunc(out, func(a, b clientNode) int { return strings.Compare(a.Label, b.Label) })
	return out
}

func groupsOf(p airlock.Policy, agent string) []string {
	var out []string
	for group, members := range p.Groups {
		if slices.Contains(members, agent) {
			out = append(out, group)
		}
	}
	slices.Sort(out)
	return out
}

// has: the client sees the tool, whether it has to ask or not.
func has(t airlock.PolicyTool, agent string) bool {
	base := t.Agents[agent].Base
	return base == airlock.DecisionAsk || base == airlock.DecisionAllow
}

func fill(nodes []clientNode, detail func(agent string) *clientDetail) {
	for i := range nodes {
		if agent, ok := strings.CutPrefix(nodes[i].Key, clientKey); ok {
			nodes[i].Detail = detail(agent)
		}
		fill(nodes[i].Children, detail)
	}
}

func servicesOf(root nodeView, p airlock.Policy, agent string) []serviceView {
	mine := map[string]bool{}
	for _, t := range p.Tools {
		if has(t, agent) {
			mine[t.Original] = true
		}
	}
	var walk func([]nodeView) []serviceView
	walk = func(nodes []nodeView) []serviceView {
		out := []serviceView{}
		for _, n := range nodes {
			if len(n.Children) == 0 {
				continue
			}
			if hit, total := tally(n, mine); hit > 0 {
				out = append(out, serviceView{Label: n.Label, Has: hit, Of: total, Groups: walk(n.Children)})
			}
		}
		return out
	}
	return walk(root.Children)
}

// rulesFor: the rules from Warden that affect this client, in the order of the Rules tab.
func rulesFor(agent string, p airlock.Policy, list []airlock.Rule, decisions []store.LogEntry, names map[string]string) []ruleView {
	mine := slices.DeleteFunc(slices.Clone(list), func(g airlock.Rule) bool { return !concerns(g, p, agent) })
	return viewRules(mine, list, decisions, names, &p)
}

// pausedBy prefers the block that applies to this client alone.
func pausedBy(list []airlock.Rule, p airlock.Policy, agent string) *pausedView {
	var out *pausedView
	for _, g := range list {
		if !pausing(g, p, agent) {
			continue
		}
		if len(g.Who) == 1 && g.Who[0].Kind == "agent" && len(g.What) == 1 {
			return &pausedView{Rule: g.ID, Text: anyText(g)}
		}
		out = &pausedView{Text: anyText(g)}
	}
	return out
}

// lastCalls asks only for the newest row of each client. An index answers that without reading the log.
func lastCalls(ctx context.Context, src ClientsSource, nodes []clientNode) (map[string]time.Time, error) {
	const atOnce = 4
	var (
		mu    sync.Mutex
		wg    sync.WaitGroup
		out   = map[string]time.Time{}
		first error
		slots = make(chan struct{}, atOnce)
	)
	fill(nodes, func(agent string) *clientDetail {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			at, err := src.LastCall(ctx, agent)
			mu.Lock()
			defer mu.Unlock()
			if err != nil && first == nil {
				first = err
			}
			out[agent] = at
		})
		return nil
	})
	wg.Wait()
	return out, first
}
