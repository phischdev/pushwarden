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

// Die Clients: wer über Warden arbeitet, was er hat und welche Regeln ihn betreffen. Nur lesend. Welche es gibt und
// zu welcher Gruppe sie gehören, steht in Airlocks Konfiguration; geraten wird hier nichts, auch nicht am Namen.

// ClientsSource: airlock.Client erfüllt es.
type ClientsSource interface {
	Rules(ctx context.Context) ([]airlock.Rule, error)
	Policy(ctx context.Context) (airlock.Policy, error)
	LastCall(ctx context.Context, agent string) (time.Time, error)
}

// clientNode: eine Gruppe oder ein Client. Derselbe Baum dient der Ansicht und später der Auswahl bei „Who“.
type clientNode struct {
	Key   string `json:"key"`   // „g:agent-a“ oder „a:agent-a-inbox“
	Label string `json:"label"` // im Baum, ohne den Gruppennamen davor
	Name  string `json:"name"`  // vollständig und eindeutig
	// Children: nur bei Gruppen. Auch eine Gruppe mit einem Mitglied bleibt eine, Neue kommen von selbst dazu.
	Children []clientNode `json:"children,omitempty"`
	// Detail: nur bei Clients und nur in der Ansicht.
	Detail *clientDetail `json:"detail,omitempty"`
}

type clientDetail struct {
	Services []serviceView `json:"services"`
	Rules    []ruleView    `json:"rules"`
	// Fixed: was die Konfiguration diesem Client fest erlaubt oder verbietet.
	Fixed []configRuleView `json:"fixed"`
	// Active: Beginn des letzten Aufrufs; fehlt, wenn im Audit-Log keiner steht.
	Active *time.Time `json:"active,omitempty"`
	// Paused: eine Sperre auf alles. Rule nur, wenn sie allein diesem Client gilt und sich hier aufheben lässt.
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
	// Groups: nur die, aus denen der Client etwas hat.
	Groups []serviceView `json:"groups,omitempty"`
}

func (a *App) clients(w http.ResponseWriter, r *http.Request) {
	src, ok := a.cfg.Airlock.(ClientsSource)
	if !ok {
		writeJSON(w, http.StatusNotImplemented, apiError{"The clients are not available here.", "internal"})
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
	decisions, err := a.cfg.Store.Log(r.Context(), decisionRows)
	if err != nil {
		a.fail(w, err)
		return
	}
	names, err := a.sessionNames(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	nodes := clientTree(p)
	active, err := lastCalls(r.Context(), src, nodes)
	if err != nil {
		a.fail(w, err)
		return
	}
	root, fixed := policyTree(p, nil), buildConfigRules(p, list)
	fill(nodes, func(agent string) *clientDetail {
		d := &clientDetail{Services: servicesOf(root, p, agent), Rules: rulesFor(agent, p, list, decisions, names),
			Fixed: slices.DeleteFunc(slices.Clone(fixed), func(c configRuleView) bool { return c.Who[0].Label != short(agent, nameLimit) })}
		d.Paused = pausedBy(list, p, agent)
		if at := active[agent]; !at.IsZero() {
			d.Active = &at
		}
		return d
	})
	writeJSON(w, http.StatusOK, nodes)
}

const clientKey, groupKey = "a:", "g:"

// clientTree: Gruppen und Clients ohne Gruppe, nach Namen. Wer kein einziges einsortiertes Werkzeug hat, etwa der
// Testagent, kommt nicht vor. Ein Client in mehreren Gruppen steht bei der ersten.
func clientTree(p airlock.Policy) []clientNode {
	groups := map[string][]string{}
	for _, agent := range slices.Sorted(slices.Values(p.Agents)) {
		if slices.ContainsFunc(p.Tools, func(t airlock.PolicyTool) bool { return has(t, agent) }) {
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

// has: Der Client sieht das Werkzeug, ob er nun fragen muss oder nicht.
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

// rulesFor: die Regeln aus Warden, die diesen Client betreffen, in der Reihenfolge des Reiters „Active“.
func rulesFor(agent string, p airlock.Policy, list []airlock.Rule, decisions []store.LogEntry, names map[string]string) []ruleView {
	mine := slices.DeleteFunc(slices.Clone(list), func(g airlock.Rule) bool { return !concerns(g, p, agent) })
	return viewRules(mine, list, decisions, names, &p)
}

// pausedBy zieht die Sperre vor, die nur diesem Client gilt.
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

// lastCalls fragt je Client nur nach der neuesten Zeile. Das geht über einen Index, das Log liest dafür niemand.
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
