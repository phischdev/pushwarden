package web

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
)

// The catalog in the Rules tab, read-only: a plain directory of all tools as a tree. What applies to whom is shown
// next to it (rules.go, config_rules.go). Airlock is the only source.

type CatalogSource interface {
	Tools(ctx context.Context) ([]airlock.Tool, error)
	Health(ctx context.Context) (airlock.Health, error)
	Policy(ctx context.Context) (airlock.Policy, error)
}

const descriptionLimit = 240

// nodeView: a level or a tool.
type nodeView struct {
	Key   string `json:"key"` // node “firetv:elevated” or the raw name of the tool
	Label string `json:"label"`
	// Count: number of tools below; 0 for a tool.
	Count       int    `json:"count,omitempty"`
	Description string `json:"description,omitempty"`
	Original    string `json:"original,omitempty"`
	// Name: how the agent sees the tool, “firetv_elevated_install-apk”.
	Name string `json:"name,omitempty"`
	// Unsorted: the level “Unsorted”. Airlock forbids these tools until they are sorted.
	Unsorted bool       `json:"unsorted,omitempty"`
	Missing  bool       `json:"missing,omitempty"` // configured, but not offered right now
	Children []nodeView `json:"children,omitempty"`
}

type unsortedView struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	// Callable: some client reaches it by name.
	Callable bool `json:"callable,omitempty"`
}

type connectionView struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

type catalogView struct {
	Nodes []nodeView `json:"nodes"`
	// Unsorted: tools that belong to no service. A client reaches one only if its own entry names it. A tool in a service but in no level is in
	// the tree, under “Unsorted” of that service.
	Unsorted    []unsortedView   `json:"unsorted"`
	Connections []connectionView `json:"connections"`
}

// toolCache keeps Airlock's tool list (a good 700 KB) until its fingerprint changes: raw name -> description.
type toolCache struct{ sharedCache[map[string]string] }

func (c *toolCache) get(ctx context.Context, src CatalogSource, fingerprint string) (map[string]string, error) {
	known := func(time.Duration) bool { return fingerprint != "" }
	return c.sharedCache.get(ctx, fingerprint, time.Now(), known, func(ctx context.Context) (map[string]string, error) {
		list, err := src.Tools(ctx)
		if err != nil {
			return nil, err
		}
		tools := make(map[string]string, len(list))
		for _, t := range list {
			tools[t.Name] = summary(t.Description)
		}
		return tools, nil
	})
}

// summary: the first paragraph. Descriptions come from other servers and are only passed on with hidden characters
// made visible.
func summary(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n\n")
	return short(strings.Join(strings.Fields(s), " "), descriptionLimit)
}

func (a *App) catalog(w http.ResponseWriter, r *http.Request) {
	src := a.cfg.Airlock
	health, err := src.Health(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	tools, err := a.tools.get(r.Context(), src, health.Fingerprint)
	if err != nil {
		a.fail(w, err)
		return
	}
	p, err := src.Policy(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, buildCatalog(p, tools, health))
}

func buildCatalog(p airlock.Policy, tools map[string]string, health airlock.Health) catalogView {
	v := catalogView{Unsorted: []unsortedView{}, Connections: []connectionView{}}
	sorted, callable, providers := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, t := range p.Tools {
		sorted[t.Original] = true
		providers[providerOf(t.Original)] = true
	}
	for _, t := range p.Outside {
		if slices.ContainsFunc(p.Agents, func(agent string) bool { return has(t, agent) }) {
			callable[t.Original] = true
			providers[providerOf(t.Original)] = true
		}
	}
	root := policyTree(p, tools)
	finish(&root)
	v.Nodes = root.Children
	for name, desc := range tools {
		// Only servers that matter to a client; the tools of the probe server belong to no service on purpose.
		if !sorted[name] && providers[providerOf(name)] {
			v.Unsorted = append(v.Unsorted, unsortedView{short(name, nameLimit), desc, callable[name]})
		}
	}
	slices.SortFunc(v.Unsorted, func(a, b unsortedView) int { return strings.Compare(a.Name, b.Name) })
	for name := range providers {
		status := health.Providers[name]
		if status == "" {
			status = "unknown"
		}
		v.Connections = append(v.Connections, connectionView{short(name, nameLimit), short(status, nameLimit)})
	}
	slices.SortFunc(v.Connections, func(a, b connectionView) int { return strings.Compare(a.Name, b.Name) })
	return v
}

// policyTree sorts all tools by service and level, in the order of airlock.yaml; unsorted ones come last in their
// service. Tools are sorted by name. tools holds the descriptions and may be nil.
func policyTree(p airlock.Policy, tools map[string]string) nodeView {
	root := nodeView{Children: []nodeView{}}
	for _, s := range p.Services {
		service := nodeView{Key: s.ID, Label: short(s.ID, nameLimit)}
		for _, l := range s.Levels {
			service.Children = append(service.Children, nodeView{Key: s.ID + ":" + l.ID, Label: short(l.ID, nameLimit)})
		}
		root.Children = append(root.Children, service)
	}
	list := slices.Clone(p.Tools)
	slices.SortFunc(list, func(a, b airlock.PolicyTool) int { return strings.Compare(a.Path, b.Path) })
	for _, t := range list {
		insert(&root, t, nodeView{Key: t.Original, Label: short(lastPart(t.Path), nameLimit), Description: tools[t.Original],
			Name: short(t.Name, nameLimit), Original: short(t.Original, nameLimit), Missing: !t.Available})
	}
	// Levels without a tool show nothing.
	for i := range root.Children {
		root.Children[i].Children = slices.DeleteFunc(root.Children[i].Children, func(n nodeView) bool { return n.Children == nil })
	}
	root.Children = slices.DeleteFunc(root.Children, func(n nodeView) bool { return n.Children == nil })
	return root
}

func providerOf(name string) string { p, _, _ := strings.Cut(name, "/"); return p }

// insert puts a tool under its service and level, or under “Unsorted”.
func insert(root *nodeView, t airlock.PolicyTool, leaf nodeView) {
	at := root
	keys := t.Nodes()
	if t.Level == "" {
		keys = append(keys, t.Service+":"+airlock.Unsorted)
	}
	for _, key := range keys {
		i := slices.IndexFunc(at.Children, func(n nodeView) bool { return n.Key == key })
		if i < 0 {
			n := nodeView{Key: key, Label: short(lastPart(key), nameLimit)}
			if t.Level == "" && key != t.Service {
				n.Label, n.Unsorted = "Unsorted", true
			}
			at.Children = append(at.Children, n)
			i = len(at.Children) - 1
		}
		at = &at.Children[i]
	}
	at.Children = append(at.Children, leaf)
}

// finish counts the tools of each level.
func finish(n *nodeView) {
	for i := range n.Children {
		c := &n.Children[i]
		finish(c)
		n.Count += max(c.Count, 1)
	}
}
