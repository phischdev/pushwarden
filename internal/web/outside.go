package web

import (
	"slices"
	"strings"

	"github.com/phischdev/pushwarden/internal/airlock"
)

// Tools that a client reaches by name and not through a service (airlock.Policy.Outside). They have no place in the
// tree, so they are grouped by their server and always named: a new tool of that server is not included.

const (
	outsideDeny  = "By tool name, not through a service."
	outsideAllow = outsideDeny + " The server can still refuse a call."
)

// byServer: one entry per server, “secrets › get” or “secrets › 3 tools” with the names.
func byServer(tools []airlock.PolicyTool) []covered {
	var out []covered
	last := ""
	for _, t := range tools {
		server, leaf, _ := strings.Cut(t.Path, ":")
		if len(out) == 0 || last != server {
			out, last = append(out, covered{path: []string{short(server, nameLimit)}, kind: "tool"}), server
		}
		c := &out[len(out)-1]
		c.tools, c.names = append(c.tools, airlock.Node{Kind: "tool", Name: t.Original}), append(c.names, short(leaf, nameLimit))
	}
	for i := range out {
		c := &out[i]
		if len(c.names) == 1 {
			c.path, c.names = append(c.path, c.names[0]), nil
		} else {
			c.path = append(c.path, plural(len(c.names), "tool", "tools"))
		}
	}
	return out
}

func where(tools []airlock.PolicyTool, ok func(airlock.PolicyTool) bool) []airlock.PolicyTool {
	return slices.DeleteFunc(slices.Clone(tools), func(t airlock.PolicyTool) bool { return !ok(t) })
}

// inWords puts tools into words, those of a service and the others.
func inWords(p airlock.Policy, tools map[string]bool) string {
	return listed(append(cover(policyTree(p, nil), nil, tools), byServer(where(p.Outside, func(t airlock.PolicyTool) bool { return tools[t.Original] }))...))
}

// outsideView: what a client has without a service.
type outsideView struct {
	Text  string   `json:"text"`
	Tools []string `json:"tools,omitempty"`
}

func outsideOf(p airlock.Policy, agent string) []outsideView {
	out := []outsideView{}
	for _, c := range byServer(where(p.Outside, func(t airlock.PolicyTool) bool { return has(t, agent) })) {
		out = append(out, outsideView{Text: strings.Join(c.path, " › "), Tools: c.names})
	}
	return out
}
