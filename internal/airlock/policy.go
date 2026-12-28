package airlock

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// Policy is what holds in Airlock for each agent and tool. Airlock computes it (feat/policy-view and
// patch/tool-groups-grants in our fork); Warden does not rebuild any precedence rules.
//
// Warden sorts tools by the tool tree (tool_groups in airlock.yaml): service › level › tool. Nodes
// are named as in Airlock, "firetv" (service) or "firetv:elevated" (level). A tool has its raw name
// ("mcpjungle/fire-tv__install_apk"), which Airlock uses in requests, rules and the log.
type Policy struct {
	Agents []string
	// Tools: all tools of the services, sorted by raw name. Empty without tool_groups.
	Tools []PolicyTool
	// Outside: tools that clients reach without a service (outside.go), sorted by Path. Only what the servers offer
	// right now.
	Outside []PolicyTool
	// Services: the services with their levels, in the order of airlock.yaml.
	Services []Service
	// Groups: group -> clients, as assigned in the configuration.
	Groups map[string][]string
	// Has: client -> its services.
	Has map[string][]string
}

type Service struct {
	ID string `json:"id"`
	// Match: the prefixes of the raw names; a service can span several servers.
	Match []string `json:"match"`
	// Fallback: no levels of its own; read, write and destructive come from what the server states.
	Fallback bool    `json:"fallback"`
	Levels   []Level `json:"levels"`
}

type Level struct {
	ID       string   `json:"id"`
	Includes []string `json:"includes"`
	// Covers: what an approval on this level includes, itself first.
	Covers []string `json:"covers"`
}

type PolicyTool struct {
	Original string // raw name, Airlock's internal name
	Name     string // what the agent sees: firetv_elevated_install-apk
	Service  string // empty in Policy.Outside
	Level    string // empty: not sorted into a level yet
	// Path: for display, "firetv:elevated:install-apk", or "firetv:unsorted:foo" if not sorted. Without
	// a service "server:tool".
	Path      string
	Available bool
	// ExactOnly: only a single call can be approved. Broader approvals have no effect here, blocks do.
	ExactOnly bool
	// Agents: the base rule from the configuration, without rules from Warden; only clients that have this
	// service, in Policy.Outside only those that reach the tool without one.
	Agents map[string]Base
}

// Base is what the configuration sets for a client. Reason is Airlock's reason as a sentence, for example for
// unsorted tools; use PolicyTool.Level to detect those, not this text.
type Base struct {
	Base   Decision `json:"base"`
	Reason string   `json:"reason,omitempty"`
}

// Unsorted is the level name of unsorted tools in the name the agent sees.
const Unsorted = "unsorted"

// Nodes returns the nodes above the tool, broad to narrow. For unsorted tools only the service.
func (t PolicyTool) Nodes() []string {
	if t.Level == "" {
		return []string{t.Service}
	}
	return []string{t.Service, t.Service + ":" + t.Level}
}

type Decision string

const (
	DecisionAllow Decision = "allow"
	DecisionAsk   Decision = "ask"
	DecisionDeny  Decision = "deny" // explicitly forbidden
	DecisionNone  Decision = "none" // the client does not have the tool at all
)

type wireTool struct {
	Tool      string          `json:"tool"`
	Name      string          `json:"name"`
	Service   string          `json:"service"`
	Level     *string         `json:"level"`
	Available bool            `json:"available"`
	ExactOnly bool            `json:"exactOnly"`
	Agents    map[string]Base `json:"agents"`
}

type wirePolicy struct {
	Agents []string            `json:"agents"`
	Groups map[string][]string `json:"groups"`
	Tools  []wireFlatTool      `json:"tools"`
	Tree   *struct {
		Services []Service           `json:"services"`
		Agents   map[string][]string `json:"agents"`
		Tools    []wireTool          `json:"tools"`
	} `json:"tree"`
}

// Policy reads what holds right now.
func (c *Client) Policy(ctx context.Context) (Policy, error) {
	data, err := c.get(ctx, "/admin/policy", maxBody)
	if err != nil {
		return Policy{}, err
	}
	return ParsePolicy(data)
}

// ParsePolicy reads Airlock's answer to GET /admin/policy.
func ParsePolicy(data []byte) (Policy, error) {
	var w wirePolicy
	if err := json.Unmarshal(data, &w); err != nil || len(w.Agents) == 0 {
		return Policy{}, fmt.Errorf("%w: answer not readable", ErrUnavailable)
	}
	return w.policy(), nil
}

func (w wirePolicy) policy() Policy {
	p := Policy{Agents: w.Agents, Groups: w.Groups}
	if w.Tree == nil {
		p.Outside = outside(w.Tools, nil)
		return p
	}
	p.Services, p.Has = w.Tree.Services, w.Tree.Agents
	for _, t := range w.Tree.Tools {
		if t.Tool == "" || t.Service == "" {
			continue
		}
		pt := PolicyTool{Original: t.Tool, Name: t.Name, Service: t.Service, Available: t.Available, ExactOnly: t.ExactOnly, Agents: t.Agents}
		level := Unsorted
		if t.Level != nil && *t.Level != "" {
			pt.Level, level = *t.Level, *t.Level
		}
		leaf := strings.TrimPrefix(t.Name, t.Service+"_"+level+"_")
		// Without a name (two tools would get the same one) the server's name is used.
		if leaf == "" || leaf == t.Name {
			_, leaf, _ = strings.Cut(t.Tool, "/")
		}
		pt.Path = t.Service + ":" + level + ":" + leaf
		p.Tools = append(p.Tools, pt)
	}
	slices.SortFunc(p.Tools, func(a, b PolicyTool) int { return strings.Compare(a.Original, b.Original) })
	p.Outside = outside(w.Tools, p.Tools)
	return p
}

// Tool finds a tool by its raw name.
func (p Policy) Tool(original string) (PolicyTool, bool) {
	i, ok := slices.BinarySearchFunc(p.Tools, original, func(t PolicyTool, s string) int { return strings.Compare(t.Original, s) })
	if !ok {
		return PolicyTool{}, false
	}
	return p.Tools[i], true
}

// level returns the level of a node "service:level", otherwise nil.
func (p Policy) level(node string) *Level {
	service, level, ok := strings.Cut(node, ":")
	if !ok {
		return nil
	}
	for _, s := range p.Services {
		if s.ID == service {
			for i := range s.Levels {
				if s.Levels[i].ID == level {
					return &s.Levels[i]
				}
			}
		}
	}
	return nil
}

// Includes returns what an approval on this node also covers through includes, as nodes ("firetv:read"). Empty
// for a service and for a level without includes.
func (p Policy) Includes(node string) []string {
	l := p.level(node)
	if l == nil {
		return nil
	}
	service, _, _ := strings.Cut(node, ":")
	var out []string
	for _, c := range l.Covers {
		if c != l.ID {
			out = append(out, service+":"+c)
		}
	}
	return out
}

// Covers reports whether a rule on node applies to the tool. A block applies to everything below the node, an
// approval also to the levels it includes. No approval opens unsorted tools.
func (p Policy) Covers(node string, t PolicyTool, deny bool) bool {
	if slices.Contains(t.Nodes(), node) {
		return deny || t.Level != ""
	}
	if deny || t.Level == "" {
		return false
	}
	return slices.Contains(p.Includes(node), t.Service+":"+t.Level)
}
