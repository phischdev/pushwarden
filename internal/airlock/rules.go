package airlock

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// Node is one node of a rule. It applies to everything below it, now and later.
//
// Who:
//
// everyone, group (name), agent (name), session (client name and session) What: everything, node ("firetv",
// "firetv:elevated"), tool (raw name), call; and from old grants profile, provider, tier
type Node struct {
	Kind, Name, Session string
	// Path: for tool and call the tool for display (see Request.Path), otherwise empty.
	Path string
	// Login: only for "call", if it means exactly this login.
	Login Login
}

// Rule is an existing approval or block in Airlock. Who and What are always set, also for grants made on a
// request, which know only one client and one target (AgentID, Kind, Target).
type Rule struct {
	ID, AgentID, Label, Kind, Target string
	// TargetPath: like Node.Path, for Target.
	TargetPath string
	// Includes: for each node in What, what an approval there also includes.
	Includes  map[string][]string
	Who, What []Node
	// RequestID: the request it was created on; Warden uses it to find the device and session.
	RequestID            string
	Deny, SessionOnly    bool
	CreatedAt, ExpiresAt time.Time
}

// KindAny is a rule over lists of nodes (POST /hitl/rules).
const KindAny = "any"

type rawGrant struct {
	ID        string   `json:"id"`
	AgentID   string   `json:"agentId"`
	Who       []rawWho `json:"who"`
	Label     string   `json:"label"`
	Effect    string   `json:"effect"`
	SessionID string   `json:"sessionId"`
	ExpiresAt string   `json:"expiresAt"`
	CreatedAt string   `json:"createdAt"`
	RequestID string   `json:"approvalId"`
	Scope     struct {
		rawWhat
		Any []rawWhat `json:"any"`
	} `json:"scope"`
}

type rawWho struct {
	Kind    string `json:"kind"`
	Group   string `json:"group,omitempty"`
	Agent   string `json:"agent,omitempty"`
	Session string `json:"session,omitempty"`
}

type rawWhat struct {
	Kind     string `json:"kind"`
	Tool     string `json:"tool,omitempty"`
	Node     string `json:"node,omitempty"`
	Profile  string `json:"profile,omitempty"`
	Provider string `json:"provider,omitempty"`
	Tier     string `json:"tier,omitempty"`
	// Args: the (redacted) arguments of a call, only in answers from Airlock.
	Args json.RawMessage `json:"args,omitempty"`
}

func (w rawWhat) node() Node {
	switch w.Kind {
	case "node":
		return Node{Kind: w.Kind, Name: w.Node}
	case "profile":
		return Node{Kind: w.Kind, Name: w.Profile}
	case "provider":
		return Node{Kind: w.Kind, Name: w.Provider}
	case "tier":
		return Node{Kind: w.Kind, Name: w.Tier}
	}
	n := Node{Kind: w.Kind, Name: w.Tool}
	if w.Kind == "call" {
		n.Login, _ = LoginOf(w.Tool, w.Args)
	}
	return n
}

func (g rawGrant) rule() Rule {
	r := Rule{ID: g.ID, AgentID: g.AgentID, Label: g.Label, Kind: g.Scope.Kind, Deny: g.Effect == "deny", SessionOnly: g.SessionID != "",
		RequestID: g.RequestID, CreatedAt: parseTime(g.CreatedAt), ExpiresAt: parseTime(g.ExpiresAt)}
	if g.Scope.Kind != KindAny {
		n := g.Scope.node()
		r.Target, r.What = n.Name, []Node{n}
		r.Who = []Node{{Kind: "agent", Name: g.AgentID}}
		if r.SessionOnly {
			r.Who = []Node{{Kind: "session", Name: g.AgentID, Session: g.SessionID}}
		}
		return r
	}
	r.SessionOnly = len(g.Who) > 0
	for _, w := range g.Who {
		n := Node{Kind: w.Kind, Name: w.Agent, Session: w.Session}
		if w.Kind == "group" {
			n.Name = w.Group
		}
		r.Who = append(r.Who, n)
		r.SessionOnly = r.SessionOnly && w.Kind == "session"
	}
	for _, w := range g.Scope.Any {
		r.What = append(r.What, w.node())
	}
	return r
}

// Display returns the path, or the name if there is none.
func (n Node) Display() string {
	if n.Path != "" {
		return n.Path
	}
	return n.Name
}

// Display returns the target of a grant made on a request.
func (r Rule) Display() string {
	if r.TargetPath != "" {
		return r.TargetPath
	}
	return r.Target
}

// withPaths fills in the display path for tools, and what nodes include.
func withPaths(p Policy, r Rule) Rule {
	for i, n := range r.What {
		switch n.Kind {
		case "tool", "call":
			r.What[i].Path = PathOf(p, n.Name)
		case "node":
			if inc := p.Includes(n.Name); inc != nil {
				if r.Includes == nil {
					r.Includes = map[string][]string{}
				}
				r.Includes[n.Name] = inc
			}
		}
	}
	if r.Kind == "tool" || r.Kind == "call" {
		r.TargetPath = PathOf(p, r.Target)
	}
	return r
}

// Rules reads all approvals and blocks.
func (c *Client) Rules(ctx context.Context) ([]Rule, error) {
	var resp struct {
		Grants []rawGrant `json:"grants"`
	}
	if err := c.getJSON(ctx, "/hitl/grants", maxBody, &resp); err != nil {
		return nil, err
	}
	p, _ := c.cachedPolicy(ctx)
	out := make([]Rule, 0, len(resp.Grants))
	for _, g := range resp.Grants {
		if g.ID != "" {
			out = append(out, withPaths(p, g.rule()))
		}
	}
	return out, nil
}

// PauseClient blocks everything for one client, permanently. mark comes back unchanged in Rule.Label: if the
// connection breaks after sending (ErrUnavailable), it shows whether the rule was created.
func (c *Client) PauseClient(ctx context.Context, agent, mark string) error {
	body, err := json.Marshal(map[string]any{
		"effect": "deny", "who": []rawWho{{Kind: "agent", Agent: agent}}, "what": []rawWhat{{Kind: "everything"}},
		"duration_ms": MaxRule.Milliseconds(), "label": mark,
	})
	if err != nil {
		return fmt.Errorf("airlock: %w", err)
	}
	return c.send(ctx, http.MethodPost, "/hitl/rules", body, false)
}

// approveRule decides an open request with a rule for a group or everyone, for exactly this call, a tool or
// a node.
// Airlock reads from the request which call is meant. Like Approve: exactly once, never repeated.
func (c *Client) approveRule(ctx context.Context, id string, g Grant) (Approved, error) {
	what := rawWhat{Kind: "call"}
	switch {
	case g.SessionOnly || g.Scope != "call" && g.Scope != "node" && (g.Scope != "tool" || g.Tool == ""):
		return Approved{}, fmt.Errorf("airlock: scope %q does not work here", g.Scope)
	case g.Scope == "node":
		what = rawWhat{Kind: "node", Node: g.Node}
	case g.Scope == "tool":
		what = rawWhat{Kind: "tool", Tool: g.Tool}
	}
	who := rawWho{Kind: g.Who.Kind}
	switch {
	case g.Who.Kind == "group" && g.Who.Name != "":
		who.Group = g.Who.Name
	case g.Who.Kind == "everyone":
	// A single client or one of its sessions only with a node: everything else goes through the request itself
	// (Approve).
	case g.Who.Kind == "agent" && g.Who.Name != "" && g.Scope == "node":
		who.Agent = g.Who.Name
	case g.Who.Kind == "session" && g.Who.Name != "" && g.Who.Session != "" && g.Scope == "node":
		who.Agent, who.Session = g.Who.Name, g.Who.Session
	default:
		return Approved{}, fmt.Errorf("airlock: who %q not allowed", g.Who.Kind)
	}
	effect := "allow"
	if g.Deny {
		effect = "deny"
	}
	body, err := json.Marshal(map[string]any{"effect": effect, "who": []rawWho{who}, "what": []rawWhat{what},
		"duration_ms": g.DurationMS, "request": id})
	if err != nil {
		return Approved{}, fmt.Errorf("airlock: %w", err)
	}
	status, data, err := c.do(ctx, http.MethodPost, "/hitl/rules", body, maxBody)
	if err != nil {
		return Approved{}, unsure(ctx, err)
	}
	var e struct {
		Field string `json:"field"`
	}
	if status == 400 && json.Unmarshal(data, &e) == nil && e.Field == "what" {
		return Approved{}, ErrScopeUnsupported // older Airlock images do not know "call" or "node" here
	}
	if err := c.check(status, data, true); err != nil {
		return Approved{}, err
	}
	return approvedFrom(data, id, &g), nil
}

// MaxRule means "always". Airlock allows nothing longer.
const MaxRule = 10 * 365 * 24 * time.Hour
