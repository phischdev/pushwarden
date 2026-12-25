package airlock

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// Node: ein Knoten einer Regel. Er gilt für alles darunter, jetzt und später.
//
//	Who:  everyone, group (Name), agent (Name), session (Name des Clients und Session)
//	What: everything, node („firetv“, „firetv:elevated“), tool (Rohname), call; dazu aus alten Freigaben profile,
//	provider, tier
type Node struct {
	Kind, Name, Session string
	// Path: bei tool und call das Werkzeug zum Anzeigen (siehe Request.Path), sonst leer.
	Path string
	// Login: nur bei „call“, wenn genau dieser Login gemeint ist.
	Login Login
}

// Rule ist eine bestehende Freigabe oder Sperre in Airlock. Who und What sind immer gefüllt, auch bei den
// Freigaben an einer Anfrage, die nur einen Client und ein Ziel kennen (AgentID, Kind, Target).
type Rule struct {
	ID, AgentID, Label, Kind, Target string
	// TargetPath: wie Node.Path, für Target.
	TargetPath string
	// Includes: je Knoten in What, was eine Freigabe dort über includes zusätzlich einschließt.
	Includes  map[string][]string
	Who, What []Node
	// RequestID: die Anfrage, bei der sie angelegt wurde; darüber findet Warden Gerät und Sitzung.
	RequestID            string
	Deny, SessionOnly    bool
	CreatedAt, ExpiresAt time.Time
}

// KindAny: Regel über Listen von Knoten (POST /hitl/rules).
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
	// Args: die (geschwärzten) Argumente eines Aufrufs, nur in Antworten von Airlock.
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

// Display: der Pfad, sonst der Name.
func (n Node) Display() string {
	if n.Path != "" {
		return n.Path
	}
	return n.Name
}

// Display: das Ziel einer Freigabe an einer Anfrage zum Anzeigen.
func (r Rule) Display() string {
	if r.TargetPath != "" {
		return r.TargetPath
	}
	return r.Target
}

// withPaths trägt zu Werkzeugen den Pfad zum Anzeigen ein, zu Knoten, was sie einschließen.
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

// Rules liest alle Freigaben und Sperren.
func (c *Client) Rules(ctx context.Context) ([]Rule, error) {
	var resp struct {
		Grants []rawGrant `json:"grants"`
	}
	if err := c.getJSON(ctx, "/hitl/grants", &resp); err != nil {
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

// PauseClient sperrt alles für einen Client, dauerhaft. mark kommt in Rule.Label unverändert zurück: Bricht die
// Verbindung nach dem Absenden ab (ErrUnavailable), lässt sich damit nachsehen, ob die Regel entstanden ist.
func (c *Client) PauseClient(ctx context.Context, agent, mark string) error {
	body, err := json.Marshal(map[string]any{
		"effect": "deny", "who": []rawWho{{Kind: "agent", Agent: agent}}, "what": []rawWhat{{Kind: "everything"}},
		"duration_ms": MaxRule.Milliseconds(), "label": mark,
	})
	if err != nil {
		return fmt.Errorf("airlock: %w", err)
	}
	status, data, err := c.do(ctx, http.MethodPost, "/hitl/rules", body, maxBody)
	if err != nil {
		return unsure(ctx, err)
	}
	return c.check(status, data, false)
}

// approveRule entscheidet eine offene Anfrage mit einer Regel für eine Gruppe oder alle, über genau diesen Aufruf oder
// einen Knoten. Welcher Aufruf gemeint ist, liest Airlock selbst aus der Anfrage. Wie Approve: genau einmal, nie
// wiederholt.
func (c *Client) approveRule(ctx context.Context, id string, g Grant) (Approved, error) {
	what := rawWhat{Kind: "call"}
	switch {
	case g.SessionOnly || g.Scope != "call" && g.Scope != "node":
		return Approved{}, fmt.Errorf("airlock: Umfang %q geht hier nicht", g.Scope)
	case g.Scope == "node":
		what = rawWhat{Kind: "node", Node: g.Node}
	}
	who := rawWho{Kind: g.Who.Kind}
	switch {
	case g.Who.Kind == "group" && g.Who.Name != "":
		who.Group = g.Who.Name
	case g.Who.Kind == "everyone":
	// Ein Client oder eine seiner Sitzungen nur bei einem Knoten: Alles andere geht an der Anfrage selbst (Approve).
	case g.Who.Kind == "agent" && g.Who.Name != "" && g.Scope == "node":
		who.Agent = g.Who.Name
	case g.Who.Kind == "session" && g.Who.Name != "" && g.Who.Session != "" && g.Scope == "node":
		who.Agent, who.Session = g.Who.Name, g.Who.Session
	default:
		return Approved{}, fmt.Errorf("airlock: Who %q nicht erlaubt", g.Who.Kind)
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
		return Approved{}, ErrScopeUnsupported // ältere Airlock-Images kennen „call“ oder „node“ hier nicht
	}
	if err := c.check(status, data, true); err != nil {
		return Approved{}, err
	}
	return approvedFrom(data, id, &g), nil
}

// MaxRule: „always“. Länger lässt Airlock nicht zu.
const MaxRule = 10 * 365 * 24 * time.Hour
