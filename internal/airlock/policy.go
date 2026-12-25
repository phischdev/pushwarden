package airlock

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
)

// Policy: was in Airlock je Agent und Werkzeug gilt. Airlock rechnet das selbst aus (Patches „policy“ und
// „tool-groups“), Warden bildet keine Vorrangregeln nach.
//
// Werkzeuge kennt Warden nur über den Werkzeugbaum (tool_groups in airlock.yaml): Dienst › Ebene › Werkzeug. Knoten
// heißen wie in Airlock „firetv“ (Dienst) oder „firetv:elevated“ (Ebene); ein Werkzeug hat seinen Rohnamen
// („mcpjungle/fire-tv__install_apk“), unter dem Airlock es in Anfragen, Regeln und im Log nennt.
type Policy struct {
	Agents []string
	// Tools: alle Werkzeuge der Dienste, nach Rohname sortiert. Leer ohne tool_groups.
	Tools []PolicyTool
	// Services: die Dienste mit ihren Ebenen, in der Reihenfolge aus airlock.yaml.
	Services []Service
	// Groups: Gruppe -> Clients, wie in der Konfiguration zugeordnet.
	Groups map[string][]string
	// Has: Client -> seine Dienste.
	Has map[string][]string
}

type Service struct {
	ID string `json:"id"`
	// Match: die Präfixe der Rohnamen, ein Dienst kann über mehrere Server gehen.
	Match []string `json:"match"`
	// Fallback: ohne eigene Ebenen; read, write und destructive kommen aus den Angaben des Servers.
	Fallback bool    `json:"fallback"`
	Levels   []Level `json:"levels"`
}

type Level struct {
	ID       string   `json:"id"`
	Includes []string `json:"includes"`
	// Covers: was eine Freigabe auf dieser Ebene einschließt, sie selbst zuerst.
	Covers []string `json:"covers"`
}

type PolicyTool struct {
	Original string // Rohname, so nennt Airlock es intern
	Name     string // so sieht es der Agent: firetv_elevated_install-apk
	Service  string
	Level    string // leer: noch nicht eingeordnet
	// Path: zum Anzeigen, „firetv:elevated:install-apk“, nicht eingeordnet „firetv:unsorted:foo“.
	Path      string
	Available bool
	// ExactOnly: Freigeben lässt sich nur ein einzelner Aufruf. Breitere Freigaben wirken hier nicht, Sperren schon.
	ExactOnly bool
	// Agents: die Grundregel aus der Konfiguration, ohne Regeln aus Warden; nur Clients mit diesem Dienst.
	Agents map[string]Base
}

// Base: was die Konfiguration für einen Client vorsieht. Reason: Airlocks Grund als Satz, etwa bei nicht Eingeordnetem;
// erkannt wird das an PolicyTool.Level, nicht hieran.
type Base struct {
	Base   Decision `json:"base"`
	Reason string   `json:"reason,omitempty"`
}

// Unsorted: so heißt die Ebene nicht eingeordneter Werkzeuge im Namen für den Agenten.
const Unsorted = "unsorted"

// Nodes: die Knoten über dem Werkzeug, von breit nach eng. Nicht eingeordnet nur der Dienst.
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
	DecisionDeny  Decision = "deny" // ausdrücklich verboten
	DecisionNone  Decision = "none" // der Client hat das Werkzeug gar nicht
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
	Tree   *struct {
		Services []Service           `json:"services"`
		Agents   map[string][]string `json:"agents"`
		Tools    []wireTool          `json:"tools"`
	} `json:"tree"`
}

// Policy liest, was gerade gilt.
func (c *Client) Policy(ctx context.Context) (Policy, error) {
	status, data, err := c.do(ctx, http.MethodGet, "/admin/policy", nil, maxBody)
	if err != nil {
		return Policy{}, err
	}
	if err := c.check(status, data, false); err != nil {
		return Policy{}, err
	}
	return ParsePolicy(data)
}

// ParsePolicy liest Airlocks Antwort auf GET /admin/policy.
func ParsePolicy(data []byte) (Policy, error) {
	var w wirePolicy
	if err := json.Unmarshal(data, &w); err != nil || len(w.Agents) == 0 {
		return Policy{}, fmt.Errorf("%w: Antwort nicht lesbar", ErrUnavailable)
	}
	return w.policy(), nil
}

func (w wirePolicy) policy() Policy {
	p := Policy{Agents: w.Agents, Groups: w.Groups}
	if w.Tree == nil {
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
		// Ohne Namen (zwei Werkzeuge ergäben denselben) bleibt der Name beim Server.
		if leaf == "" || leaf == t.Name {
			_, leaf, _ = strings.Cut(t.Tool, "/")
		}
		pt.Path = t.Service + ":" + level + ":" + leaf
		p.Tools = append(p.Tools, pt)
	}
	slices.SortFunc(p.Tools, func(a, b PolicyTool) int { return strings.Compare(a.Original, b.Original) })
	return p
}

// Tool sucht ein Werkzeug nach Rohname.
func (p Policy) Tool(original string) (PolicyTool, bool) {
	i, ok := slices.BinarySearchFunc(p.Tools, original, func(t PolicyTool, s string) int { return strings.Compare(t.Original, s) })
	if !ok {
		return PolicyTool{}, false
	}
	return p.Tools[i], true
}

// level: die Ebene eines Knotens „dienst:ebene“, sonst nil.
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

// Includes: was eine Freigabe auf diesem Knoten über includes zusätzlich einschließt, als Knoten („firetv:read“).
// Leer bei einem Dienst und bei einer Ebene ohne includes.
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

// Covers: ob eine Regel auf node das Werkzeug erfasst. Eine Sperre gilt für alles unter dem Knoten, eine Freigabe
// zusätzlich für die über includes eingeschlossenen Ebenen. Nicht Eingeordnetes öffnet keine Freigabe.
func (p Policy) Covers(node string, t PolicyTool, deny bool) bool {
	if slices.Contains(t.Nodes(), node) {
		return deny || t.Level != ""
	}
	if deny || t.Level == "" {
		return false
	}
	return slices.Contains(p.Includes(node), t.Service+":"+t.Level)
}
