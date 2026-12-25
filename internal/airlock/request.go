package airlock

import (
	"context"
	"encoding/json"
	"time"
)

type Request struct {
	ID, AgentID, Tool, Reason, Kind, Mode, Tier, Provider string
	// EscalationReason and Note are for display; Note comes from context.note.
	EscalationReason, Note string
	// Args stays raw, so float64 cannot change a number.
	Args                 json.RawMessage
	Escalated            bool
	CreatedAt, ExpiresAt time.Time
	// Session: the session as the agent sends it (claimed, display only; Airlock patch session-in-request).
	// Empty if the agent sends none.
	Session string
	// SessionID: Airlock's name for the session in rules (Who "session"). Empty without a session.
	SessionID string
	// Call chain (patch call-chain, checked by Airlock, grants no rights): TraceID as in the log, CausedBy the
	// RequestID of the call that started this one, Chain the calls before it, first one first. Empty if no call
	// started it.
	TraceID, CausedBy string
	Chain             []Step
	// Nodes: the nodes above the tool in the tool tree, broad first ("firetv", "firetv:elevated"). Empty
	// without tool_groups; then only the tool itself is left.
	Nodes []string
	// Path: the tool for display, "firetv:elevated:install-apk". Empty without tool_groups.
	Path string
	// Includes: for each node in Nodes, what an approval there also includes ("firetv:read").
	Includes map[string][]string
	// Groups: the client's groups, largest first. Only set if OneByOne holds.
	Groups []string
	// ExactOnly: Airlock only accepts an approval for exactly this call here.
	ExactOnly bool
}

// OneByOne: only exactly this call can be approved. For logins this also holds if an older Airlock does not say
// so.
func (r Request) OneByOne() bool { return r.ExactOnly || IsLogin(r.Tool) }

// Display returns the path, or the raw name if there is none.
func (r Request) Display() string {
	if r.Path != "" {
		return r.Path
	}
	return r.Tool
}

// Step is a call in the chain before a request. Tool is the raw name, Path as in Request.Path.
type Step struct {
	Agent string `json:"agent"`
	Tool  string `json:"tool"`
	Path  string `json:"-"`
}

type wirePending struct {
	ID      string          `json:"id"`
	AgentID string          `json:"agentId"`
	Tool    string          `json:"tool"`
	Args    json.RawMessage `json:"args"`
	Context *struct {
		Reason string `json:"reason"`
		Note   string `json:"note"`
	} `json:"context"`
	Kind             string `json:"kind"`
	Mode             string `json:"mode"`
	Tier             string `json:"tier"`
	Provider         string `json:"provider"`
	Escalated        bool   `json:"escalated"`
	EscalationReason string `json:"escalationReason"`
	CreatedAt        string `json:"createdAt"`
	ExpiresAt        string `json:"expiresAt"`
	Session          string `json:"session"`
	SessionID        string `json:"sessionId"`
	TraceID          string `json:"trace_id"`
	CausedBy         string `json:"caused_by"`
	CausedByPath     []Step `json:"caused_by_path"`
	ExactOnly        bool   `json:"exactOnly"`
	// "code" is left out on purpose: Warden never reads the approval code.
}

func (c *Client) Pending(ctx context.Context) ([]Request, error) {
	var raw []wirePending
	if err := c.getJSON(ctx, "/hitl/pending", maxPendingBody, &raw); err != nil {
		return nil, err
	}
	out := make([]Request, 0, len(raw))
	for _, w := range raw {
		if w.ID == "" { // without an ID nothing can be decided
			continue
		}
		r := Request{
			ID: w.ID, AgentID: w.AgentID, Tool: w.Tool, Kind: w.Kind, Mode: w.Mode,
			Tier: w.Tier, Provider: w.Provider, Args: w.Args, Escalated: w.Escalated,
			EscalationReason: w.EscalationReason,
			CreatedAt:        parseTime(w.CreatedAt), ExpiresAt: parseTime(w.ExpiresAt),
		}
		if w.Context != nil {
			r.Reason, r.Note = w.Context.Reason, w.Context.Note
		}
		r.Session, r.SessionID, r.ExactOnly = w.Session, w.SessionID, w.ExactOnly
		r.TraceID, r.CausedBy, r.Chain = w.TraceID, w.CausedBy, w.CausedByPath
		out = append(out, r)
	}
	c.addPolicy(ctx, out)
	return out, nil
}
