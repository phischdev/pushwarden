package airlock

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// Grant is an approval or, with Deny, a block (Airlock patch deny-grants). Node only with scope "node".
type Grant struct {
	Scope       string `json:"scope"`
	Node        string `json:"node,omitempty"`
	DurationMS  int64  `json:"duration_ms"`
	SessionOnly bool   `json:"session_only,omitempty"`
	Deny        bool   `json:"-"`
	// Tool: the raw name, needed with scope "tool" if Who is set. A rule over lists does not take it from the request.
	Tool string `json:"-"`
	// Who: a group or everyone instead of just the client (kind "group" or "everyone"), and always set with
	// scope "node". Airlock then creates a rule over lists and decides the request in the same step.
	Who Node `json:"-"`
}

type Approved struct {
	IDs     []string
	GrantID string
	// Incomplete: the approval counts (2xx), but the answer was unreadable or had no grant.id although a grant
	// was requested. The caller should log that.
	Incomplete bool
}

// Approve sends the approval exactly once and never repeats it.
func (c *Client) Approve(ctx context.Context, id string, g *Grant) (Approved, error) {
	eid, err := escID(id)
	if err != nil {
		return Approved{}, err
	}
	var body []byte
	path := "/hitl/approve/"
	if g != nil {
		if g.Scope != "call" && g.Scope != "tool" && g.Scope != "node" {
			return Approved{}, fmt.Errorf("airlock: scope %q not allowed", g.Scope)
		}
		// "|" separates the axes in Warden's levels; a node containing it would be ambiguous.
		if (g.Scope == "node") != (g.Node != "") || strings.Contains(g.Node, "|") {
			return Approved{}, errors.New("airlock: node does not fit the scope")
		}
		// Airlock knows nodes only in rules over lists (POST /hitl/rules), not on the request.
		if g.Scope == "node" && g.Who.Kind == "" {
			return Approved{}, errors.New("airlock: node without who")
		}
		if g.DurationMS <= 0 {
			return Approved{}, errors.New("airlock: duration missing")
		}
		if g.Who.Kind != "" {
			return c.approveRule(ctx, id, *g)
		}
		if g.Deny {
			// Block: Airlock denies the request and creates the block (patch deny-grants).
			path = "/hitl/deny/"
			body, _ = json.Marshal(struct {
				Reason string `json:"reason"`
				Grant  *Grant `json:"grant"`
			}{"blocked", g})
		} else {
			body, _ = json.Marshal(struct {
				Grant *Grant `json:"grant"`
			}{g})
		}
	}
	status, data, err := c.do(ctx, http.MethodPost, path+eid, body, maxBody)
	if err != nil {
		return Approved{}, unsure(ctx, err)
	}
	if status == 400 {
		low := strings.ToLower(string(data))
		switch {
		case strings.Contains(low, "no session"):
			return Approved{}, ErrNoSession
		case strings.Contains(low, "scope"):
			return Approved{}, ErrScopeUnsupported
		}
	}
	if err := c.check(status, data, true); err != nil {
		return Approved{}, err
	}
	return approvedFrom(data, id, g), nil
}

// approvedFrom: 2xx means approved, even if the answer is unreadable.
func approvedFrom(data []byte, id string, g *Grant) Approved {
	type made struct {
		ID string `json:"id"`
	}
	var resp struct {
		Approved []string `json:"approved"`
		Denied   []string `json:"denied"`
		Grant    *made    `json:"grant"`
		Rule     *made    `json:"rule"` // from /hitl/rules
	}
	res := Approved{}
	if json.Unmarshal(data, &resp) == nil {
		res.IDs = resp.Approved
		if g != nil && g.Deny {
			res.IDs = resp.Denied
		}
		if resp.Grant == nil {
			resp.Grant = resp.Rule
		}
		if resp.Grant != nil {
			res.GrantID = resp.Grant.ID
		}
		res.Incomplete = g != nil && res.GrantID == ""
	} else {
		res.Incomplete = g != nil
	}
	if len(res.IDs) == 0 {
		res.IDs = []string{id}
	}
	return res
}

func (c *Client) Deny(ctx context.Context, id, reason string) error {
	eid, err := escID(id)
	if err != nil {
		return err
	}
	var body []byte
	if reason != "" {
		body, _ = json.Marshal(struct {
			Reason string `json:"reason"`
		}{reason})
	}
	return c.send(ctx, http.MethodPost, "/hitl/deny/"+eid, body, true)
}
