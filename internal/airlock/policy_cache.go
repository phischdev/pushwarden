package airlock

import (
	"context"
	"slices"
	"strings"
	"time"
)

// policyAge: the policy changes only with the configuration, and computing it costs Airlock noticeable time.
const policyAge = time.Minute

// policyRetry: how long not to ask again after a failed fetch.
const policyRetry = 10 * time.Second

// cachedPolicy is at most policyAge old, or older if Airlock does not answer. false if Airlock never delivered it.
// Callers share one fetch. It does not depend on any of them: a page that goes away neither stops it for the others
// nor waits for it.
func (c *Client) cachedPolicy(ctx context.Context) (Policy, bool) {
	c.policyMu.Lock()
	now := time.Now()
	// After a failure ask again only after policyRetry, otherwise every request would cost one more attempt.
	if c.policyFetch == nil && (c.policyAt.IsZero() || now.Sub(c.policyAt) >= policyAge) && now.Sub(c.policyTried) >= policyRetry {
		c.policyTried, c.policyFetch = now, make(chan struct{})
		go c.fetchPolicy(context.WithoutCancel(ctx), now)
	}
	fetch := c.policyFetch
	c.policyMu.Unlock()
	if fetch != nil {
		select {
		case <-fetch:
		case <-ctx.Done():
		}
	}
	c.policyMu.Lock()
	defer c.policyMu.Unlock()
	return c.policy, !c.policyAt.IsZero()
}

func (c *Client) fetchPolicy(ctx context.Context, now time.Time) {
	p, err := c.Policy(ctx)
	c.policyMu.Lock()
	defer c.policyMu.Unlock()
	if err == nil {
		c.policy, c.policyAt = p, now
	}
	close(c.policyFetch)
	c.policyFetch = nil
}

// addPolicy adds path and nodes from the tool tree and, where only single calls can be approved, the client's
// groups. If that fails, only these choices are missing; the tool itself can still be approved.
func (c *Client) addPolicy(ctx context.Context, reqs []Request) {
	if len(reqs) == 0 {
		return
	}
	p, ok := c.cachedPolicy(ctx)
	if !ok {
		return
	}
	for i := range reqs {
		for k, s := range reqs[i].Chain {
			if t, ok := p.Tool(s.Tool); ok {
				reqs[i].Chain[k].Path = t.Path
			}
		}
		if t, ok := p.Tool(reqs[i].Tool); ok {
			reqs[i].Path, reqs[i].Nodes = t.Path, t.Nodes()
			for _, n := range reqs[i].Nodes {
				if inc := p.Includes(n); inc != nil {
					if reqs[i].Includes == nil {
						reqs[i].Includes = map[string][]string{}
					}
					reqs[i].Includes[n] = inc
				}
			}
		}
		if reqs[i].OneByOne() {
			reqs[i].Groups = groupsFor(p, reqs[i].AgentID)
		}
	}
}

// PathOf returns a tool's path for display, or the raw name if there is none.
func PathOf(p Policy, original string) string {
	if t, ok := p.Tool(original); ok {
		return t.Path
	}
	return original
}

// groupsFor sorts the largest first, broad to narrow as everywhere. A group with only one client would be the
// same as that client.
func groupsFor(p Policy, agent string) []string {
	var out []string
	for name, members := range p.Groups {
		// "|" separates the axes in Warden's levels.
		if len(members) > 1 && slices.Contains(members, agent) && !strings.Contains(name, "|") {
			out = append(out, name)
		}
	}
	slices.SortFunc(out, func(a, b string) int {
		if d := len(p.Groups[b]) - len(p.Groups[a]); d != 0 {
			return d
		}
		return strings.Compare(a, b)
	})
	return out
}
