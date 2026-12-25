package decide

import (
	"encoding/json"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/binding"
)

type toolKey struct{ agent, tool string }

type callKey struct {
	toolKey
	args [32]byte
}

// Coverage counts, for a fixed list of open requests, what a timed approval also covers. Each request is read
// once; comparing every pair would take seconds in a flood.
type Coverage struct {
	tools map[toolKey]int
	calls map[callKey]int
	// own: what the request itself adds to tools and calls.
	own map[string]contribution
}

type contribution struct {
	call callKey
	// inTool and inCall: included in the counters.
	inTool, inCall bool
}

func (d *Decider) Coverage(reqs []airlock.Request) *Coverage {
	c := &Coverage{tools: map[toolKey]int{}, calls: map[callKey]int{}, own: map[string]contribution{}}
	for _, r := range reqs {
		if _, dup := c.own[r.ID]; dup || r.Kind != "call" {
			continue
		}
		var o contribution
		o.call, o.inCall = keyFor(r)
		// Airlock exempts escalated requests only from broad grants; a call grant covers them too.
		o.inTool = !r.Escalated
		if o.inTool {
			c.tools[o.call.toolKey]++
		}
		if o.inCall {
			c.calls[o.call]++
		}
		c.own[r.ID] = o
	}
	return c
}

// Covered counts other waiting requests that Airlock would approve along with this level.
func (c *Coverage) Covered(r airlock.Request, l Level) int {
	g, err := grantFor(l)
	if err != nil || g == nil {
		return 0
	}
	own, listed := c.own[r.ID]
	if g.Scope != "call" {
		k := toolKey{r.AgentID, r.Tool}
		n := c.tools[k]
		if listed && own.inTool && own.call.toolKey == k {
			n--
		}
		return n
	}
	k, ok := own.call, own.inCall
	if !listed {
		k, ok = keyFor(r)
	}
	if !ok {
		return 0
	}
	n := c.calls[k]
	if listed {
		n--
	}
	return n
}

// keyFor returns false if the arguments are ambiguous; they then equal nothing.
func keyFor(r airlock.Request) (callKey, bool) {
	k := callKey{toolKey: toolKey{r.AgentID, r.Tool}}
	var err error
	k.args, err = argsDigest(r.Args)
	return k, err == nil
}

// argsDigest uses the approval's fingerprint with all other fields fixed, so "same arguments" means exactly the
// same in both places.
func argsDigest(args json.RawMessage) ([32]byte, error) {
	return binding.Digest(airlock.Request{ID: "-", AgentID: "-", Tool: "-", ExpiresAt: time.Unix(0, 0), Args: args}, "args")
}
