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

// Coverage zählt für eine feste Liste offener Anfragen, was eine Zeitfreigabe mit abdeckt. Jede Anfrage
// wird dafür einmal gelesen; ein Vergleich jeder mit jeder dauerte bei einer Flut Sekunden.
type Coverage struct {
	tools map[toolKey]int
	calls map[callKey]int
	// own: was die Anfrage selbst zu tools und calls beiträgt.
	own map[string]contribution
}

type contribution struct {
	call callKey
	// inTool und inCall: in den Zählern enthalten.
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
		// Airlock nimmt eskalierte Anfragen nur von breiten Grants aus, ein call-Grant deckt auch sie.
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

// Covered zählt andere wartende Anfragen, die Airlock bei dieser Stufe mit freigeben würde.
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

// keyFor liefert false, wenn die Argumente nicht eindeutig sind; sie gleichen dann nichts.
func keyFor(r airlock.Request) (callKey, bool) {
	k := callKey{toolKey: toolKey{r.AgentID, r.Tool}}
	var err error
	k.args, err = argsDigest(r.Args)
	return k, err == nil
}

// argsDigest nutzt den Fingerabdruck der Freigabe mit festen übrigen Feldern. So gilt hier genau
// dieselbe Vorstellung von „gleiche Argumente“.
func argsDigest(args json.RawMessage) ([32]byte, error) {
	return binding.Digest(airlock.Request{ID: "-", AgentID: "-", Tool: "-", ExpiresAt: time.Unix(0, 0), Args: args}, "args")
}
