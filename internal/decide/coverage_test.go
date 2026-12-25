package decide

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/binding"
)

// coverageArgs maps arguments to a group; the same number means the same arguments. Ambiguous ones (0) equal nothing.
var coverageArgs = map[string]int{
	`{"a":1,"b":2}`: 1, `{"b":2,"a":1}`: 1, `{"a":1.0,"b":2}`: 2, `null`: 3,
	`{"a":1,"a":1}`: 0, ``: 0, `{"a":"\ud800"}`: 0,
}

// slowCovered compares every pair; the fast count must give the same result.
func slowCovered(reqs []airlock.Request, r airlock.Request, l Level) int {
	if l == binding.Once {
		return 0
	}
	n, group := 0, coverageArgs[string(r.Args)]
	for _, o := range reqs {
		if o.ID == r.ID || o.Kind != "call" || o.AgentID != r.AgentID || o.Tool != r.Tool {
			continue
		}
		if l == binding.Tool15m && !o.Escalated || l != binding.Tool15m && group != 0 && coverageArgs[string(o.Args)] == group {
			n++
		}
	}
	return n
}

func TestCoverageMatchesSlowCount(t *testing.T) {
	e := newEnv(t, all)
	args := slices.Collect(maps.Keys(coverageArgs))
	kinds := []string{"call", "call", "call", "plan"}
	var reqs []airlock.Request
	for i := range 300 {
		r := request(fmt.Sprint(i), []string{"x", "y"}[rand.IntN(2)], args[rand.IntN(len(args))])
		r.AgentID, r.Kind, r.Escalated = []string{"h", "o"}[rand.IntN(2)], kinds[rand.IntN(4)], rand.IntN(4) == 0
		reqs = append(reqs, r)
	}
	c := e.d.Coverage(reqs)
	// Also for a request that is not in the list.
	for _, r := range append(reqs, request("foreign", "x", `{"a":1,"b":2}`)) {
		for _, l := range []Level{binding.Once, binding.Session, binding.For15m, binding.Tool15m} {
			if got, want := c.Covered(r, l), slowCovered(reqs, r, l); got != want {
				t.Fatalf("%s %s: %d, want %d", r.ID, l, got, want)
			}
		}
	}
}
