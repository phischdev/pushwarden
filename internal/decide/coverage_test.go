package decide

import (
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/binding"
)

// slowCovered vergleicht jede mit jeder; die schnelle Zählung muss dasselbe ergeben.
func slowCovered(reqs []airlock.Request, r airlock.Request, l Level) int {
	if l == binding.Once {
		return 0
	}
	n := 0
	for _, o := range reqs {
		if o.ID == r.ID || o.Kind != "call" || o.AgentID != r.AgentID || o.Tool != r.Tool {
			continue
		}
		if l == binding.Tool15m && !o.Escalated || l != binding.Tool15m && binding.SameArgs(o.Args, r.Args) {
			n++
		}
	}
	return n
}

func TestCoverageMatchesSlowCount(t *testing.T) {
	e := newEnv(t, all)
	args := []string{`{"a":1,"b":2}`, `{"b":2,"a":1}`, `{"a":1.0,"b":2}`, `{"a":1,"a":1}`, ``, `null`, `{"a":"\ud800"}`}
	kinds := []string{"call", "call", "call", "plan"}
	var reqs []airlock.Request
	for i := range 300 {
		r := request(fmt.Sprint(i), []string{"x", "y"}[rand.IntN(2)], args[rand.IntN(len(args))])
		r.AgentID, r.Kind, r.Escalated = []string{"h", "o"}[rand.IntN(2)], kinds[rand.IntN(4)], rand.IntN(4) == 0
		reqs = append(reqs, r)
	}
	c := e.d.Coverage(reqs)
	// Auch für eine Anfrage, die nicht in der Liste steht.
	for _, r := range append(reqs, request("fremd", "x", args[0])) {
		for _, l := range []Level{binding.Once, binding.Session, binding.For15m, binding.Tool15m} {
			if got, want := c.Covered(r, l), slowCovered(reqs, r, l); got != want {
				t.Fatalf("%s %s: %d statt %d", r.ID, l, got, want)
			}
		}
	}
}
