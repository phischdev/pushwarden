package decide

import (
	"testing"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/binding"
)

func TestCoveredSameArgsOnlyForCallScope(t *testing.T) {
	e := newEnv(t, all)
	r := request("a", "fire/key", `{"key":"up","n":1}`)
	same := request("b", "fire/key", ` {"n":1, "key":"up"}`)
	other := request("c", "fire/key", `{"key":"up","n":1.0}`)
	esc := request("d", "fire/key", `{"key":"up","n":1}`)
	esc.Escalated = true
	agent := request("e", "fire/key", `{"key":"up","n":1}`)
	agent.AgentID = "x"
	plan := request("f", "fire/key", `{"key":"up","n":1}`)
	plan.Kind = "plan"
	reqs := []airlock.Request{r, same, other, esc, agent, plan, request("g", "mail/send", `{"key":"up","n":1}`)}
	for l, want := range map[Level]int{binding.Once: 0, binding.Session: 2, binding.For15m: 2, binding.Tool15m: 2, "nonsense": 0} {
		if n := e.d.Coverage(reqs).Covered(r, l); n != want {
			t.Errorf("%s: %d, want %d", l, n, want)
		}
	}
}
