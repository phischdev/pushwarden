package airlock

import (
	_ "embed"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// loginPolicy is an answer of our Airlock fork itself (0a394af) for compose/login/airlock.yaml, with two more agents:
// “blocked” has the service and a ban on one level, “by-name” has no service, an allow for browser-login/find and
// secrets/*, a ban on secrets/get, and two aliases.
//
//go:embed testdata/policy-login.json
var loginPolicy []byte

func parsed(t *testing.T, data []byte) Policy {
	t.Helper()
	p, err := ParsePolicy(data)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func outsideLines(p Policy) string {
	var out []string
	for _, x := range p.Outside {
		for _, a := range p.Agents {
			if b := x.Agents[a].Base; b != "" {
				out = append(out, fmt.Sprintf("%s %s %s", a, b, x.Path))
			}
		}
	}
	slices.Sort(out)
	return strings.Join(out, "\n")
}

func TestOutsideFromAirlock(t *testing.T) {
	// Not in it: tools of a service for clients that have it (my-agent, blocked), and the two airlock tools that every
	// asking client gets.
	want := `browser-login allow secrets:get
browser-login allow secrets:refresh
browser-login allow secrets:resolve
by-name allow browser-login:find
by-name allow secrets:refresh
by-name allow secrets:resolve
by-name allow secrets:search
by-name ask secrets:notes
by-name deny secrets:get`
	if g := outsideLines(parsed(t, loginPolicy)); g != want {
		t.Errorf("\n%s", g)
	}
	// An alias that does the same as its tool is not listed again.
	if g := outsideLines(parsed(t, airlockPolicy)); strings.Contains(g, "post") {
		t.Errorf("\n%s", g)
	}
}

func TestOutsideAliases(t *testing.T) {
	p := parsed(t, []byte(`{"agents":["a"],"tools":[
	 {"name":"tv/tap","available":true,"agents":{"a":{"base":"ask"}}},
	 {"name":"same","alias_of":"tv/tap","available":true,"agents":{"a":{"base":"ask"}}},
	 {"name":"quick","alias_of":"tv/tap","available":true,"agents":{"a":{"base":"allow"}}}],
	 "tree":{"services":[{"id":"tv","match":["tv/*"],"levels":[{"id":"x","covers":["x"]}]}],"agents":{"a":["tv"]},
	 "tools":[{"tool":"tv/tap","name":"tv_x_tap","service":"tv","level":"x","available":true,"agents":{"a":{"base":"ask"}}}]}}`))
	// An alias that opens more than its tool must not be hidden.
	if g := outsideLines(p); g != "a allow tv:quick" || p.Outside[0].Original != "tv/tap" {
		t.Errorf("%s %+v", g, p.Outside)
	}
}
