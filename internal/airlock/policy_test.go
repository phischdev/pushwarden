package airlock

import (
	"io"
	"net/http"
	"slices"
	"testing"
)

const treePolicy = `{"agents":["agent-a"],"groups":{},"tree":{
 "services":[{"id":"tv","match":["mj/tv__*"],"fallback":false,"levels":[
  {"id":"read","includes":[],"covers":["read"]},
  {"id":"write","includes":["read"],"covers":["write","read"]},
  {"id":"elevated","includes":["write"],"covers":["elevated","write","read"]}]}],
 "agents":{"agent-a":["tv"]},
 "tools":[
  {"tool":"mj/tv__shot","name":"tv_read_shot","service":"tv","level":"read","available":true,"exactOnly":false,"agents":{"agent-a":{"base":"ask"}}},
  {"tool":"mj/tv__install_apk","name":"tv_elevated_install-apk","service":"tv","level":"elevated","available":false,"exactOnly":false,"agents":{"agent-a":{"base":"deny"}}},
  {"tool":"mj/tv__twin","service":"tv","level":null,"available":true},
  {"tool":"mj/tv__foo","name":"tv_unsorted_foo","service":"tv","level":null,"available":true,"exactOnly":false,"agents":{"agent-a":{"base":"deny","reason":"not sorted into a level yet"}}}]}}`

func TestPolicy(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/admin/policy" {
			t.Errorf("%s %s", r.Method, r.URL)
		}
		io.WriteString(w, treePolicy)
	})
	p, err := c.Policy(t.Context())
	if err != nil || len(p.Tools) != 4 || !slices.Equal(p.Has["agent-a"], []string{"tv"}) {
		t.Fatalf("%+v %v", p, err)
	}
	apk, _ := p.Tool("mj/tv__install_apk")
	foo, _ := p.Tool("mj/tv__foo")
	shot, _ := p.Tool("mj/tv__shot")
	if apk.Path != "tv:elevated:install-apk" || apk.Available || !slices.Equal(apk.Nodes(), []string{"tv", "tv:elevated"}) {
		t.Errorf("%+v", apk)
	}
	if foo.Path != "tv:unsorted:foo" || foo.Level != "" || foo.Agents["agent-a"] != (Base{DecisionDeny, "not sorted into a level yet"}) || !slices.Equal(foo.Nodes(), []string{"tv"}) {
		t.Errorf("%+v", foo)
	}
	if twin, _ := p.Tool("mj/tv__twin"); twin.Path != "tv:unsorted:tv__twin" {
		t.Error(twin.Path)
	}
	if !slices.Equal(p.Includes("tv:elevated"), []string{"tv:write", "tv:read"}) || p.Includes("tv") != nil || p.Includes("tv:read") != nil {
		t.Error(p.Includes("tv:elevated"))
	}
	for _, c := range []struct {
		node string
		t    PolicyTool
		deny bool
		want bool
	}{
		{"tv:elevated", shot, false, true}, // an approval follows includes
		{"tv:elevated", shot, true, false}, // a block does not
		{"tv:read", apk, false, false},     // never downwards
		{"tv", foo, false, false},          // no approval opens unsorted tools
		{"tv", foo, true, true},            // but they can be blocked
		{"tv", apk, false, true},           // the service covers everything sorted
		{"tv:elevated", apk, true, true},
	} {
		if p.Covers(c.node, c.t, c.deny) != c.want {
			t.Errorf("%s %s deny=%v", c.node, c.t.Original, c.deny)
		}
	}
	// Without tool_groups there is no tree.
	c = newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"agents":["a"],"tools":[{"name":"x"}]}`)
	})
	if p, err := c.Policy(t.Context()); err != nil || p.Tools != nil || p.Services != nil {
		t.Errorf("%+v %v", p, err)
	}
}
