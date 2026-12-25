package web

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
)

type clientsAirlock struct {
	*fakeAirlock
	policy airlock.Policy
	rules  []airlock.Rule
	asked  chan string
}

func (c *clientsAirlock) Policy(context.Context) (airlock.Policy, error) { return c.policy, nil }
func (c *clientsAirlock) Rules(context.Context) ([]airlock.Rule, error)  { return c.rules, nil }
func (c *clientsAirlock) LastCall(_ context.Context, agent string) (time.Time, error) {
	c.asked <- agent
	if agent == "agent-a-inbox" {
		return logStart, nil
	}
	return time.Time{}, nil
}

// manyClients: a realistic number of clients, most of them in one group.
func manyClients(t *testing.T) airlock.Policy {
	t.Helper()
	agents := []string{"codex-server", "claude-laptop", "agent-a", "agent-a-inbox", "agent-ab", "test"}
	group := []string{"agent-a", "agent-a-inbox"}
	for i := range 15 {
		agents = append(agents, fmt.Sprintf("agent-a-p%02d", i))
		group = append(group, fmt.Sprintf("agent-a-p%02d", i))
	}
	var tools []tt
	for _, name := range []string{"mail/read:list", "mail/read:get", "mail/elevated:send", "tv/control:tap"} {
		bases := map[string]string{}
		for _, a := range agents {
			base := "none"
			switch {
			case a == "claude-laptop", a == "agent-a-inbox" && strings.HasPrefix(name, "mail/"), strings.HasPrefix(a, "agent-a-p") && name == "tv/control:tap":
				base = "ask"
			case a == "agent-a" && name == "mail/read:get":
				base = "allow"
			case a == "codex-server" && name == "mail/elevated:send":
				base = "deny"
			case (a == "codex-server" || a == "agent-ab") && name == "tv/control:tap":
				base = "ask"
			}
			bases[a] = base
		}
		tools = append(tools, tt{path: name, agents: bases})
	}
	return treeOf(t, agents, map[string][]string{"agent-a": group}, nil, tools...)
}

func TestClients(t *testing.T) {
	s := newSite(t, decide.Config{Rules: true})
	al := &clientsAirlock{fakeAirlock: s.al, policy: manyClients(t), asked: make(chan string, 100), rules: []airlock.Rule{
		{ID: "1", Kind: "tool", Target: "mj/mail__list", TargetPath: "mail:read:list", AgentID: "agent-a-inbox", Who: []airlock.Node{{Kind: "agent", Name: "agent-a-inbox"}}, What: []airlock.Node{{Kind: "tool", Name: "mj/mail__list", Path: "mail:read:list"}}, CreatedAt: logStart, ExpiresAt: logStart.Add(15 * time.Minute)},
		{ID: "2", Kind: "node", Target: "mail", AgentID: "claude-laptop", Who: []airlock.Node{{Kind: "agent", Name: "claude-laptop"}}, What: []airlock.Node{{Kind: "node", Name: "mail"}}, Deny: true, CreatedAt: logStart},
	}}
	s.app.cfg.Airlock = al
	raw := s.b.want(200, "GET", "/api/clients", "").Body.String()
	var nodes []clientNode
	if err := json.Unmarshal([]byte(raw), &nodes); err != nil {
		t.Fatal(err)
	}
	var top []string
	for _, n := range nodes {
		top = append(top, n.Label)
	}
	// No test client; “agent-ab” starts like the group but is not part of it.
	if g := strings.Join(top, " "); g != "agent-a agent-ab claude-laptop codex-server" {
		t.Fatalf("%s", g)
	}
	group := nodes[0]
	if group.Key != "g:agent-a" || len(group.Children) != 17 || group.Name != "agent-a (all clients)" {
		t.Errorf("%s %d %s", group.Key, len(group.Children), group.Name)
	}
	if c := group.Children[1]; c.Key != "a:agent-a-inbox" || c.Label != "inbox" || c.Name != "agent-a-inbox" || c.Detail.Active == nil || !c.Detail.Active.Equal(logStart) ||
		len(c.Detail.Services) != 1 || c.Detail.Services[0].Has != 3 || c.Detail.Services[0].Of != 3 || len(c.Detail.Rules) != 1 || c.Detail.Rules[0].ID != "1" {
		t.Errorf("%+v %+v", c, c.Detail)
	}
	if c := group.Children[0]; c.Label != "agent-a" || c.Detail.Active != nil || c.Detail.Services[0].Has != 1 || len(c.Detail.Services[0].Groups) != 1 || c.Detail.Services[0].Groups[0].Label != "read" {
		t.Errorf("%+v %+v", c, c.Detail)
	}
	// The client does not have what is explicitly forbidden.
	if c := nodes[3]; len(c.Detail.Services) != 1 || c.Detail.Services[0].Label != "tv" {
		t.Errorf("%+v", c.Detail.Services)
	}
	if f := nodes[3].Detail.Fixed; len(f) != 1 || !f[0].Deny || len(nodes[2].Detail.Fixed) != 0 {
		t.Errorf("%+v", f)
	}
	if len(al.asked) != 20 {
		t.Errorf("%d lookups", len(al.asked))
	}
	for _, word := range []string{"token", "secret", "bearer"} {
		if strings.Contains(strings.ToLower(raw), word) {
			t.Error(word)
		}
	}
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		if w := s.b.do(m, "/api/clients", []byte("{}")); w.Code != 405 {
			t.Errorf("%s: %d", m, w.Code)
		}
	}
}

// Long names are truncated for display; two clients that then look the same must not get each other's fixed rules.
func TestFixedRulesBelongToTheClientNotToItsLabel(t *testing.T) {
	s := newSite(t, decide.Config{Rules: true})
	long := strings.Repeat("x", nameLimit)
	p := treeOf(t, []string{long + "1", long + "2"}, nil, nil,
		tt{path: "tv/a:tap", agents: map[string]string{long + "1": "allow", long + "2": "ask"}},
		tt{path: "tv/a:key", agents: map[string]string{long + "1": "ask", long + "2": "none"}})
	s.app.cfg.Airlock = &clientsAirlock{fakeAirlock: s.al, policy: p, asked: make(chan string, 10)}
	nodes := *parse[[]clientNode](t, s.b.want(200, "GET", "/api/clients", ""))
	if len(nodes) != 2 || nodes[0].Label != nodes[1].Label {
		t.Fatalf("%+v", nodes)
	}
	for _, n := range nodes {
		if want := strings.HasSuffix(n.Key, "1"); (len(n.Detail.Fixed) == 1) != want {
			t.Errorf("%s: %+v", n.Key[len(n.Key)-1:], n.Detail.Fixed)
		}
	}
}
