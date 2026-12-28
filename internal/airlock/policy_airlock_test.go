package airlock

import (
	_ "embed"
	"slices"
	"testing"
)

// airlockPolicy is an answer of our Airlock fork itself (on 65b2639), not written by hand: a service with levels, an
// agent with patterns, an alias (alias_of), and the base "none" for agents without access.
//
//go:embed testdata/policy.json
var airlockPolicy []byte

func TestPolicyFromAirlock(t *testing.T) {
	p, err := ParsePolicy(airlockPolicy)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.Agents, []string{"agent-a", "agent-b"}) || !slices.Equal(p.Groups["coding"], p.Agents) || !slices.Equal(p.Has["agent-a"], []string{"tv"}) {
		t.Errorf("%+v", p)
	}
	var paths []string
	for _, tool := range p.Tools {
		paths = append(paths, tool.Path)
	}
	// Only tools of a service, under the server's name; aliases and tools outside the tree are not nodes.
	if want := []string{"tv:elevated:install-apk", "tv:unsorted:new", "tv:read:shot"}; !slices.Equal(paths, want) {
		t.Errorf("%q", paths)
	}
	apk, ok := p.Tool("jungle/tv__install_apk")
	if !ok || apk.Agents["agent-a"].Base != DecisionAsk || len(apk.Agents) != 1 || !apk.Available {
		t.Errorf("%+v", apk)
	}
	if _, ok := p.Tool("mail/post"); ok {
		t.Error("an alias is not a tool of the tree")
	}
}
