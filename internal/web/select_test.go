package web

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
)

func flood(agent string, from, n int) []airlock.Request {
	var out []airlock.Request
	for i := range n {
		r := request(fmt.Sprintf("%s-%d", agent, from+i), "fire/key", fmt.Sprintf(`{"key":"up","n":%d}`, i%7))
		r.AgentID, r.CreatedAt = agent, start.Add(time.Duration(from+i)*time.Millisecond)
		out = append(out, r)
	}
	return out
}

func ids(s *stateView) (all []string, perAgent map[string]int) {
	perAgent = map[string]int{}
	for _, r := range s.Requests {
		all = append(all, r.ID)
		a, _, _ := strings.Cut(r.ID, "-")
		perAgent[a]++
	}
	return all, perAgent
}

func TestFloodIsLimitedFairlyAndStable(t *testing.T) {
	s := newSite(t, decide.Config{CallGrants: true}, append(flood("greedy", 0, 200), flood("agentx", 1000, 2)...)...)
	st := s.state()
	first, n := ids(st)
	if len(first) > maxShown || n["agentx"] != 2 || n["greedy"] < maxShown/2 || first[0] != "greedy-0" || st.More != 202-len(first) {
		t.Fatal(len(first), n, st.More)
	}
	// The number of requests also approved counts all, not only those shown.
	if c := st.Requests[0].Levels[2].Covered; c != 28 {
		t.Fatal(c)
	}
	// An agent that comes after the flood still finds a slot, and nothing already shown disappears.
	s.al.set(func(f *fakeAirlock) {
		f.reqs = append(f.reqs, flood("greedy", 2000, 300)...)
		f.reqs = append(f.reqs, flood("late", 9000, 1)...)
	})
	second, n := ids(s.state())
	if n["late"] != 1 || len(second) > maxShown {
		t.Fatal(n)
	}
	for _, id := range first {
		if !slices.Contains(second, id) {
			t.Fatalf("%s disappeared", id)
		}
	}
	// Other devices see the same selection.
	other := s.browser()
	other.login(s.key)
	if third, _ := ids(parse[stateView](t, other.want(200, "GET", "/api/requests", ""))); !slices.Equal(third, second) {
		t.Fatal("different selection")
	}
	// Deciding lets others move up.
	for i := range 10 {
		s.b.want(200, "POST", fmt.Sprintf("/api/requests/greedy-%d/deny", i), "")
	}
	if fourth, n := ids(s.state()); n["greedy"] < 36 || slices.Contains(fourth, "greedy-0") || len(fourth) > maxShown {
		t.Fatal(n)
	}
	// An outage of Airlock does not drop the selection.
	before, _ := ids(s.state())
	s.al.set(func(f *fakeAirlock) { f.err = airlock.ErrUnavailable })
	s.state()
	s.al.set(func(f *fakeAirlock) { f.err = nil })
	if after, _ := ids(s.state()); !slices.Equal(before, after) {
		t.Fatal("selection lost")
	}
}

// A flood that grows slowly must not use up the reserve for others either.
func TestSlowFloodLeavesRoom(t *testing.T) {
	var sel selection
	for n := 1; n < 100; n++ {
		sel.pick(sel.begin(), flood("greedy", 0, n))
	}
	reqs := append(flood("greedy", 0, 99), flood("late", 9000, 1)...)
	if got := sel.pick(sel.begin(), reqs); len(got) > maxShown || got[len(got)-1].AgentID != "late" {
		t.Fatal(len(got))
	}
}

func TestLateAnswerKeepsSelection(t *testing.T) {
	var sel selection
	old, fresh := flood("a", 0, 1), flood("a", 0, 2)
	slow, quick := sel.begin(), sel.begin()
	sel.pick(quick, fresh)
	sel.pick(slow, old) // answer from before the second request
	if !sel.shown["a-1"] {
		t.Fatal("lost through an outdated answer")
	}
}

func TestFewRequestsAreAllShown(t *testing.T) {
	s := newSite(t, decide.Config{}, flood("a", 0, 30)...)
	if st := s.state(); len(st.Requests) != 30 || st.More != 0 {
		t.Fatal(len(st.Requests), st.More)
	}
}
