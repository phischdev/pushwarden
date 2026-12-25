package web

import (
	"slices"
	"sync"

	"github.com/phischdev/pushwarden/internal/airlock"
)

// maxShown limits the list, so a flood cannot cripple the phone or the server.
const maxShown = 50

// selection picks which open requests the page shows, the same for all devices. What was shown stays while it is
// open, or the list would change under the finger.
type selection struct {
	mu            sync.Mutex
	started, done uint64
	shown         map[string]bool
}

// begin belongs before fetching the open requests and puts that answer in order.
func (s *selection) begin() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.started++
	return s.started
}

// pick returns the shown requests in the order of reqs (oldest first). Free slots go in turn to the agent with the
// fewest. An agent gets at most four times as many slots as are still free (40 if alone), so whoever comes after a
// flood still finds one.
func (s *selection) pick(turn uint64, reqs []airlock.Request) []airlock.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	shown, count, queues := map[string]bool{}, map[string]int{}, map[string][]string{}
	var agents []string
	for _, r := range reqs {
		if _, ok := queues[r.AgentID]; !ok {
			agents = append(agents, r.AgentID)
			queues[r.AgentID] = nil
		}
		if s.shown[r.ID] {
			shown[r.ID] = true
			count[r.AgentID]++
		} else {
			queues[r.AgentID] = append(queues[r.AgentID], r.ID)
		}
	}
	for free := maxShown - len(shown); free > 0; free-- {
		best := ""
		found := false
		for _, a := range agents {
			if len(queues[a]) > 0 && count[a] < 4*free && (!found || count[a] < count[best]) {
				best, found = a, true
			}
		}
		if !found {
			break
		}
		shown[queues[best][0]] = true
		queues[best] = queues[best][1:]
		count[best]++
	}
	// An overtaken answer does not know newer requests and must not drop them from the selection.
	if turn > s.done {
		s.done, s.shown = turn, shown
	}
	return slices.DeleteFunc(slices.Clone(reqs), func(r airlock.Request) bool { return !shown[r.ID] })
}
