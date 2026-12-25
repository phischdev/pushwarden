package web

import (
	"slices"
	"sync"

	"github.com/phischdev/pushwarden/internal/airlock"
)

// maxShown begrenzt die Liste, damit eine Flut weder Handy noch Server lähmt.
const maxShown = 50

// selection wählt, welche offenen Anfragen die Seite zeigt, für alle Geräte gleich. Einmal Gezeigtes
// bleibt, solange es offen ist: Sonst wechselte die Liste unter dem Finger.
type selection struct {
	mu            sync.Mutex
	started, done uint64
	shown         map[string]bool
}

// begin gehört vor den Abruf der offenen Anfragen und ordnet dessen Antwort zeitlich ein.
func (s *selection) begin() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.started++
	return s.started
}

// pick liefert die gezeigten Anfragen in der Reihenfolge von reqs (älteste zuerst). Freie Plätze gehen
// reihum an den Agenten mit den wenigsten. Ein Agent bekommt höchstens viermal so viele Plätze, wie noch
// frei sind (allein also 40): Wer nach einer Flut kommt, findet so immer noch einen.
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
	// Eine überholte Antwort kennt neuere Anfragen nicht und darf sie nicht aus der Auswahl werfen.
	if turn > s.done {
		s.done, s.shown = turn, shown
	}
	return slices.DeleteFunc(slices.Clone(reqs), func(r airlock.Request) bool { return !shown[r.ID] })
}
