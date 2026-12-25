package web

import (
	"slices"
	"time"
)

// cut sucht die Stelle, an der eine Seite enden darf.
type cut struct {
	calls []activityView // neueste zuerst
	runs  []run
	end   bool // dahinter gibt es keine Aufrufe mehr
}

// run: eine Folge gleichartiger Aufrufe, als Positionen in calls. Einzelne Aufrufe sind Folgen der Länge 1.
type run struct {
	at   []int
	open bool // könnte sich im noch nicht gelesenen Teil fortsetzen
}

func (r run) first() int  { return r.at[0] }
func (r run) last() int   { return r.at[len(r.at)-1] }
func (r run) folds() bool { return len(r.at) >= burstMin }

// newCut teilt die passenden Aufrufe in Folgen desselben Agenten mit demselben Ergebnis. Andere Agenten dürfen
// dazwischenliegen; ein anderes Ergebnis desselben Agenten beendet die Folge. low: so weit zurück ist gelesen.
func newCut(calls []activityView, q activityQuery, low time.Time, end bool) cut {
	c := cut{calls: calls, end: end}
	latest := map[string]int{} // Agent -> Folge seines letzten Aufrufs
	for i, v := range calls {
		if !q.match(v) {
			continue
		}
		if r, ok := latest[v.Agent]; ok && foldable(v) {
			prev := calls[c.runs[r].last()]
			if foldable(prev) && prev.Kind == v.Kind && prev.At.Sub(v.At) <= burstGap {
				c.runs[r].at = append(c.runs[r].at, i)
				continue
			}
		}
		latest[v.Agent] = len(c.runs)
		c.runs = append(c.runs, run{at: []int{i}})
	}
	if !end {
		for _, r := range latest {
			v := calls[c.runs[r].last()]
			c.runs[r].open = foldable(v) && v.At.Sub(low) <= burstGap
		}
	}
	return c
}

// clean: Zwischen calls[at-1] und calls[at] darf geschnitten werden, weil keine Folge darüber hinwegreicht.
func (c cut) clean(at int) bool {
	return !slices.ContainsFunc(c.runs, func(r run) bool {
		return r.first() < at && (r.open || r.folds() && r.last() >= at)
	})
}

// count: so viele Einträge stehen auf der Seite, wenn sie vor calls[at] endet.
func (c cut) count(at int) int {
	n := 0
	for _, r := range c.runs {
		if r.folds() && r.first() < at {
			n++
		} else if !r.folds() {
			for _, i := range r.at {
				if i < at {
					n++
				}
			}
		}
	}
	return n
}

// after: die erste saubere Stelle mit mindestens n Einträgen davor. Hört das Log auf, ist sein Ende immer sauber.
func (c cut) after(n int) (int, bool) {
	// count wächst mit at, darum reicht es, ab der ersten passenden Stelle nach einer sauberen zu suchen.
	lo, hi := 1, len(c.calls)+1
	for lo < hi {
		if mid := (lo + hi) / 2; c.count(mid) >= n {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	for at := lo; at <= len(c.calls); at++ {
		if c.clean(at) && (at < len(c.calls) || !c.end) {
			if c.end && c.count(len(c.calls)) == c.count(at) {
				return len(c.calls), true // dahinter passt nichts mehr, also gibt es auch keine leere Seite
			}
			return at, true
		}
	}
	return len(c.calls), c.end
}

// last: die letzte saubere Stelle, wenn nicht weitergelesen wird. Gibt es keine, weil eine einzige Folge alles
// überspannt, wird sie hier geteilt; items sagt das dazu.
func (c cut) last() int {
	for at := len(c.calls); at > 0; at-- {
		if c.clean(at) {
			return at
		}
	}
	return len(c.calls)
}

// items: die Einträge vor calls[at]. Jede Folge steht, wo ihr neuester Aufruf steht; kurze zerfallen in einzelne.
func (c cut) items(at int) []activityView {
	slot := make([]*activityView, at)
	for _, r := range c.runs {
		if r.folds() && r.first() < at {
			v := fold(c.pick(r), r.open && !c.end)
			slot[r.first()] = &v
			continue
		}
		if r.folds() {
			continue
		}
		for _, i := range r.at {
			if i < at {
				slot[i] = &c.calls[i]
			}
		}
	}
	out := []activityView{}
	for _, v := range slot {
		if v != nil {
			out = append(out, *v)
		}
	}
	return out
}

func (c cut) pick(r run) []activityView {
	out := make([]activityView, len(r.at))
	for i, at := range r.at {
		out[i] = c.calls[at]
	}
	return out
}

// burst: die Aufrufe der Folge, deren ältester id heißt, einzeln.
func (c cut) burst(id string) activityPage {
	for _, r := range c.runs {
		g := c.pick(r)
		if i := slices.IndexFunc(g, func(v activityView) bool { return v.ID == id }); i >= 0 && i+1 >= burstMin {
			g = g[:i+1]
			n := min(len(g), burstCalls)
			return activityPage{Items: g[:n], More: len(g) - n}
		}
	}
	return activityPage{Items: []activityView{}}
}
