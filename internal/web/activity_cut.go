package web

import (
	"slices"
	"time"
)

// cut finds the place where a page may end.
type cut struct {
	calls []activityView // newest first
	runs  []run
	end   bool // there are no calls after these
}

// run: a sequence of similar calls, as positions in calls. A single call is a run of length 1.
type run struct {
	at   []int
	open bool // may continue in the part not read yet
}

func (r run) first() int  { return r.at[0] }
func (r run) last() int   { return r.at[len(r.at)-1] }
func (r run) folds() bool { return len(r.at) >= burstMin }

// newCut splits the matching calls into runs of one agent with the same outcome. Calls of other agents may lie in
// between; another outcome of the same agent ends the run. low: the log has been read back to here.
func newCut(calls []activityView, q activityQuery, low time.Time, end bool) cut {
	c := cut{calls: calls, end: end}
	latest := map[string]int{} // agent -> run of its latest call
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

// clean: a page may end between calls[at-1] and calls[at], because no run crosses it.
func (c cut) clean(at int) bool {
	return !slices.ContainsFunc(c.runs, func(r run) bool {
		return r.first() < at && (r.open || r.folds() && r.last() >= at)
	})
}

// count: how many entries the page has if it ends before calls[at].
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

// after: the first clean place with at least n entries before it. If the log ends, its end is always clean.
func (c cut) after(n int) (int, bool) {
	// count grows with at, so it is enough to look for a clean place from the first one that fits.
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
				return len(c.calls), true // nothing matches after this, so there is no empty page either
			}
			return at, true
		}
	}
	return len(c.calls), c.end
}

// last: the last clean place when reading stops. If there is none because one run spans everything, that run is
// split here, and items marks it as open.
func (c cut) last() int {
	for at := len(c.calls); at > 0; at-- {
		if c.clean(at) {
			return at
		}
	}
	return len(c.calls)
}

// items: the entries before calls[at]. A run stands where its newest call stands; short runs fall apart into
// single calls.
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

// burst: the single calls of the run whose oldest call has this id.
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
