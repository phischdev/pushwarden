// Package watch polls Airlock's open requests and reports new ones.
package watch

import (
	"context"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
)

// Source returns the open requests (airlock.Client implements it).
type Source interface {
	Pending(ctx context.Context) ([]airlock.Request, error)
}

type watcher struct {
	src     Source
	onNew   func([]airlock.Request)
	onState func(up bool)
	seen    map[string]struct{}
	known   bool // whether a state was reported yet
	up      bool
}

func newWatcher(src Source, onNew func([]airlock.Request), onState func(bool)) *watcher {
	return &watcher{src: src, onNew: onNew, onState: onState, seen: map[string]struct{}{}}
}

func (w *watcher) setState(up bool) {
	if w.known && w.up == up {
		return
	}
	w.known, w.up = true, up
	if w.onState != nil {
		w.onState(up)
	}
}

func (w *watcher) poll(ctx context.Context) {
	reqs, err := w.src.Pending(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		// Airlock keeps its IDs across restarts, so seen stays as it is.
		w.setState(false)
		return
	}
	w.setState(true)
	current := make(map[string]struct{}, len(reqs))
	var fresh []airlock.Request
	for _, r := range reqs {
		current[r.ID] = struct{}{}
		if _, ok := w.seen[r.ID]; !ok {
			fresh = append(fresh, r)
		}
	}
	// Keep only current IDs, otherwise memory grows with every finished request.
	w.seen = current
	if len(fresh) > 0 && w.onNew != nil {
		w.onNew(fresh)
	}
}

// Run polls at once and then at every interval, plus at once on kick, until ctx ends. All callbacks run one
// after another in this goroutine. onState comes with every change, including the first state.
func Run(ctx context.Context, src Source, every time.Duration, kick <-chan struct{}, onNew func([]airlock.Request), onState func(up bool)) {
	if every <= 0 {
		every = 2 * time.Second
	}
	w := newWatcher(src, onNew, onState)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		w.poll(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-kick:
		}
	}
}
