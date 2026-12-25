// Package watch gleicht Airlocks offene Anfragen im Takt ab und meldet neue.
package watch

import (
	"context"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
)

// Source liefert die offenen Anfragen (airlock.Client erfüllt das).
type Source interface {
	Pending(ctx context.Context) ([]airlock.Request, error)
}

type watcher struct {
	src     Source
	onNew   func([]airlock.Request)
	onState func(up bool)
	seen    map[string]struct{}
	known   bool // ob schon ein Zustand gemeldet wurde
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
		// Airlock behält seine IDs über Neustarts, darum bleibt seen unberührt.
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
	// Nur aktuelle IDs behalten, sonst wächst der Speicher mit jeder erledigten Anfrage.
	w.seen = current
	if len(fresh) > 0 && w.onNew != nil {
		w.onNew(fresh)
	}
}

// Run fragt sofort und dann alle every ab, bei kick zusätzlich sofort, bis ctx endet.
// Alle Rückrufe laufen nacheinander in dieser Goroutine. onState kommt bei jedem Wechsel
// (auch für den ersten Zustand).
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
