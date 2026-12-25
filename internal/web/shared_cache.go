package web

import (
	"context"
	"sync"
	"time"
)

// sharedCache keeps the last value loaded from Airlock. Callers that need the same value at the same time share one
// load. The lock is never held while loading, and the load goes on if its caller leaves, so an aborted request does
// not cost the others the value.
type sharedCache[T any] struct {
	mu      sync.Mutex
	last    *load[T]
	running map[string]*load[T]
}

type load[T any] struct {
	key  string
	at   time.Time
	done chan struct{} // closed once value and err are set
	val  T
	err  error
}

// get returns the last value if it has this key and usable accepts its age, otherwise it calls fetch. The key says
// what the value depends on. fetch must end by itself; airlock.Client has its own time limit.
func (c *sharedCache[T]) get(ctx context.Context, key string, now time.Time, usable func(age time.Duration) bool, fetch func(context.Context) (T, error)) (T, error) {
	c.mu.Lock()
	if l := c.last; l != nil && l.key == key && usable(now.Sub(l.at)) {
		c.mu.Unlock()
		return l.val, nil
	}
	l := c.running[key]
	if l == nil {
		l = &load[T]{key: key, at: now, done: make(chan struct{})}
		if c.running == nil {
			c.running = map[string]*load[T]{}
		}
		c.running[key] = l
		go c.run(context.WithoutCancel(ctx), l, fetch)
	}
	c.mu.Unlock()
	select {
	case <-l.done:
		return l.val, l.err
	case <-ctx.Done():
		var none T
		return none, ctx.Err()
	}
}

func (c *sharedCache[T]) run(ctx context.Context, l *load[T], fetch func(context.Context) (T, error)) {
	l.val, l.err = fetch(ctx)
	c.mu.Lock()
	delete(c.running, l.key)
	if l.err == nil {
		c.last = l
	}
	c.mu.Unlock()
	close(l.done)
}
