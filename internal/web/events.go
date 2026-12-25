package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/store"
)

const (
	// maxStreams per session: enough for several tabs, while dead connections do not pile up.
	maxStreams   = 4
	pingEvery    = 20 * time.Second
	writeTimeout = 10 * time.Second
)

// Events tells open pages to reload. Content never travels this way.
type Events struct {
	mu     sync.Mutex
	closed bool
	subs   map[string][]*stream
}

type stream struct {
	session string
	changed chan struct{}
	done    chan struct{}
	// full is set before done is closed: the connection had to make room for a newer one.
	full bool
}

func NewEvents() *Events { return &Events{subs: map[string][]*stream{}} }

// Changed wakes all open pages and never blocks.
func (e *Events) Changed() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, ss := range e.subs {
		for _, s := range ss {
			select {
			case s.changed <- struct{}{}:
			default:
			}
		}
	}
}

func (e *Events) EndSession(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, s := range e.subs[id] {
		close(s.done)
	}
	delete(e.subs, id)
}

// Close ends all connections and accepts no new ones. Otherwise the server would wait for them when it shuts down.
func (e *Events) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.closed = true
	for id, ss := range e.subs {
		for _, s := range ss {
			close(s.done)
		}
		delete(e.subs, id)
	}
}

// add drops the oldest connection: after an iPhone wakes up, that one is usually dead already.
func (e *Events) add(session string) (*stream, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil, false
	}
	ss := e.subs[session]
	if len(ss) >= maxStreams {
		ss[0].full = true
		close(ss[0].done)
		ss = append([]*stream(nil), ss[1:]...)
	}
	s := &stream{session: session, changed: make(chan struct{}, 1), done: make(chan struct{})}
	e.subs[session] = append(ss, s)
	return s, true
}

func (e *Events) remove(s *stream) {
	e.mu.Lock()
	defer e.mu.Unlock()
	ss := e.subs[s.session]
	for i, x := range ss {
		if x == s {
			ss = append(append([]*stream(nil), ss[:i]...), ss[i+1:]...)
			break
		}
	}
	if len(ss) == 0 {
		delete(e.subs, s.session)
	} else {
		e.subs[s.session] = ss
	}
}

func (a *App) stream(w http.ResponseWriter, r *http.Request) {
	sess := SessionFrom(r.Context())
	s, ok := a.cfg.Events.add(sess.ID)
	if !ok {
		a.fail(w, errClosing)
		return
	}
	defer a.cfg.Events.remove(s)
	// The session may have ended between the check and the registration.
	if _, err := a.cfg.Auth.session(r); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusUnauthorized, "not signed in")
		return
	} else if err != nil {
		a.fail(w, err)
		return
	}
	// The server's WriteTimeout covers the whole response and would end the connection after a minute. Instead
	// every single write has a deadline.
	rc := http.NewResponseController(w)
	send := func(text string) bool {
		return rc.SetWriteDeadline(time.Now().Add(writeTimeout)) == nil && writeAll(w, text) && rc.Flush() == nil
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	const reload = "data: new\n\n"
	// Reload once right away: nobody reported what happened before the connection.
	if !send("retry: 2000\n" + reload) {
		return
	}
	ping := time.NewTicker(pingEvery)
	defer ping.Stop()
	end := time.NewTimer(sess.ExpiresAt.Sub(a.now()))
	defer end.Stop()
	for ok := true; ok; {
		select {
		case <-s.changed:
			ok = send(reload)
		case <-ping.C:
			ok = send(": here\n\n")
		case <-s.done:
			if s.full {
				send("event: full\ndata: 1\n\n")
			}
			return
		case <-end.C:
			return
		case <-r.Context().Done():
			return
		}
	}
}

func writeAll(w io.Writer, s string) bool {
	_, err := io.WriteString(w, s)
	return err == nil
}

// Watch passes src through and reports when the open requests or Airlock's availability change. watch.Run reports
// only new requests; this also notices what expired or was decided elsewhere.
func (e *Events) Watch(src Source) Source { return &watched{src: src, events: e} }

type watched struct {
	src    Source
	events *Events
	mu     sync.Mutex
	last   string
}

func (w *watched) Pending(ctx context.Context) ([]airlock.Request, error) {
	reqs, err := w.src.Pending(ctx)
	if ctx.Err() != nil {
		return reqs, err
	}
	now := "down"
	if err == nil {
		ids := make([]string, len(reqs))
		for i, r := range reqs {
			ids[i] = r.ID
		}
		slices.Sort(ids)
		now = fmt.Sprintf("%q", ids)
	}
	w.mu.Lock()
	changed := now != w.last
	w.last = now
	w.mu.Unlock()
	if changed {
		w.events.Changed()
	}
	return reqs, err
}
