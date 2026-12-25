package watch

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
)

type fakeSource struct {
	mu    sync.Mutex
	reqs  []airlock.Request
	err   error
	calls int
}

func (f *fakeSource) Pending(ctx context.Context) ([]airlock.Request, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return append([]airlock.Request(nil), f.reqs...), nil
}

func (f *fakeSource) set(reqs []airlock.Request, err error) {
	f.mu.Lock()
	f.reqs, f.err = reqs, err
	f.mu.Unlock()
}

func (f *fakeSource) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func req(id string) airlock.Request { return airlock.Request{ID: id, Tool: "t"} }

type recorder struct {
	mu     sync.Mutex
	newIDs []string
	states []bool
}

func (r *recorder) onNew(rs []airlock.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, x := range rs {
		r.newIDs = append(r.newIDs, x.ID)
	}
}
func (r *recorder) onState(up bool) {
	r.mu.Lock()
	r.states = append(r.states, up)
	r.mu.Unlock()
}
func (r *recorder) ids() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.newIDs...)
}
func (r *recorder) st() []bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]bool(nil), r.states...)
}

func start(t *testing.T, src Source, every time.Duration, kick <-chan struct{}, rec *recorder) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { Run(ctx, src, every, kick, rec.onNew, rec.onState); close(done) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("Run endet nicht")
		}
	})
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("Zeitüberschreitung: %s", what)
}

func TestWatchReportsEachRequestOnce(t *testing.T) {
	src := &fakeSource{}
	src.set([]airlock.Request{req("a")}, nil)
	rec := &recorder{}
	start(t, src, 5*time.Millisecond, nil, rec)
	eventually(t, "a gemeldet", func() bool { return len(rec.ids()) == 1 })
	c := src.callCount()
	eventually(t, "weitere Abfragen", func() bool { return src.callCount() >= c+5 })
	src.set([]airlock.Request{req("a"), req("b")}, nil)
	eventually(t, "b gemeldet", func() bool { return len(rec.ids()) == 2 })
	c = src.callCount()
	eventually(t, "weitere Abfragen", func() bool { return src.callCount() >= c+5 })
	if ids := rec.ids(); len(ids) != 2 || ids[0] != "a" || ids[1] != "b" {
		t.Fatalf("%v", ids)
	}
}

func TestWatchRecoversAfterOutage(t *testing.T) {
	src := &fakeSource{}
	src.set([]airlock.Request{req("a")}, nil)
	rec := &recorder{}
	start(t, src, 5*time.Millisecond, nil, rec)
	eventually(t, "a gemeldet", func() bool { return len(rec.ids()) == 1 })

	src.set(nil, airlock.ErrUnavailable)
	eventually(t, "down", func() bool { s := rec.st(); return len(s) > 0 && !s[len(s)-1] })

	// Airlock behält seine IDs: a ist bekannt, b entstand während des Ausfalls.
	src.set([]airlock.Request{req("a"), req("b")}, nil)
	eventually(t, "up", func() bool { s := rec.st(); return s[len(s)-1] })
	eventually(t, "b gemeldet", func() bool { return len(rec.ids()) == 2 })
	c := src.callCount()
	eventually(t, "weitere Abfragen", func() bool { return src.callCount() >= c+5 })

	if ids := rec.ids(); len(ids) != 2 || ids[0] != "a" || ids[1] != "b" {
		t.Fatalf("ids %v", ids)
	}
	// Zustand wird nur bei Wechsel gemeldet: true, false, true.
	if s := rec.st(); len(s) != 3 || !s[0] || s[1] || !s[2] {
		t.Fatalf("states %v", s)
	}
}

func TestWatchFirstPollFailureReportsDown(t *testing.T) {
	src := &fakeSource{}
	src.set(nil, errors.New("weg"))
	rec := &recorder{}
	start(t, src, 5*time.Millisecond, nil, rec)
	eventually(t, "down", func() bool { return len(rec.st()) == 1 })
	c := src.callCount()
	eventually(t, "weitere Abfragen", func() bool { return src.callCount() >= c+5 })
	if s := rec.st(); len(s) != 1 || s[0] {
		t.Fatalf("states %v", s)
	}
	if len(rec.ids()) != 0 {
		t.Fatal("nichts zu melden")
	}
}

func TestKickPollsImmediately(t *testing.T) {
	src := &fakeSource{}
	rec := &recorder{}
	kick := make(chan struct{}, 1)
	start(t, src, time.Hour, kick, rec)
	eventually(t, "erste Abfrage", func() bool { return src.callCount() == 1 })
	src.set([]airlock.Request{req("a")}, nil)
	kick <- struct{}{}
	eventually(t, "a nach kick gemeldet", func() bool { return len(rec.ids()) == 1 })
}

func TestWatchForgetsVanishedRequests(t *testing.T) {
	src := &fakeSource{}
	src.set([]airlock.Request{req("a"), req("b")}, nil)
	rec := &recorder{}
	var seenLen func() int
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newWatcher(src, rec.onNew, rec.onState)
	seenLen = func() int { return len(w.seen) }
	w.poll(ctx)
	if seenLen() != 2 {
		t.Fatalf("seen = %d", seenLen())
	}
	src.set([]airlock.Request{req("b")}, nil)
	w.poll(ctx)
	if seenLen() != 1 {
		t.Fatalf("verschwundene ID bleibt im Speicher: %d", seenLen())
	}
	src.set(nil, nil)
	w.poll(ctx)
	if seenLen() != 0 {
		t.Fatalf("seen = %d", seenLen())
	}
}

func TestWatchStopsOnContextCancel(t *testing.T) {
	src := &fakeSource{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { Run(ctx, src, time.Hour, nil, nil, nil); close(done) }()
	eventually(t, "erste Abfrage", func() bool { return src.callCount() == 1 })
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run endet nicht")
	}
}

// Eigener Abbruch während einer Abfrage ist kein Ausfall und wird nicht gemeldet.
type cancelSource struct{ cancel context.CancelFunc }

func (c cancelSource) Pending(ctx context.Context) ([]airlock.Request, error) {
	c.cancel()
	return nil, fmt.Errorf("%w: abgebrochen: %w", airlock.ErrUnavailable, ctx.Err())
}

func TestWatchOwnCancelEndsCleanly(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	rec := &recorder{}
	done := make(chan struct{})
	go func() { Run(ctx, cancelSource{cancel}, time.Hour, nil, rec.onNew, rec.onState); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run endet nicht")
	}
	if len(rec.st()) != 0 || len(rec.ids()) != 0 {
		t.Fatalf("states %v ids %v", rec.st(), rec.ids())
	}
}
