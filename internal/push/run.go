package push

import (
	"context"
	"log/slog"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/store"
)

// Run sends until ctx ends and then gives running pushes a little more time.
func (p *Pusher) Run(ctx context.Context) {
	sendCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	for {
		var timer *time.Timer
		var c <-chan time.Time
		if next := p.step(ctx, sendCtx); !next.IsZero() {
			timer = time.NewTimer(next.Sub(p.now()))
			c = timer.C
		}
		select {
		case <-ctx.Done():
		case <-p.kick:
		case <-c:
		}
		if timer != nil {
			timer.Stop()
		}
		if ctx.Err() != nil {
			stop := time.AfterFunc(stopGrace, cancel)
			p.sends.Wait()
			stop.Stop()
			return
		}
	}
}

// step sends everything that is due and returns the next time at which something can change.
func (p *Pusher) step(ctx, sendCtx context.Context) time.Time {
	now := p.now()
	p.mu.Lock()
	idle, hold := len(p.items) == 0, p.holdUntil
	p.mu.Unlock()
	if idle {
		return time.Time{}
	}
	if now.Before(hold) {
		return hold
	}
	halted, err := p.halt.Halted(ctx)
	if err != nil {
		return p.failed(ctx, "emergency stop not readable", err)
	}
	targets, err := p.st.PushTargets(ctx, now)
	if err != nil {
		return p.failed(ctx, "devices not readable", err)
	}
	p.mu.Lock()
	jobs, next := p.planUnlessHalted(halted, now, targets, nil)
	fetch := len(jobs) > 0 || !now.Before(p.nextClean) || !halted && p.unfetched()
	seq := p.seq
	dirty := p.takeDirty()
	p.mu.Unlock()
	p.save(ctx, dirty, nil, now)
	if next = earlier(next, p.nextClean); !fetch {
		return next
	}

	reqs, err := p.src.Pending(ctx)
	if err != nil {
		return p.failed(ctx, "could not fetch open requests", err)
	}
	// The fetch can take seconds; a session may have ended or the emergency stop may have been pressed in the
	// meantime.
	now = p.now()
	if halted, err = p.halt.Halted(ctx); err != nil {
		return p.failed(ctx, "emergency stop not readable", err)
	}
	if targets, err = p.st.PushTargets(ctx, now); err != nil {
		return p.failed(ctx, "devices not readable", err)
	}
	open := make(map[string]airlock.Request, len(reqs))
	for _, r := range reqs {
		open[r.ID] = r
	}
	p.mu.Lock()
	gone := p.prune(open, seq)
	jobs, next = p.planUnlessHalted(halted, now, targets, open)
	for _, j := range jobs {
		for _, id := range j.ids {
			p.items[id].sent[j.device] = true
		}
		p.last[j.route] = now
	}
	p.nextClean = now.Add(cleanEvery)
	dirty = p.takeDirty()
	if len(p.items) > 0 {
		next = earlier(next, p.nextClean)
	}
	p.mu.Unlock()

	if len(gone) > 0 {
		if err := p.st.DeletePush(ctx, gone); err != nil {
			slog.Error("Push: cleanup failed", "err", err)
		}
	}
	// Record first, then send: after a crash a push may be missing, but none comes twice.
	p.save(ctx, dirty, jobs, now)
	for _, j := range jobs {
		p.sends.Go(func() { p.send(sendCtx, j) })
	}
	return next
}

func (p *Pusher) failed(ctx context.Context, what string, err error) time.Time {
	if ctx.Err() == nil {
		slog.Warn("Push: "+what, "err", err)
	}
	return p.now().Add(retryPending)
}

func (p *Pusher) unfetched() bool {
	for _, it := range p.items {
		if it.known && !it.fetched {
			return true
		}
	}
	return false
}

// prune removes what is done, but nothing that was added during the fetch.
func (p *Pusher) prune(open map[string]airlock.Request, seq uint64) []string {
	var gone []string
	for id, it := range p.items {
		if r, ok := open[id]; ok {
			it.fetched, it.agent, it.expires = true, r.AgentID, r.ExpiresAt
		} else if it.seq <= seq {
			delete(p.items, id)
			gone = append(gone, id)
		}
	}
	return gone
}

func (p *Pusher) takeDirty() []store.PushRequest {
	var out []store.PushRequest
	for id, it := range p.items {
		if it.dirty {
			it.dirty = false
			out = append(out, store.PushRequest{ID: id, Base: it.base, Everyone: it.everyone})
		}
	}
	return out
}

func (p *Pusher) save(ctx context.Context, dirty []store.PushRequest, jobs []job, now time.Time) {
	if len(dirty) == 0 && len(jobs) == 0 {
		return
	}
	var sent []store.PushSent
	var last []store.PushLast
	for _, j := range jobs {
		for _, id := range j.ids {
			sent = append(sent, store.PushSent{RequestID: id, Device: j.device})
		}
		last = append(last, store.PushLast{Agent: j.agent, Device: j.device, At: now})
	}
	// Send despite the error: the state in memory is right, and a lost push is worse.
	if err := p.st.SavePush(context.WithoutCancel(ctx), dirty, sent, last, now.Add(-agentLimit)); err != nil {
		slog.Error("Push: state not saved", "err", err)
	}
}

func earlier(a, b time.Time) time.Time {
	if a.IsZero() || b.Before(a) {
		return b
	}
	return a
}
