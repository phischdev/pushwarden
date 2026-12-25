package push

import (
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/store"
)

func device(s *store.PushSub) string {
	h := sha256.Sum256([]byte(s.Endpoint))
	return hex.EncodeToString(h[:])
}

// planUnlessHalted: during an emergency stop nothing can be approved, so nothing rings and nothing counts as
// reported. After it is lifted the staging starts over.
func (p *Pusher) planUnlessHalted(halted bool, now time.Time, targets []store.PushTarget, open map[string]airlock.Request) ([]job, time.Time) {
	if !halted {
		return p.plan(now, targets, open)
	}
	for _, it := range p.items {
		it.base, it.dirty = time.Time{}, false
	}
	return nil, time.Time{}
}

// plan works out which device rings now for which agent. Without open it is a dry run that does not know what
// is still open. p.mu must be held.
func (p *Pusher) plan(now time.Time, targets []store.PushTarget, open map[string]airlock.Request) ([]job, time.Time) {
	var next time.Time
	openApps := map[string]app{}
	canPushOpen := false
	for _, t := range targets {
		for _, pr := range p.presence[t.SessionID] {
			if !fresh(pr, now) {
				continue
			}
			a := openApps[t.SessionID]
			if pr.foreground {
				if !a.foreground || pr.since.Before(a.since) {
					a.since = pr.since
				}
				a.foreground = true
			}
			openApps[t.SessionID] = a
			canPushOpen = canPushOpen || t.Sub != nil
			next = earlier(next, pr.at.Add(presenceTTL))
		}
	}

	active := map[string][]string{} // agent -> requests not shown in the foreground
	due := map[route]store.PushSub{}
	for id, it := range p.items {
		if _, ok := open[id]; !it.known || open != nil && !ok {
			continue
		}
		seen, wait := foreground(it, openApps, now)
		if seen {
			// When the focus is lost, the staging starts over.
			it.base = time.Time{}
			continue
		}
		if !wait.IsZero() {
			next = earlier(next, wait)
			continue
		}
		if it.base.IsZero() {
			it.base, it.everyone, it.dirty = now, !canPushOpen, true
		}
		if !it.fetched {
			continue
		}
		active[it.agent] = append(active[it.agent], id)
		for _, t := range targets {
			if t.Sub == nil {
				continue
			}
			r := route{it.agent, device(t.Sub)}
			if it.sent[r.device] {
				continue
			}
			at := it.base
			if _, open := openApps[t.SessionID]; !it.everyone && !open {
				at = at.Add(SecondStage)
			}
			if l, ok := p.last[r]; ok && l.Add(agentLimit).After(at) {
				at = l.Add(agentLimit)
			}
			if now.Before(at) {
				next = earlier(next, at)
			} else {
				due[r] = *t.Sub
			}
		}
	}

	var jobs []job
	for r, sub := range due {
		j := job{route: r, sub: sub}
		// Opening the notification shows everything, so all open requests of the agent count as reported.
		for _, id := range active[r.agent] {
			it := p.items[id]
			if it.sent[r.device] {
				continue
			}
			j.ids = append(j.ids, id)
			left := maxTTL
			if !it.expires.IsZero() {
				left = min(left, it.expires.Sub(now))
			}
			j.ttl = max(j.ttl, left, time.Second)
		}
		jobs = append(jobs, j)
	}
	return jobs, next
}
