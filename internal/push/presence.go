package push

import (
	"context"
	"log/slog"
	"maps"
	"time"
)

type presence struct {
	at, since  time.Time // since: in the foreground without a break since then
	foreground bool
}

// app sums up the fresh tabs of a session.
type app struct {
	foreground bool
	since      time.Time
}

// Presence is a heartbeat of an open tab. sessionID is the public session ID, because an app without a push
// subscription can be in the foreground too. The page picks tabID at random when it loads; the session is in
// the foreground as soon as any fresh tab is.
func (p *Pusher) Presence(sessionID, tabID string, foreground bool, now time.Time) {
	if len(tabID) > maxTabID {
		return
	}
	p.mu.Lock()
	old := p.presence[sessionID][tabID]
	if now.Before(old.at) {
		p.mu.Unlock()
		return
	}
	for id, tabs := range p.presence {
		maps.DeleteFunc(tabs, func(_ string, pr presence) bool { return !fresh(pr, now) })
		if len(tabs) == 0 {
			delete(p.presence, id)
		}
	}
	n := presence{at: now, since: now, foreground: foreground}
	if foreground && old.foreground && fresh(old, now) {
		n.since = old.since
	}
	tabs := p.presence[sessionID]
	if tabs == nil {
		tabs = map[string]presence{}
		p.presence[sessionID] = tabs
	}
	tabs[tabID] = n
	if len(tabs) > maxTabs {
		oldest := tabID
		for id, pr := range tabs {
			if pr.at.Before(tabs[oldest].at) {
				oldest = id
			}
		}
		delete(tabs, oldest)
	}
	p.mu.Unlock()
	p.wake()
}

func fresh(pr presence, now time.Time) bool { return now.Sub(pr.at) < presenceTTL }

// Seen confirms that this session's app shows the request.
func (p *Pusher) Seen(sessionID, requestID string) {
	if requestID == "" || len(requestID) > maxRequestID {
		return
	}
	p.mu.Lock()
	it := p.items[requestID]
	if it != nil && it.seen[sessionID] || it == nil && len(p.items) >= maxItems {
		p.mu.Unlock()
		return
	}
	p.item(requestID).seen[sessionID] = true
	p.mu.Unlock()
	if err := p.st.MarkSeen(context.Background(), requestID, sessionID); err != nil {
		slog.Error("Push: confirmation not saved", "err", err)
	}
	p.wake()
}

// Forget drops the presence of an ended session at once instead of after 10 s.
func (p *Pusher) Forget(sessionID string) {
	p.mu.Lock()
	delete(p.presence, sessionID)
	p.mu.Unlock()
	p.wake()
}

// foreground returns seen if an app in the foreground shows the request; otherwise until when to wait for a
// confirmation (zero: not at all).
func foreground(it *item, openApps map[string]app, now time.Time) (seen bool, wait time.Time) {
	for session, a := range openApps {
		if !a.foreground {
			continue
		}
		if it.seen[session] {
			return true, time.Time{}
		}
		from := it.added
		if a.since.After(from) {
			from = a.since
		}
		if until := from.Add(seenGrace); now.Before(until) && until.After(wait) {
			wait = until
		}
	}
	return false, wait
}
