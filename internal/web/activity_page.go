package web

import (
	"context"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/store"
)

// Pages for the Log tab. A call consists of several rows in the audit log and belongs to the page that holds its
// first row. Pages are cut only where no folded run crosses. So nothing is missing or shown twice, and every page
// can be computed from its cursor alone.

// cursor: border between two pages, exclusive. ID is for calls (first row in the audit log), At in milliseconds
// for events from Warden's own log, which have no such ID.
type cursor struct{ ID, At int64 }

var newest = cursor{airlock.AuditNewest, math.MaxInt64}

func (c cursor) String() string {
	return strconv.FormatInt(c.ID, 10) + "-" + strconv.FormatInt(c.At, 10)
}

func parseCursor(s string) (cursor, bool) {
	if s == "" {
		return newest, true
	}
	a, b, ok := strings.Cut(s, "-")
	id, err1 := strconv.ParseInt(a, 10, 64)
	at, err2 := strconv.ParseInt(b, 10, 64)
	return cursor{id, at}, ok && err1 == nil && err2 == nil && id >= 0 && id <= airlock.AuditNewest && at >= 0
}

// pager: how much a page shows and how much it may read for that.
type pager struct {
	items  int // a page should have at least this many entries
	chunk  int // rows read in the first step; every further step reads twice as many
	budget int // stop after this many rows, even if the page stays empty
}

var defaultPager = pager{items: 50, chunk: 200, budget: 4000}

type activityPage struct {
	Items []activityView `json:"items"`
	// Next: continue from here; empty at the end of the log. Since: the log was read back to this time.
	Next  string     `json:"next,omitempty"`
	Since *time.Time `json:"since,omitempty"`
	More  int        `json:"more,omitempty"` // only for an unfolded run: how many calls are missing from the list
}

// auditLog collects rows without keeping any twice.
type auditLog struct {
	src    ActivitySource
	rows   []airlock.AuditRow
	seen   map[int64]bool
	asked  map[string]bool // RequestIDs whose rows are already complete
	covers map[string]bool // logins whose covered calls were already fetched
	caused map[string]bool // calls whose follow-up calls were already fetched
	sought map[string]bool // causes that were already looked up
	lowest airlock.AuditRow
	end    bool
}

func (l *auditLog) add(rows []airlock.AuditRow) {
	for _, r := range rows {
		if !l.seen[r.ID] {
			l.seen[r.ID] = true
			l.rows = append(l.rows, r)
		}
	}
}

func (l *auditLog) read(ctx context.Context, before int64, n int) error {
	rows, end, err := l.src.AuditPage(ctx, before, n)
	if err != nil {
		return err
	}
	l.add(rows)
	l.end = end || len(rows) == 0
	if len(rows) > 0 {
		l.lowest = rows[len(rows)-1]
	}
	return nil
}

// complete fetches rows outside the part read so far: the start of a call and, unless reading began at the very
// top, its end. A request may wait for a day, with thousands of rows in between.
func (l *auditLog) complete(ctx context.Context, fromTop bool) error {
	var ids []string
	for _, c := range groupCalls(l.rows) {
		id := c.first().RequestID
		if id == "" || l.asked[id] {
			continue
		}
		o := outcome(c)
		if (!l.end && c.first().Result != "received") || (!fromTop && (o == "waiting" || o == "running")) {
			ids = append(ids, id)
			l.asked[id] = true
		}
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := l.src.AuditCalls(ctx, ids)
	l.add(rows)
	return err
}

// page keeps reading back until the page is full and ends cleanly, the log ends, or the budget is used up.
func (p pager) page(ctx context.Context, src ActivitySource, q activityQuery, decisions []store.LogEntry, names map[string]string) (activityPage, error) {
	cur, top := q.Before, q.Before == newest
	events := eventsBefore(buildEvents(decisions, names), cur, q)
	if q.Kind == kindEvent {
		// Events are all in Warden's own log, so Airlock is not needed.
		return p.eventPage(events, cur), nil
	}
	l := &auditLog{src: src, seen: map[int64]bool{}, asked: map[string]bool{}, covers: map[string]bool{}, caused: map[string]bool{}, sought: map[string]bool{}}
	before, n, read := cur.ID, p.chunk, 0
	want := p.items
	if q.Burst != "" {
		want = 1
	}
	for {
		if err := l.read(ctx, before, n); err != nil {
			return activityPage{}, err
		}
		if err := l.complete(ctx, top); err != nil {
			return activityPage{}, err
		}
		if err := l.related(ctx); err != nil {
			return activityPage{}, err
		}
		if err := l.chains(ctx); err != nil {
			return activityPage{}, err
		}
		read += n
		before, n = l.lowest.ID, min(2*n, p.budget)
		low := l.lowest
		if l.end {
			low = airlock.AuditRow{}
		}
		all := nest(buildActivity(l.rows, decisions, names))
		calls := slices.DeleteFunc(all, func(v activityView) bool { return v.Pos >= cur.ID || v.Pos < low.ID })
		c := newCut(calls, q, low.At, l.end)
		at, ok := c.after(want)
		if !ok {
			if read < p.budget {
				continue
			}
			at = c.last()
		}
		if q.Burst != "" {
			return c.burst(q.Burst), nil
		}
		return finishPage(c, at, low, cur, events), nil
	}
}

func finishPage(c cut, at int, low airlock.AuditRow, cur cursor, events []activityView) activityPage {
	out := activityPage{Items: c.items(at)}
	var next cursor
	switch {
	case at < len(c.calls):
		next = cursor{c.calls[at-1].Pos, c.calls[at-1].At.UnixMilli()}
	case !c.end:
		next = cursor{low.ID, low.At.UnixMilli()}
	}
	if next != (cursor{}) {
		next.At = min(next.At, cur.At)
		since := time.UnixMilli(next.At).UTC()
		out.Next, out.Since = next.String(), &since
		events = slices.DeleteFunc(events, func(v activityView) bool { return v.At.UnixMilli() < next.At })
	}
	out.Items = mergeEvents(out.Items, events)
	return out
}

// eventsBefore: the events below the border that match the query, newest first.
func eventsBefore(events []activityView, cur cursor, q activityQuery) []activityView {
	return slices.DeleteFunc(events, func(v activityView) bool { return v.At.UnixMilli() >= cur.At || !q.match(v) })
}

// eventPage: events of the same millisecond stay together, or the cursor would lose one of them.
func (p pager) eventPage(events []activityView, cur cursor) activityPage {
	n := min(p.items, len(events))
	for n > 0 && n < len(events) && events[n].At.Equal(events[n-1].At) {
		n++
	}
	out := activityPage{Items: events[:n]}
	if n < len(events) {
		at := events[n-1].At
		out.Next, out.Since = cursor{cur.ID, at.UnixMilli()}.String(), &at
	}
	return out
}
