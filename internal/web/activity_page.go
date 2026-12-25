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

// Seiten für den Reiter „Log“. Ein Aufruf besteht aus mehreren Zeilen im Audit-Log und gehört auf die Seite, auf
// der seine erste Zeile liegt. Geschnitten wird nur, wo keine zusammengefasste Folge hindurchläuft. So fehlt nichts,
// nichts steht doppelt da, und jede Seite lässt sich allein aus ihrem Cursor berechnen.

// cursor: Grenze zwischen zwei Seiten, jeweils ausschließlich. ID gilt für Aufrufe (erste Zeile im Audit-Log), At in
// Millisekunden für Ereignisse aus Wardens eigenem Protokoll, die keine solche ID haben.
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

// pager: wie viel eine Seite zeigt und wie viel sie dafür höchstens liest.
type pager struct {
	items  int // so viele Einträge soll eine Seite mindestens haben
	chunk  int // so viele Zeilen liest der erste Schritt, jeder weitere das Doppelte
	budget int // nach so vielen Zeilen ist Schluss, auch wenn die Seite leer bleibt
}

var defaultPager = pager{items: 50, chunk: 200, budget: 4000}

// activityPage: die Antwort an die Seite.
type activityPage struct {
	Items []activityView `json:"items"`
	// Next: damit geht es weiter; leer, wenn das Log zu Ende ist. Since: bis dahin wurde gelesen.
	Next  string     `json:"next,omitempty"`
	Since *time.Time `json:"since,omitempty"`
	More  int        `json:"more,omitempty"` // nur bei einer aufgeklappten Folge: so viele Aufrufe fehlen in der Liste
}

// auditLog sammelt Zeilen, ohne eine doppelt zu halten.
type auditLog struct {
	src    ActivitySource
	rows   []airlock.AuditRow
	seen   map[int64]bool
	asked  map[string]bool // RequestIDs, deren Zeilen schon vollständig geholt sind
	covers map[string]bool // Logins, zu denen schon geholt ist, was sie gedeckt haben
	caused map[string]bool // Aufrufe, zu denen schon geholt ist, was sie ausgelöst haben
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

// complete holt Zeilen nach, die außerhalb des gelesenen Stücks liegen: den Anfang eines Aufrufs und, wenn nicht
// von ganz oben gelesen wurde, das Ende. Eine Anfrage darf einen Tag lang warten, dazwischen können tausende Zeilen liegen.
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

// page liest so lange weiter zurück, bis die Seite voll ist und sauber endet, das Log aufhört oder das Budget
// verbraucht ist.
func (p pager) page(ctx context.Context, src ActivitySource, q activityQuery, decisions []store.LogEntry, names map[string]string) (activityPage, error) {
	cur, top := q.Before, q.Before == newest
	events := eventsBefore(buildEvents(decisions, names), cur, q)
	if q.Kind == kindEvent {
		// Steht alles in Wardens eigenem Protokoll, Airlock wird dafür nicht gebraucht.
		return p.eventPage(events, cur), nil
	}
	l := &auditLog{src: src, seen: map[int64]bool{}, asked: map[string]bool{}, covers: map[string]bool{}, caused: map[string]bool{}}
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

// eventsBefore: was an Ereignissen unter der Grenze liegt und zur Frage passt, neueste zuerst.
func eventsBefore(events []activityView, cur cursor, q activityQuery) []activityView {
	return slices.DeleteFunc(events, func(v activityView) bool { return v.At.UnixMilli() >= cur.At || !q.match(v) })
}

// eventPage: Ereignisse derselben Millisekunde bleiben zusammen, sonst verlöre der Cursor eines davon.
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
