package web

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
	"github.com/phischdev/pushwarden/internal/store"
)

// auditStub antwortet wie Airlock mit dem Patch „audit-seiten“.
type auditStub struct {
	*fakeAirlock
	rows   []airlock.AuditRow // älteste zuerst, IDs lückenlos ab 1
	asks   int
	lookup int
}

func (s *auditStub) AuditPage(_ context.Context, before int64, limit int) ([]airlock.AuditRow, bool, error) {
	s.asks++
	var out []airlock.AuditRow
	for i := int(min(before-1, int64(len(s.rows)))) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, s.rows[i])
	}
	return out, len(out) < limit, nil
}

func (s *auditStub) AuditCalls(_ context.Context, ids []string) ([]airlock.AuditRow, error) {
	s.lookup += len(ids)
	var out []airlock.AuditRow
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	for _, r := range s.rows {
		if want[r.RequestID] {
			out = append(out, r)
		}
	}
	return out, nil
}

// randomLog: mehrere Agenten gleichzeitig, schnelle Folgen, Anfragen mit sehr langer Wartezeit, Aufrufe ohne
// Anfang, Zeilen ohne RequestID, dazu Entscheidungen und Ereignisse.
func randomLog(r *rand.Rand, calls int) ([]airlock.AuditRow, []store.LogEntry) {
	type line struct {
		ms  int64
		row airlock.AuditRow
	}
	var lines []line
	var log []store.LogEntry
	ms := int64(0)
	at := func(ms int64) time.Time { return logStart.Add(time.Duration(ms) * time.Millisecond) }
	for i := 0; i < calls; i++ {
		agent := []string{"agent-a", "claude-laptop", "codex"}[r.IntN(3)]
		n := 1
		if r.IntN(12) == 0 {
			n = 3 + r.IntN(40) // eine Folge
		}
		good := r.IntN(2) == 0
		for j := range n {
			ms += int64(1 + r.IntN([]int{20, 400, 30000}[r.IntN(3)]))
			id := fmt.Sprintf("c%d-%d", i, j)
			add := func(d int64, result string) {
				lines = append(lines, line{ms + d, airlock.AuditRow{AgentID: agent, Tool: fmt.Sprintf("tv/read:t%d", i%4), Result: result, RequestID: id}})
			}
			switch k := r.IntN(40); {
			case n > 1 && good || k < 22:
				add(0, "received")
				add(1, "dispatched")
				add(int64(2+r.IntN(3000)), "success")
			case n > 1 || k < 30:
				add(0, "received")
				add(1, "denied")
			case k < 34: // wartet lange auf den Nutzer
				wait := int64(5 + r.IntN(3_000_000))
				add(0, "received")
				add(1, "hitl_pending")
				lines[len(lines)-1].row.Approval = "p" + id
				add(wait, "dispatched")
				add(wait+50, "success")
				log = append(log, store.LogEntry{RequestID: "p" + id, At: at(ms + wait - 5), Agent: agent, Tool: fmt.Sprintf("tv/read:t%d", i%4), SessionID: "s", Level: "once", Result: "approved"})
			case k < 36:
				add(0, "received") // hängt noch
			case k < 38:
				add(0, "dispatched") // ohne Anfang
				add(int64(r.IntN(100000)), "error")
			default:
				id = ""
				add(0, "success")
			}
		}
		if r.IntN(10) == 0 {
			log = append(log, store.LogEntry{At: at(ms), Result: decide.ResultHalt}, store.LogEntry{At: at(ms), Result: decide.ResultResumed})
		}
	}
	slices.SortStableFunc(lines, func(a, b line) int { return int(a.ms - b.ms) })
	rows := make([]airlock.AuditRow, len(lines))
	for i, l := range lines {
		rows[i] = l.row
		rows[i].ID, rows[i].At = int64(i+1), at(l.ms)
	}
	slices.SortStableFunc(log, func(a, b store.LogEntry) int { return b.At.Compare(a.At) })
	return rows, log
}

func readAll(t *testing.T, p pager, src ActivitySource, q activityQuery, log []store.LogEntry) (items []activityView, pages int) {
	t.Helper()
	q.Before = newest
	for {
		got, err := p.page(t.Context(), src, q, log, nil)
		if err != nil {
			t.Fatal(err)
		}
		pages++
		items = append(items, got.Items...)
		if got.Next == "" {
			return items, pages
		}
		next, ok := parseCursor(got.Next)
		if !ok || next.ID > q.Before.ID || next.At > q.Before.At || next == q.Before || pages > 5000 {
			t.Fatalf("kommt nicht voran: %v nach %v", next, q.Before)
		}
		q.Before = next
	}
}

// Seite für Seite gelesen muss genau dasselbe dastehen wie in einem Stück: nichts fehlt, nichts doppelt, keine
// Folge zerrissen, jedes Ergebnis fertig, auch wenn es tausende Zeilen weiter oben steht.
func TestPagesEqualTheWholeLog(t *testing.T) {
	everything := pager{items: 1 << 30, chunk: 1 << 20, budget: 1 << 30}
	for seed := range uint64(15) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			r := rand.New(rand.NewPCG(seed, 1))
			rows, log := randomLog(r, 40+r.IntN(400))
			src := &auditStub{rows: rows}
			for _, q := range []activityQuery{{}, {Kind: "auto-approved"}, {Kind: "denied"}, {You: true}, {Kind: kindEvent}, {Words: []string{"agent-a", "t1"}}} {
				want, _ := readAll(t, everything, src, q, log)
				p := pager{items: 1 + r.IntN(30), chunk: 5 + r.IntN(60), budget: 1 << 20}
				got, pages := readAll(t, p, src, q, log)
				if a, b := asJSON(t, got), asJSON(t, want); a != b {
					t.Fatalf("seed %d, %+v, %+v, %d Seiten:\n%s", seed, q, p, pages, firstDiff(a, b))
				}
				for _, v := range got {
					if v.Burst == nil {
						continue
					}
					from, _ := parseCursor(v.Burst.From)
					open, err := p.page(t.Context(), src, activityQuery{Kind: q.Kind, You: q.You, Words: q.Words, Before: from, Burst: v.ID}, log, nil)
					if err != nil || len(open.Items) != v.Burst.Count {
						t.Fatalf("seed %d: aufgeklappt %d von %d, %v", seed, len(open.Items), v.Burst.Count, err)
					}
				}
			}
		})
	}
}

// Mit knappem Budget darf eine Folge geteilt werden und eine Seite leer sein, verlieren darf sie trotzdem nichts.
func TestTightBudgetLosesNothing(t *testing.T) {
	count := func(items []activityView) (n int) {
		for _, v := range items {
			if n++; v.Burst != nil {
				n += v.Burst.Count - 1
			}
		}
		return n
	}
	for seed := range uint64(15) {
		r := rand.New(rand.NewPCG(seed, 2))
		rows, log := randomLog(r, 200)
		src := &auditStub{rows: rows}
		for _, q := range []activityQuery{{}, {Kind: "auto-blocked"}, {Words: []string{"codex"}}} {
			want, _ := readAll(t, pager{items: 1 << 30, chunk: 1 << 20, budget: 1 << 30}, src, q, log)
			got, _ := readAll(t, pager{items: 20, chunk: 10, budget: 30}, src, q, log)
			if count(got) != count(want) {
				t.Fatalf("seed %d %+v: %d statt %d", seed, q, count(got), count(want))
			}
		}
	}
}

// Was oben dazukommt, während jemand nach unten scrollt, verschiebt die nächste Seite nicht.
func TestNewCallsDoNotShiftPages(t *testing.T) {
	rows, log := randomLog(rand.New(rand.NewPCG(7, 7)), 300)
	old := &auditStub{rows: rows[:len(rows)-200]}
	p := pager{items: 10, chunk: 50, budget: 4000}
	first, err := p.page(t.Context(), old, activityQuery{Before: newest}, log, nil)
	if err != nil || first.Next == "" {
		t.Fatal(err)
	}
	next, _ := parseCursor(first.Next)
	a, _ := p.page(t.Context(), &auditStub{rows: rows}, activityQuery{Before: next}, log, nil)
	b, _ := p.page(t.Context(), &auditStub{rows: rows}, activityQuery{Before: newest}, log, nil)
	ids := map[string]bool{}
	for _, v := range first.Items {
		ids[v.ID] = true
	}
	for _, v := range a.Items {
		if ids[v.ID] {
			t.Errorf("%s doppelt", v.ID)
		}
	}
	if b.Items[0].ID == first.Items[0].ID {
		t.Error("Der Test fügt oben nichts hinzu")
	}
}

// Die erste Seite liest nur ein kleines Stück, egal wie lang das Log ist.
func TestFirstPageReadsLittle(t *testing.T) {
	src := &auditStub{}
	for i := range 30000 {
		src.rows = append(src.rows, airlock.AuditRow{ID: int64(i + 1), At: logStart.Add(time.Duration(i/2) * time.Minute), AgentID: "a", Tool: "x/y:z",
			Result: []string{"received", "denied"}[i%2], RequestID: fmt.Sprint(i / 2)})
	}
	got, err := defaultPager.page(t.Context(), src, activityQuery{Before: newest}, nil, nil)
	if err != nil || len(got.Items) != 50 || src.asks != 1 || src.lookup != 0 || got.Next == "" {
		t.Errorf("%d Einträge, %d Anfragen, %d nachgeschlagen, %v", len(got.Items), src.asks, src.lookup, err)
	}
	// Eine Suche ohne Treffer hört nach dem Budget auf und sagt, wie weit sie kam.
	src.asks = 0
	got, err = defaultPager.page(t.Context(), src, activityQuery{Before: newest, Words: []string{"nirgends"}}, nil, nil)
	if err != nil || len(got.Items) != 0 || got.Next == "" || got.Since == nil || src.asks > 6 {
		t.Errorf("%+v, %d Anfragen, %v", got, src.asks, err)
	}
}

func TestActivityRoute(t *testing.T) {
	s := newSite(t, decide.Config{Rules: true})
	rows, _ := randomLog(rand.New(rand.NewPCG(3, 3)), 300)
	s.app.cfg.Airlock = &auditStub{fakeAirlock: s.al, rows: rows}
	p := parse[activityPage](t, s.b.want(200, "GET", "/api/activity", ""))
	if len(p.Items) < 50 || p.Next == "" {
		t.Fatalf("%d, %q", len(p.Items), p.Next)
	}
	if more := parse[activityPage](t, s.b.want(200, "GET", "/api/activity?before="+p.Next, "")); len(more.Items) == 0 || more.Items[0].ID == p.Items[0].ID {
		t.Error("zweite Seite")
	}
	for _, bad := range []string{"x", "1", "-1-5", "5--1", "9007199254740992-1", "1-2-3"} {
		if w := s.b.do("GET", "/api/activity?before="+bad, nil); w.Code != 400 {
			t.Errorf("%q: %d", bad, w.Code)
		}
	}
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func firstDiff(a, b string) string {
	i := 0
	for i < min(len(a), len(b)) && a[i] == b[i] {
		i++
	}
	cut := func(s string) string { return s[min(len(s), max(0, i-300)):min(len(s), i+200)] }
	return cut(a) + "\n───── statt ─────\n" + cut(b)
}
