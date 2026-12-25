package web

import (
	"net/url"
	"slices"
	"strings"
	"time"
)

// Selection for the Log tab: filter, search and folding (pages: activity_page.go). All on the server, so the
// search reaches more than what is on the page.

const (
	// burstMin calls with at most burstGap between them become one row.
	burstMin = 5
	burstGap = 10 * time.Second
	// burstCalls: an unfolded row shows at most this many calls.
	burstCalls = 500
	burstAreas = 3
)

// activityQuery: what the page wants to see.
type activityQuery struct {
	Kind   string   // filter pill, empty = all
	You    bool     // only what the user decided
	Words  []string // all must occur
	Before cursor   // only what lies before it
	Burst  string   // ID of a folded row: only its calls, one by one
}

func parseActivityQuery(v url.Values) (activityQuery, bool) {
	before, ok := parseCursor(v.Get("before"))
	return activityQuery{Kind: v.Get("kind"), You: v.Get("you") == "1", Burst: v.Get("burst"), Before: before,
		Words: strings.Fields(strings.ToLower(short(v.Get("q"), nameLimit)))}, ok
}

// kinds maps every outcome to exactly one pill. “Auto” means a rule decided, not the user.
var kinds = map[string]string{
	"approved": "approved", "allowed": "auto-approved", "denied": "denied", "blocked": "auto-blocked",
	"error": "failed", "timeout": "failed", "aborted": "failed", "running": "open", "waiting": "open",
}

func kindOf(outcome string) string {
	if k := kinds[outcome]; k != "" {
		return k
	}
	return "open" // unknown outcomes should stand out, not disappear
}

func (q activityQuery) match(v activityView) bool {
	if !q.selects(v, false) {
		return false
	}
	if len(q.Words) == 0 {
		return true
	}
	text := searchText(v)
	for _, w := range q.Words {
		if !strings.Contains(text, w) {
			return false
		}
	}
	return true
}

// selects: the call or a step below it passes the filters. Below a call it is normal to be let through, so
// “auto-approved” does not count there.
func (q activityQuery) selects(v activityView, below bool) bool {
	kind := q.Kind == "" || v.Kind == q.Kind && !(below && v.Kind == "auto-approved")
	if kind && (!q.You || v.By != "") {
		return true
	}
	return slices.ContainsFunc(v.Covered, func(c activityView) bool { return q.selects(c, true) })
}

// searchText: who, what, reason, outcome and device, also of the steps below. Of the arguments only the entry and
// website of a login are searched; others may contain secrets.
func searchText(v activityView) string {
	parts := []string{v.Agent, v.Tool, v.Reason, v.Outcome, v.Kind, v.By}
	for _, c := range append(append([]crumbView{}, v.Who...), v.What...) {
		parts = append(parts, c.Label)
	}
	if v.Chosen != nil {
		parts = append(parts, v.Chosen.Time, v.Chosen.Text)
	}
	for _, c := range v.Covered {
		parts = append(parts, searchText(c))
	}
	return strings.ToLower(strings.Join(parts, "\n"))
}

// burstView: many similar calls in one row.
type burstView struct {
	Count int `json:"count"`
	// Open: the start lies before the part read so far, so there are at least Count.
	Open   bool  `json:"open,omitempty"`
	SpanMS int64 `json:"span_ms"`
	// From: a page from here starts exactly with this run, for unfolding.
	From string `json:"from"`
	// Areas: the first areas, if the calls have no common path.
	Areas     []string `json:"areas"`
	MoreAreas int      `json:"more_areas,omitempty"`
}

// foldable: only what a rule decided. The user's own decisions, errors and open calls always stay separate.
func foldable(v activityView) bool {
	return v.By == "" && len(v.Covered) == 0 && (v.Kind == "auto-approved" || v.Kind == "auto-blocked")
}

// fold turns a run into one row. Its ID is that of the oldest call, which stays the same when new calls join.
func fold(g []activityView, open bool) activityView {
	first, last := g[len(g)-1], g[0]
	b := &burstView{Count: len(g), Open: open, SpanMS: last.At.Sub(first.At).Milliseconds(),
		From: cursor{last.Pos + 1, last.At.UnixMilli() + 1}.String()}
	seen := map[string]bool{}
	for _, v := range g {
		area := v.What[0].Label
		if seen[area] {
			continue
		}
		seen[area] = true
		if len(b.Areas) < burstAreas {
			b.Areas = append(b.Areas, area)
		} else {
			b.MoreAreas++
		}
	}
	rule := first.ruleID
	if slices.ContainsFunc(g, func(v activityView) bool { return v.ruleID != rule }) {
		rule = "" // different rules, so the row names none
	}
	return activityView{ruleID: rule, ID: first.ID, Pos: first.Pos, At: last.At, Agent: last.Agent, Outcome: last.Outcome, Kind: last.Kind, Who: last.Who, What: commonPath(g), Burst: b}
}

// commonPath: the common start of all paths, empty if the areas differ.
func commonPath(vs []activityView) []crumbView {
	p := vs[0].What
	for _, v := range vs[1:] {
		n := 0
		for n < len(p) && n < len(v.What) && p[n].Label == v.What[n].Label {
			n++
		}
		p = p[:n]
	}
	return append([]crumbView{}, p...)
}
