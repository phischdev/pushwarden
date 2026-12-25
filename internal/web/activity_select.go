package web

import (
	"net/url"
	"slices"
	"strings"
	"time"
)

// Auswahl für den Reiter „Log“: Filter, Suche und Zusammenfassen (Seiten: activity_page.go). Alles auf dem Server, damit
// die Suche mehr erreicht als das, was gerade auf der Seite steht.

const (
	// burstMin Aufrufe mit höchstens burstGap Abstand werden eine Zeile.
	burstMin = 5
	burstGap = 10 * time.Second
	// burstCalls: so viele Aufrufe zeigt eine aufgeklappte Zeile höchstens.
	burstCalls = 500
	burstAreas = 3
)

// activityQuery: was die Seite sehen will.
type activityQuery struct {
	Kind   string   // Filter-Pill, leer = alle
	You    bool     // nur, was der Nutzer entschieden hat
	Words  []string // müssen alle vorkommen
	Before cursor   // nur, was davor liegt
	Burst  string   // ID einer zusammengefassten Zeile: nur deren Aufrufe, einzeln
}

func parseActivityQuery(v url.Values) (activityQuery, bool) {
	before, ok := parseCursor(v.Get("before"))
	return activityQuery{Kind: v.Get("kind"), You: v.Get("you") == "1", Burst: v.Get("burst"), Before: before,
		Words: strings.Fields(strings.ToLower(short(v.Get("q"), nameLimit)))}, ok
}

// kinds ordnet jedes Outcome genau einer Pill zu. „Auto“ heißt: eine Regel hat entschieden, nicht der Nutzer.
var kinds = map[string]string{
	"approved": "approved", "allowed": "auto-approved", "denied": "denied", "blocked": "auto-blocked",
	"error": "failed", "timeout": "failed", "aborted": "failed", "running": "open", "waiting": "open",
}

func kindOf(outcome string) string {
	if k := kinds[outcome]; k != "" {
		return k
	}
	return "open" // Unbekanntes soll auffallen, nicht verschwinden
}

func (q activityQuery) match(v activityView) bool {
	if q.Kind != "" && v.Kind != q.Kind && !troubled(v.Covered, q.Kind) || q.You && v.By == "" {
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

// troubled: Unter einem Login steht etwas mit diesem Ergebnis. Durchgelassen zu werden ist dort der Normalfall und zählt nicht.
func troubled(covered []activityView, kind string) bool {
	return kind != "auto-approved" && slices.ContainsFunc(covered, func(v activityView) bool { return v.Kind == kind || troubled(v.Covered, kind) })
}

// searchText: Who, What, Begründung, Ergebnis und Gerät, auch von allem, was ein Login gedeckt hat. Andere Argumente als Eintrag und Webseite eines Logins stehen nicht darin, sie können Geheimes
// enthalten (und kommen gar nicht erst aus dem Airlock-Client heraus).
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

// burstView: viele gleichartige Aufrufe in einer Zeile.
type burstView struct {
	Count int `json:"count"`
	// Open: Der Anfang liegt vor dem gelesenen Stück, es sind also mindestens Count.
	Open   bool  `json:"open,omitempty"`
	SpanMS int64 `json:"span_ms"`
	// From: Damit beginnt die Seite genau bei dieser Folge, zum Aufklappen.
	From string `json:"from"`
	// Areas: die ersten Bereiche, falls die Aufrufe keinen gemeinsamen Pfad haben.
	Areas     []string `json:"areas"`
	MoreAreas int      `json:"more_areas,omitempty"`
}

// foldable: Nur was eine Regel entschieden hat. Eigene Entscheidungen des Nutzers, Fehler und Offenes bleiben
// immer einzeln stehen.
func foldable(v activityView) bool {
	return v.By == "" && len(v.Covered) == 0 && (v.Kind == "auto-approved" || v.Kind == "auto-blocked")
}

// fold macht aus einer Folge eine Zeile. Ihre ID ist die des ältesten Aufrufs: Die bleibt, wenn neue dazukommen.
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
		rule = "" // verschiedene Regeln, dann nennt die Zeile keine
	}
	return activityView{ruleID: rule, ID: first.ID, Pos: first.Pos, At: last.At, Agent: last.Agent, Outcome: last.Outcome, Kind: last.Kind, Who: last.Who, What: commonPath(g), Burst: b}
}

// commonPath: der gemeinsame Anfang aller Pfade, leer bei verschiedenen Bereichen.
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
