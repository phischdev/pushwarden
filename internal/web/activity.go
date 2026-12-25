package web

import (
	"context"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/store"
)

// ActivitySource: Airlocks Audit-Log (Reiter „Log“). airlock.Client erfüllt es.
type ActivitySource interface {
	AuditPage(ctx context.Context, before int64, limit int) (rows []airlock.AuditRow, end bool, err error)
	AuditCalls(ctx context.Context, requestIDs []string) ([]airlock.AuditRow, error)
}

const (
	// decisionRows: Wardens eigene Entscheidungen dazu. Zu wenige, und Freigaben des Nutzers sähen aus wie automatische.
	decisionRows = 5000
	// matchSlack: Spielraum, mit dem eine Entscheidung in Warden einem Aufruf in Airlock zugeordnet wird.
	matchSlack = 5 * time.Second
	// minWait: Schneller entscheidet kein Mensch, mit Push und Passkey schon gar nicht.
	minWait = 500 * time.Millisecond
)

// activityView: ein Aufruf (oder ein Ereignis, log_events.go), wie der Reiter „Log“ ihn zeigt.
type activityView struct {
	// Pos: erste Zeile im Audit-Log, bei einer Folge die des ältesten Aufrufs; fehlt bei Ereignissen. Ordnet die Seiten.
	Pos    int64     `json:"pos,omitempty"`
	ID     string    `json:"id"`
	At     time.Time `json:"at"`
	Agent  string    `json:"agent"`
	Tool   string    `json:"tool"`
	Reason string    `json:"reason,omitempty"`
	// Outcome: allowed, approved, denied, blocked, error, timeout, aborted, running, waiting;
	// bei einem Ereignis dessen Text.
	Outcome string `json:"outcome"`
	// Kind: die Filter-Pill, zu der das Ergebnis gehört (kinds).
	Kind       string `json:"kind"`
	DurationMS int64  `json:"duration_ms,omitempty"`
	// By: das Gerät, mit dem in Warden entschieden wurde; leer, wenn Airlock allein entschied.
	By string `json:"by,omitempty"`
	// Who und What wie im Bedienfeld, von breit nach eng; Chosen nur, wenn in Warden entschieden wurde.
	Who    []crumbView `json:"who"`
	What   []crumbView `json:"what"`
	Chosen *chosenView `json:"chosen,omitempty"`
	// Rule: der Satz der Regel, die ohne Rückfrage entschieden hat.
	Rule   string `json:"rule,omitempty"`
	ruleID string
	// Burst: Diese Zeile steht für viele gleichartige Aufrufe.
	Burst *burstView `json:"burst,omitempty"`
	// Args: die Parameter, gekürzt; fehlt, wenn es keine gibt.
	Args *argsView `json:"args,omitempty"`
	// Covered: Unterschritte, älteste zuerst: Aufrufe, die dieser ausgelöst hat (Aufrufkette), und was ein Login
	// gedeckt hat (log_covered.go). Sie können selbst Unterschritte haben.
	Covered []activityView `json:"covered,omitempty"`
	// Receipt: Dieser Unterschritt hat den Beleg seines Logins eingelöst (das Passwort gelesen).
	Receipt   bool `json:"receipt,omitempty"`
	coveredBy string
	causedBy  string
}

func (a *App) activity(w http.ResponseWriter, r *http.Request) {
	src, ok := a.cfg.Airlock.(ActivitySource)
	if !ok {
		writeJSON(w, http.StatusNotImplemented, apiError{"The log is not available here.", "internal"})
		return
	}
	q, ok := parseActivityQuery(r.URL.Query())
	if !ok {
		writeJSON(w, http.StatusBadRequest, apiError{"This page of the log doesn’t exist. Reload the log.", "internal"})
		return
	}
	decisions, err := a.cfg.Store.Log(r.Context(), decisionRows)
	if err != nil {
		a.fail(w, err)
		return
	}
	names, err := a.sessionNames(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	p, err := defaultPager.page(r.Context(), src, q, decisions, names)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.nameRules(r.Context(), p.Items)
	writeJSON(w, http.StatusOK, p)
}

// nameRules schreibt zu jeder automatischen Entscheidung, welche Regel es war. Gibt es sie nicht mehr, steht das da;
// lassen sich die Regeln nicht lesen, bleibt das Log trotzdem brauchbar.
func (a *App) nameRules(ctx context.Context, items []activityView) {
	if !slices.ContainsFunc(items, func(v activityView) bool { return v.ruleID != "" }) {
		return
	}
	src, ok := a.cfg.Airlock.(RuleSource)
	if !ok {
		return
	}
	list, err := src.Rules(ctx)
	if err != nil {
		return
	}
	for i := range items {
		if items[i].ruleID == "" {
			continue
		}
		items[i].Rule = "A rule that no longer exists."
		if g := slices.IndexFunc(list, func(g airlock.Rule) bool { return g.ID == items[i].ruleID }); g >= 0 {
			items[i].Rule = strings.TrimSuffix(ruleText(list[g], ""), limitedTime) + "."
		}
	}
}

func (a *App) sessionNames(ctx context.Context) (map[string]string, error) {
	ss, err := a.cfg.Store.Sessions(ctx, a.now())
	if err != nil {
		return nil, err
	}
	names := make(map[string]string, len(ss))
	for _, s := range ss {
		names[s.ID] = s.Name
	}
	return names, nil
}

type call struct {
	rows []airlock.AuditRow // aufsteigend nach ID
}

func (c call) first() airlock.AuditRow { return c.rows[0] }

// groupCalls fasst die Zeilen je RequestID zu Aufrufen zusammen, neueste zuerst.
func groupCalls(rows []airlock.AuditRow) []call {
	groups := map[string]*call{}
	for _, r := range rows {
		key := r.RequestID
		if key == "" {
			key = "row:" + strconv.FormatInt(r.ID, 10)
		}
		if groups[key] == nil {
			groups[key] = &call{}
		}
		groups[key].rows = append(groups[key].rows, r)
	}
	calls := make([]call, 0, len(groups))
	for _, g := range groups {
		sort.Slice(g.rows, func(i, j int) bool { return g.rows[i].ID < g.rows[j].ID })
		calls = append(calls, *g)
	}
	sort.Slice(calls, func(i, j int) bool { return calls[i].first().ID > calls[j].first().ID })
	return calls
}

// buildActivity macht aus den Zeilen Einträge und ordnet Entscheidungen aus Wardens eigenem Log zu (gleicher
// Agent, gleiches Werkzeug, Zeit im Aufruf).
func buildActivity(rows []airlock.AuditRow, decisions []store.LogEntry, names map[string]string) []activityView {
	calls := groupCalls(rows)
	decided := matchDecisions(calls, decisions)
	out := make([]activityView, 0, len(calls))
	for i, c := range calls {
		first := c.first()
		v := activityView{ID: callID(first), Pos: first.ID, At: first.At.UTC(), Agent: short(first.AgentID, nameLimit), Tool: short(pathText(first.Display()), nameLimit),
			Who: whoPath(first.AgentID, ""), What: whatPath(first.Display())}
		login := airlock.Login{}
		for _, r := range c.rows {
			if r.Login != login && r.Login != (airlock.Login{}) {
				login = r.Login
				v.What = loginPath(first.Tool, login)
			}
			if r.CoveredBy != "" {
				v.coveredBy, v.Receipt = r.CoveredBy, true
			}
			if r.CausedBy != "" {
				v.causedBy = r.CausedBy
			}
			if v.Args == nil && len(r.Args) > 0 {
				if a := logArgs(r.Args); len(a.Fields) > 0 {
					v.Args = &a
				}
			}
			if r.Reason != "" && !withoutReason(r.Reason) {
				v.Reason = short(r.Reason, textLimit)
			}
			if r.DurationMS > 0 {
				v.DurationMS = r.DurationMS
			}
		}
		v.Outcome = outcome(c)
		v.ruleID = c.rule()
		if d, ok := decided[i]; ok {
			e := decisions[d]
			if name, ok := names[e.SessionID]; ok {
				v.By = name
			} else {
				v.By = "ended session"
			}
			choose(&v, e, login, first.Path)
			switch {
			case approvedResult(e.Result) && (v.Outcome == "allowed" || v.Outcome == "running"):
				if v.Outcome == "allowed" {
					v.Outcome = "approved"
				}
			case deniedResult(e.Result) && v.Outcome == "blocked":
				v.Outcome = "denied"
			}
		}
		v.Kind = kindOf(v.Outcome)
		out = append(out, v)
	}
	return out
}

func callID(r airlock.AuditRow) string {
	if r.RequestID != "" {
		return r.RequestID
	}
	return "row-" + strconv.FormatInt(r.ID, 10)
}

// outcome liest das Ende eines Aufrufs aus Airlocks Zeilen.
func outcome(c call) string {
	seen := map[string]bool{}
	for _, r := range c.rows {
		seen[r.Result] = true
	}
	switch {
	case seen["error"]:
		return "error"
	case seen["success"]:
		return "allowed"
	case seen["hitl_timeout"]:
		return "timeout"
	case seen["hitl_disconnected"]:
		return "aborted"
	case seen["hitl_denied"], seen["denied"], seen["command_policy_denied"], seen["arg_policy_denied"],
		seen["injection_detected"], seen["injection_detected_args"], seen["injection_detected_response"], seen["canary_leaked"]:
		return "blocked"
	case seen["dispatched"]:
		return "running"
	default:
		return "waiting"
	}
}

// settled: wann Airlock nach dem Warten weitergemacht hat (ausgeführt oder abgewiesen).
func (c call) settled() (time.Time, bool) {
	for _, r := range c.rows {
		switch r.Result {
		case "received", "hitl_pending", "command_policy_ask":
		default:
			return r.At, true
		}
	}
	return time.Time{}, false
}

// rulePrefix: So nennt Airlock im Audit-Log die Regel, die einen Aufruf ohne Rückfrage entschieden hat.
const rulePrefix = "rule:"

// approval: unter dieser ID hat der Aufruf auf eine Entscheidung gewartet.
func (c call) approval() string {
	for _, r := range c.rows {
		if r.Approval != "" && !strings.HasPrefix(r.Approval, rulePrefix) {
			return r.Approval
		}
	}
	return ""
}

// rule: die ID der Regel, die den Aufruf entschieden hat.
func (c call) rule() string {
	for _, r := range c.rows {
		if id, ok := strings.CutPrefix(r.Approval, rulePrefix); ok {
			return id
		}
	}
	return ""
}

// matchDecisions ordnet Entscheidungen ihren Aufrufen zu, über die ID der Freigabe-Anfrage. Ergebnis: Aufruf ->
// Entscheidung. Aufrufe aus Airlock-Versionen vor dem Patch list-rules nennen diese ID nicht. Für sie zählt die Zeit: Sie müssen gewartet
// haben und am dichtesten an der Entscheidung weitergelaufen sein.
func matchDecisions(calls []call, ds []store.LogEntry) map[int]int {
	out, byID := map[int]int{}, map[string]int{}
	var old []int // Aufrufe ohne ID, die gewartet haben
	for i, c := range calls {
		if id := c.approval(); id != "" {
			byID[id] = i
		} else if t, ok := c.settled(); ok && c.rule() == "" && t.Sub(c.first().At) >= minWait {
			old = append(old, i)
		}
	}
	for d, e := range ds {
		if !approvedResult(e.Result) && !deniedResult(e.Result) {
			continue
		}
		if i, ok := byID[e.RequestID]; ok && e.RequestID != "" {
			if _, taken := out[i]; !taken { // die neueste Entscheidung zählt
				out[i] = d
			}
			continue
		}
		best, dist := -1, matchSlack+1
		for _, i := range old {
			first := calls[i].first()
			if _, taken := out[i]; taken || first.Tool != e.Tool || first.AgentID != e.Agent || first.At.After(e.At.Add(time.Second)) {
				continue
			}
			t, _ := calls[i].settled()
			if x := t.Sub(e.At).Abs(); x < dist {
				best, dist = i, x
			}
		}
		if best >= 0 {
			out[best] = d
		}
	}
	return out
}

// Frühe Versionen von Warden haben Ergebnisse deutsch protokolliert; beide Fassungen zählen.
func approvedResult(s string) bool {
	return strings.HasPrefix(s, "approved") || s == "approving" ||
		strings.HasPrefix(s, "freigegeben") || s == "mitfreigegeben" || s == "wird freigegeben"
}

func deniedResult(s string) bool {
	return strings.HasPrefix(s, "denied") || s == "blocked along" || strings.HasPrefix(s, "abgelehnt") || s == "mitgesperrt"
}
