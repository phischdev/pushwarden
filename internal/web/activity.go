package web

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/store"
)

// ActivitySource: Airlock's audit log, for the Log tab.
type ActivitySource interface {
	AuditPage(ctx context.Context, before int64, limit int) (rows []airlock.AuditRow, end bool, err error)
	AuditCalls(ctx context.Context, requestIDs []string) ([]airlock.AuditRow, error)
	// AuditCovered returns rows that name one of these logins in covered_by.
	AuditCovered(ctx context.Context, loginIDs []string) ([]airlock.AuditRow, error)
	// AuditCaused returns rows that name one of these calls in caused_by.
	AuditCaused(ctx context.Context, ids []string) ([]airlock.AuditRow, error)
}

const (
	// decisionRows: how many of Warden's own decisions are read. With too few, the user's approvals would look
	// automatic.
	decisionRows = 5000
	// matchSlack: tolerance when matching a decision in Warden to a call in Airlock.
	matchSlack = 5 * time.Second
	// minWait: no human decides faster, least of all with push and passkey.
	minWait = 500 * time.Millisecond
)

// activityView: one call (or an event, log_events.go) as the Log tab shows it.
type activityView struct {
	// Pos: first row in the audit log, for a burst that of its oldest call; missing for events. It orders the
	// pages.
	Pos    int64     `json:"pos,omitempty"`
	ID     string    `json:"id"`
	At     time.Time `json:"at"`
	Agent  string    `json:"agent"`
	Tool   string    `json:"tool"`
	Reason string    `json:"reason,omitempty"`
	// Outcome: allowed, approved, denied, blocked, error, timeout, aborted, running, waiting; for an event, its
	// text.
	Outcome string `json:"outcome"`
	// Kind: the filter pill the outcome belongs to (kinds).
	Kind       string `json:"kind"`
	DurationMS int64  `json:"duration_ms,omitempty"`
	// By: the device used to decide in Warden; empty if Airlock decided alone.
	By string `json:"by,omitempty"`
	// Who and What as in the panel, from broad to narrow; Chosen only if the decision was made in Warden.
	Who    []crumbView `json:"who"`
	What   []crumbView `json:"what"`
	Chosen *chosenView `json:"chosen,omitempty"`
	// Rule: the sentence of the rule that decided without asking.
	Rule   string `json:"rule,omitempty"`
	ruleID string
	// Burst: this row stands for many similar calls.
	Burst *burstView `json:"burst,omitempty"`
	// Args: the parameters, truncated; missing if there are none.
	Args *argsView `json:"args,omitempty"`
	// Covered: steps below this call, oldest first: calls it started (call chain) and what a login covered
	// (log_covered.go). They can have steps of their own.
	Covered []activityView `json:"covered,omitempty"`
	// Receipt: this step used the receipt of its login (it read the password).
	Receipt   bool `json:"receipt,omitempty"`
	coveredBy string
	causedBy  string
}

func (a *App) activity(w http.ResponseWriter, r *http.Request) {
	q, ok := parseActivityQuery(r.URL.Query())
	if !ok {
		writeJSON(w, http.StatusBadRequest, apiError{"This page of the log doesn’t exist. Reload the log.", "internal"})
		return
	}
	decisions, names, err := a.history(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	p, err := defaultPager.page(r.Context(), a.cfg.Airlock, q, decisions, names)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.nameRules(r.Context(), p.Items)
	writeJSON(w, http.StatusOK, p)
}

// nameRules adds which rule made each automatic decision. If the rule is gone, it says so; if the rules cannot be
// read, the log is still useful.
func (a *App) nameRules(ctx context.Context, items []activityView) {
	if !slices.ContainsFunc(items, func(v activityView) bool { return v.ruleID != "" }) {
		return
	}
	list, err := a.cfg.Airlock.Rules(ctx)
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

// buildActivity turns the rows into entries and adds the decisions from Warden's own log.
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
