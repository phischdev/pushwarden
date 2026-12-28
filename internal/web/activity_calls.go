package web

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/store"
)

type call struct {
	rows []airlock.AuditRow // ascending by ID
}

func (c call) first() airlock.AuditRow { return c.rows[0] }

// groupCalls groups the rows of each RequestID into calls, newest first.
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

// outcome reads how a call ended from Airlock's rows.
func outcome(c call) string {
	seen := map[string]bool{}
	for _, r := range c.rows {
		seen[r.Result] = true
	}
	switch {
	case seen["error"]:
		return "error"
	case seen["result_withheld"]: // the call ran, but its result was held back from the agent
		return "blocked"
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

// settled: when Airlock went on after waiting (ran the call or refused it).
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

// rulePrefix marks the rule in the audit log that decided a call without asking.
const rulePrefix = "rule:"

// approval: the ID under which the call waited for a decision.
func (c call) approval() string {
	for _, r := range c.rows {
		if r.Approval != "" && !strings.HasPrefix(r.Approval, rulePrefix) {
			return r.Approval
		}
	}
	return ""
}

// rule: the ID of the rule that decided the call.
func (c call) rule() string {
	for _, r := range c.rows {
		if id, ok := strings.CutPrefix(r.Approval, rulePrefix); ok {
			return id
		}
	}
	return ""
}

// matchDecisions maps calls to their decisions by the ID of the approval request. Calls from Airlock versions
// before the patch list-rules do not name this ID. For them the time counts: they must have waited, and they went
// on closest to the decision.
func matchDecisions(calls []call, ds []store.LogEntry) map[int]int {
	out, byID := map[int]int{}, map[string]int{}
	var old []int // calls without an ID that waited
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
			if _, taken := out[i]; !taken { // the newest decision counts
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

func approvedResult(s string) bool {
	return strings.HasPrefix(s, "approved") || s == "approving"
}

func deniedResult(s string) bool {
	return strings.HasPrefix(s, "denied") || s == "blocked along"
}
