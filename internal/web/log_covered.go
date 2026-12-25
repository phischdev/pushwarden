package web

import (
	"context"
	"slices"

	"github.com/phischdev/pushwarden/internal/airlock"
)

// Steps below a call in the log: what a call started (call chain, caused_by) and what an approved login covered
// (reading the password, covered_by) is listed under its cause, over several levels. Airlock verifies both links
// itself; neither comes from the caller.

// chains fetches the follow-up calls of every call and the causes of follow-up calls, level by level until nothing
// is new. Both can lie on another page. Every ID is asked for only once, so this ends even for a broken chain.
func (l *auditLog) chains(ctx context.Context) error {
	for {
		followed, err := l.followUps(ctx)
		if err != nil {
			return err
		}
		climbed, err := l.causes(ctx)
		if err != nil {
			return err
		}
		if !followed && !climbed {
			return nil
		}
	}
}

func (l *auditLog) followUps(ctx context.Context) (asked bool, err error) {
	var ids []string
	for _, r := range l.rows {
		if r.RequestID != "" && !l.caused[r.RequestID] {
			l.caused[r.RequestID] = true
			ids = append(ids, r.RequestID)
		}
	}
	if len(ids) == 0 {
		return false, nil
	}
	rows, err := l.src.AuditCaused(ctx, ids)
	if err != nil || len(rows) == 0 {
		return true, err
	}
	// caused_by is on every row, but the new calls still need all their rows.
	return true, l.calls(ctx, rows)
}

func (l *auditLog) causes(ctx context.Context) (asked bool, err error) {
	have := map[string]bool{}
	for _, r := range l.rows {
		have[r.RequestID] = true
	}
	var ids []string
	for _, r := range l.rows {
		if id := r.CausedBy; id != "" && !have[id] && !l.sought[id] {
			l.sought[id] = true
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return false, nil
	}
	rows, err := l.src.AuditCalls(ctx, ids)
	l.add(rows)
	return true, err
}

// calls fetches all rows of the calls these rows belong to.
func (l *auditLog) calls(ctx context.Context, rows []airlock.AuditRow) error {
	l.add(rows)
	var ids []string
	for _, r := range rows {
		if r.RequestID != "" && !slices.Contains(ids, r.RequestID) {
			ids = append(ids, r.RequestID)
		}
	}
	more, err := l.src.AuditCalls(ctx, ids)
	l.add(more)
	return err
}

// related fetches what the logins covered, and the login for anything covered. Both can lie on another page: a day
// may pass between request and approval.
func (l *auditLog) related(ctx context.Context) error {
	var logins, missing []string
	have := map[string]bool{}
	for _, r := range l.rows {
		have[r.RequestID] = true
	}
	for _, r := range l.rows {
		if airlock.IsLogin(r.Tool) && r.RequestID != "" && !l.covers[r.RequestID] {
			l.covers[r.RequestID] = true
			logins = append(logins, r.RequestID)
		}
		if id := r.CoveredBy; id != "" && !have[id] && !l.covers[id] {
			l.covers[id] = true
			missing = append(missing, id)
			logins = append(logins, id)
		}
	}
	if len(logins) > 0 {
		rows, err := l.src.AuditCovered(ctx, logins)
		if err != nil {
			return err
		}
		l.add(rows)
		// covered_by is on only one row of the call, but all are needed.
		for _, r := range rows {
			if r.RequestID != "" && !slices.Contains(missing, r.RequestID) {
				missing = append(missing, r.RequestID)
			}
		}
	}
	if len(missing) == 0 {
		return nil
	}
	rows, err := l.src.AuditCalls(ctx, missing)
	l.add(rows)
	return err
}

// parentOf: the cause of a call. The call chain comes first; for the password the receipt names the same login.
func parentOf(v activityView) string {
	if v.causedBy != "" {
		return v.causedBy
	}
	return v.coveredBy
}

// nest puts steps under their cause, over any number of levels. If the cause is missing (Airlock deletes old
// rows), the step stays a row of its own: reading a password must never vanish from the log.
func nest(all []activityView) []activityView {
	at := map[string]int{}
	for i, v := range all {
		at[v.ID] = i
	}
	parent := make([]int, len(all)) // position in all, -1 for a row of its own
	for i, v := range all {
		parent[i] = -1
		p := parentOf(v)
		if p == "" || p == v.ID {
			continue
		}
		if k, ok := at[p]; ok {
			parent[i] = k
		} else if v.coveredBy != "" {
			all[i].Rule = "Covered by a login that is no longer in the log."
		} else {
			all[i].Rule = "Started by a call that is no longer in the log."
		}
	}
	for _, i := range circular(parent) {
		parent[i] = -1
	}
	children := make([][]int, len(all))
	for i, p := range parent {
		if p >= 0 {
			children[p] = append(children[p], i)
		}
	}
	var build func(i int) activityView
	build = func(i int) activityView {
		v := all[i]
		v.Covered = nil
		// all is newest first; below its cause a step is listed in the order it happened.
		for _, c := range slices.Backward(children[i]) {
			v.Covered = append(v.Covered, build(c))
		}
		return v
	}
	out := make([]activityView, 0, len(all))
	for i := range all {
		if parent[i] < 0 {
			out = append(out, build(i))
		}
	}
	return out
}

// circular finds calls that are their own cause. That must not happen, but such calls would hang below each other and
// vanish from the log.
func circular(parent []int) []int {
	var out []int
	settled := make([]bool, len(parent)) // these were already walked
	for i := range parent {
		walk := map[int]bool{}
		k := i
		for ; k >= 0 && !settled[k] && !walk[k]; k = parent[k] {
			walk[k] = true
		}
		if k >= 0 && !settled[k] {
			for c, first := k, true; first || c != k; c, first = parent[c], false {
				out = append(out, c)
			}
		}
		for c := range walk {
			settled[c] = true
		}
	}
	return out
}
