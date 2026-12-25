package web

import (
	"context"
	"slices"

	"github.com/phischdev/pushwarden/internal/airlock"
)

// Unterschritte im Log: Was ein Aufruf ausgelöst hat (Aufrufkette, caused_by) und was ein freigegebener Login gedeckt
// hat (das Lesen des Passworts, covered_by), steht unter dem Auslöser, über mehrere Stufen. Beide Verbindungen prüft
// Airlock selbst, keine kommt vom Aufrufer.

// coveredSource: Airlock mit dem Beleg-Patch.
type coveredSource interface {
	AuditCovered(ctx context.Context, loginIDs []string) ([]airlock.AuditRow, error)
}

// causedSource: Airlock mit dem Patch call-chain.
type causedSource interface {
	AuditCaused(ctx context.Context, ids []string) ([]airlock.AuditRow, error)
}

// maxChainSteps: so viele Stufen tief holt das Log Folgeaufrufe nach. Eine Kette ist in der Praxis zwei, drei tief.
const maxChainSteps = 5

// chains holt zu jedem Aufruf seine Folgeaufrufe, Stufe für Stufe, und zu Folgeaufrufen den Auslöser. Beides kann auf
// einer anderen Seite liegen.
func (l *auditLog) chains(ctx context.Context) error {
	src, ok := l.src.(causedSource)
	if !ok {
		return nil
	}
	var ask []string
	for _, r := range l.rows {
		if r.RequestID != "" && !l.caused[r.RequestID] {
			l.caused[r.RequestID] = true
			ask = append(ask, r.RequestID)
		}
	}
	for step := 0; len(ask) > 0 && step < maxChainSteps; step++ {
		rows, err := src.AuditCaused(ctx, ask)
		if err != nil {
			return err
		}
		ask = nil
		for _, r := range rows {
			if r.RequestID != "" && !l.caused[r.RequestID] {
				l.caused[r.RequestID] = true
				ask = append(ask, r.RequestID)
			}
		}
		if len(rows) == 0 {
			break
		}
		// caused_by steht an jeder Zeile, aber nur die neuen Aufrufe brauchen noch alle ihre Zeilen.
		if err := l.calls(ctx, rows); err != nil {
			return err
		}
	}
	// Auslöser, die auf einer anderen Seite liegen.
	have := map[string]bool{}
	for _, r := range l.rows {
		have[r.RequestID] = true
	}
	var parents []string
	for _, r := range l.rows {
		if id := r.CausedBy; id != "" && !have[id] && !l.caused[id] {
			l.caused[id], have[id] = true, true
			parents = append(parents, id)
		}
	}
	if len(parents) == 0 {
		return nil
	}
	rows, err := l.src.AuditCalls(ctx, parents)
	l.add(rows)
	return err
}

// calls holt zu Zeilen alle Zeilen ihrer Aufrufe.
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

// related holt zu den Logins, was sie gedeckt haben, und zu Gedecktem den Login. Beides kann auf einer anderen Seite
// liegen: Zwischen Anfrage und Freigabe vergeht manchmal ein Tag.
func (l *auditLog) related(ctx context.Context) error {
	src, ok := l.src.(coveredSource)
	if !ok {
		return nil
	}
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
		rows, err := src.AuditCovered(ctx, logins)
		if err != nil {
			return err
		}
		l.add(rows)
		// covered_by steht nur an einer Zeile des Aufrufs, gebraucht werden alle.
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

// parentOf: der Auslöser eines Aufrufs. Die Aufrufkette geht vor; der Beleg nennt beim Passwort denselben Login.
func parentOf(v activityView) string {
	if v.causedBy != "" {
		return v.causedBy
	}
	return v.coveredBy
}

// nest hängt Unterschritte unter ihren Auslöser, über mehrere Stufen. Fehlt der Auslöser (Airlock löscht alte Zeilen),
// bleibt der Unterschritt als eigene Zeile stehen: Ein gelesenes Passwort darf nie aus dem Log verschwinden.
func nest(all []activityView) []activityView {
	at := map[string]int{}
	for i, v := range all {
		at[v.ID] = i
	}
	children := map[string][]int{}
	for i, v := range all {
		if p := parentOf(v); p != "" && p != v.ID {
			if _, ok := at[p]; ok {
				children[p] = append(children[p], i)
				continue
			}
			if v.coveredBy != "" {
				all[i].Rule = "Covered by a login that is no longer in the log."
			} else {
				all[i].Rule = "Started by a call that is no longer in the log."
			}
		}
	}
	hidden := map[int]bool{}
	for _, list := range children {
		for _, i := range list {
			hidden[i] = true
		}
	}
	// Ein Kreis (darf nicht vorkommen) bliebe unsichtbar; dann bleibt alles flach.
	var build func(i int, depth int) activityView
	build = func(i int, depth int) activityView {
		v := all[i]
		v.Covered = nil
		if depth > maxChainSteps+1 {
			return v
		}
		list := children[v.ID]
		// all ist neueste zuerst; unter dem Auslöser steht es in der Reihenfolge, in der es geschah.
		for k := len(list) - 1; k >= 0; k-- {
			v.Covered = append(v.Covered, build(list[k], depth+1))
		}
		return v
	}
	out := make([]activityView, 0, len(all))
	for i := range all {
		if !hidden[i] {
			out = append(out, build(i, 0))
		}
	}
	if len(out) == 0 && len(all) > 0 {
		return all
	}
	return out
}
