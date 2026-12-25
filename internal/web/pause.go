package web

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
	"github.com/phischdev/pushwarden/internal/store"
)

// Pause: eine gewöhnliche Sperre auf „everything“ für einen Client. Sie nimmt nur Rechte weg, darum genügt wie beim
// Notfall-Aus die Sitzung. Aufheben lockert und geht nur über den Passkey (unblockBegin, unblockFinish).

// PauseSource: airlock.Client erfüllt es.
type PauseSource interface {
	RuleSource
	policySource
	PauseClient(ctx context.Context, agent, mark string) error
}

func (a *App) pauseClient(w http.ResponseWriter, r *http.Request) {
	src, ok := a.cfg.Airlock.(PauseSource)
	if !ok {
		writeJSON(w, http.StatusNotImplemented, apiError{"Pausing is not available here.", "internal"})
		return
	}
	agent := r.PathValue("agent")
	p, err := src.Policy(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	if !slices.Contains(p.Agents, agent) {
		writeJSON(w, http.StatusNotFound, apiError{"This client doesn’t exist. Reload the list.", "gone"})
		return
	}
	list, err := src.Rules(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	if slices.ContainsFunc(list, func(g airlock.Rule) bool { return pausing(g, p, agent) }) {
		writeJSON(w, http.StatusConflict, apiError{"This client is already paused.", "done"})
		return
	}
	mark := markPrefix + rand.Text()
	// Ab hier zu Ende bringen, auch wenn die Seite weg ist.
	ctx := context.WithoutCancel(r.Context())
	if err = src.PauseClient(ctx, agent, mark); errors.Is(err, airlock.ErrUnavailable) && a.exists(ctx, src, mark) {
		err = nil
	}
	if errors.Is(err, airlock.ErrUnavailable) {
		writeJSON(w, http.StatusServiceUnavailable, apiError{"No clear answer from Airlock. Reload and check whether the client is paused.", "airlock_down"})
		return
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	s := SessionFrom(r.Context())
	slog.Info("Client pausiert", "sitzung", short(s.Name, nameLimit), "client", short(agent, nameLimit))
	a.cfg.Decider.Record(ctx, store.LogEntry{RequestID: mark, SessionID: s.ID, Agent: agent, Result: decide.ResultPaused})
	writeJSON(w, http.StatusOK, answer{"Paused " + short(agent, nameLimit) + "."})
}

// markPrefix: daran erkennt Warden die Kennung, die es einer Regel selbst mitgegeben hat.
const markPrefix = "warden:"

func (a *App) exists(ctx context.Context, src RuleSource, mark string) bool {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	list, err := src.Rules(ctx)
	return err == nil && slices.ContainsFunc(list, func(g airlock.Rule) bool { return g.Label == mark && strings.HasPrefix(mark, markPrefix) })
}
