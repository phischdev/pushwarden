package web

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
	"github.com/phischdev/pushwarden/internal/store"
)

// Pause: an ordinary block on “everything” for one client. It only takes rights away, so like the emergency stop
// it needs only the session. Lifting it loosens protection and needs the passkey (unblockBegin, unblockFinish).

type PauseSource interface {
	RuleSource
	policySource
	PauseClient(ctx context.Context, agent, mark string) error
}

func (a *App) pauseClient(w http.ResponseWriter, r *http.Request) {
	src := a.cfg.Airlock
	agent := r.PathValue("agent")
	p, list, err := a.policyAndRules(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	if !slices.Contains(p.Agents, agent) {
		writeJSON(w, http.StatusNotFound, apiError{"This client doesn’t exist. Reload the list.", "gone"})
		return
	}
	if slices.ContainsFunc(list, func(g airlock.Rule) bool { return pausing(g, p, agent) }) {
		writeJSON(w, http.StatusConflict, apiError{"This client is already paused.", "done"})
		return
	}
	mark := markPrefix + rand.Text()
	// From here on finish the job, even if the page is gone.
	ctx := context.WithoutCancel(r.Context())
	if err = src.PauseClient(ctx, agent, mark); errors.Is(err, airlock.ErrUnavailable) && a.anyRule(ctx, func(g airlock.Rule) bool { return g.Label == mark }) == yes {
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
	slog.Info("client paused", "session", short(s.Name, nameLimit), "client", short(agent, nameLimit))
	a.cfg.Decider.Record(ctx, store.LogEntry{RequestID: mark, SessionID: s.ID, Agent: agent, Result: decide.ResultPaused})
	writeJSON(w, http.StatusOK, answer{"Paused " + short(agent, nameLimit) + "."})
}

// markPrefix: how Warden recognises the mark it gave to a rule itself.
const markPrefix = "warden:"

// known is the answer to a question Airlock may leave open.
type known int

const (
	unknown known = iota
	yes
	no
)

// anyRule looks up after a lost answer whether Airlock has such a rule.
func (a *App) anyRule(ctx context.Context, match func(airlock.Rule) bool) known {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	list, err := a.cfg.Airlock.Rules(ctx)
	switch {
	case err != nil:
		return unknown
	case slices.ContainsFunc(list, match):
		return yes
	}
	return no
}
