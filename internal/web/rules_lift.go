package web

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
	"github.com/phischdev/pushwarden/internal/store"
)

func (a *App) findRule(ctx context.Context, id string) (airlock.Rule, error) {
	list, err := a.cfg.Airlock.Rules(ctx)
	if err != nil {
		return airlock.Rule{}, err
	}
	if i := slices.IndexFunc(list, func(g airlock.Rule) bool { return g.ID == id }); i >= 0 {
		return list[i], nil
	}
	return airlock.Rule{}, airlock.ErrGone
}

// liftUnclear: Airlock may have lifted the rule although its answer was lost.
var liftUnclear = apiError{"No clear answer from Airlock. Reload and check whether the rule is still there.", "airlock_down"}

var errNeedsPasskey = errors.New("web: lifting a block needs a passkey")

// revokeRule revokes an approval. That only takes rights away, so the session is enough. Lifting a block loosens
// protection (a broader approval next to it would apply again at once), so that needs a passkey.
func (a *App) revokeRule(w http.ResponseWriter, r *http.Request) {
	g, err := a.findRule(r.Context(), r.PathValue("id"))
	if err == nil && g.Deny {
		err = errNeedsPasskey
	}
	if errors.Is(err, errNeedsPasskey) {
		writeJSON(w, http.StatusForbidden, apiError{"Lifting a block needs your passkey.", "passkey"})
		return
	}
	if err != nil {
		a.failRule(w, err)
		return
	}
	// From here on finish the job, even if the page is gone.
	ctx := context.WithoutCancel(r.Context())
	s := SessionFrom(ctx)
	entry := store.LogEntry{SessionID: s.ID, Agent: ruleAgent(g), Tool: ruleTool(g), Result: decide.ResultRevoked}
	if err := a.cfg.Airlock.RevokeGrant(ctx, g.ID); errors.Is(err, airlock.ErrUnavailable) {
		if a.anyRule(ctx, func(x airlock.Rule) bool { return x.ID == g.ID }) != no {
			entry.Result = decide.ResultUnclear
			a.cfg.Decider.Record(ctx, entry)
			writeJSON(w, http.StatusServiceUnavailable, liftUnclear)
			return
		}
	} else if err != nil {
		a.failRule(w, err)
		return
	}
	slog.Info("rule revoked", "session", short(s.Name, nameLimit))
	a.cfg.Decider.Record(ctx, entry)
	writeJSON(w, http.StatusOK, answer{"Approval revoked. Matching calls ask again."})
}

func (a *App) unblockBegin(w http.ResponseWriter, r *http.Request) {
	g, err := a.findRule(r.Context(), r.PathValue("id"))
	if err == nil && !g.Deny {
		err = airlock.ErrGone
	}
	if err != nil {
		a.failRule(w, err)
		return
	}
	ca, err := a.cfg.Decider.BeginUnblock(r.Context(), SessionFrom(r.Context()).ID, g.ID)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ca)
}

func (a *App) unblockFinish(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	entry := store.LogEntry{SessionID: SessionFrom(r.Context()).ID}
	err := a.cfg.Decider.FinishUnblock(r.Context(), id, r, &entry, func(ctx context.Context) error {
		g, err := a.findRule(ctx, id)
		if err != nil {
			return err
		}
		entry.Agent, entry.Tool = ruleAgent(g), ruleTool(g)
		err = a.cfg.Airlock.RevokeGrant(ctx, id)
		if errors.Is(err, airlock.ErrUnavailable) {
			return fmt.Errorf("%w: %w", decide.ErrUnclear, err)
		}
		return err
	})
	if errors.Is(err, decide.ErrUnclear) {
		// Looked up only here: inside FinishUnblock an emergency stop would have to wait for it.
		ctx := context.WithoutCancel(r.Context())
		if a.anyRule(ctx, func(x airlock.Rule) bool { return x.ID == id }) != no {
			writeJSON(w, http.StatusServiceUnavailable, liftUnclear)
			return
		}
		entry.Result, err = decide.ResultUnblocked, nil
		a.cfg.Decider.Record(ctx, entry)
	}
	if err != nil {
		a.failRule(w, err)
		return
	}
	writeJSON(w, http.StatusOK, answer{"Block lifted."})
}

// failRule: here “gone” means the rule, not a request.
func (a *App) failRule(w http.ResponseWriter, err error) {
	if errors.Is(err, airlock.ErrGone) {
		writeJSON(w, http.StatusNotFound, apiError{"This rule is already gone.", "gone"})
		return
	}
	if errors.Is(err, decide.ErrHalted) {
		writeJSON(w, http.StatusLocked, apiError{"Emergency stop is on. The block was not lifted.", "halted"})
		return
	}
	a.fail(w, err)
}
