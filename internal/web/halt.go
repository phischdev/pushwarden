package web

import (
	"errors"
	"net/http"

	"github.com/phischdev/pushwarden/internal/decide"
)

func (a *App) halt(w http.ResponseWriter, r *http.Request) {
	err := a.cfg.Decider.Halt(r.Context(), SessionFrom(r.Context()).ID)
	a.cfg.Events.Changed()
	if err != nil {
		a.logError("emergency stop incomplete", err)
		status, code, msg := haltFailure(err)
		writeJSON(w, status, apiError{msg, code})
		return
	}
	writeJSON(w, http.StatusOK, answer{"Emergency stop is on. Everything open is denied and all timed approvals are revoked."})
}

func (a *App) resumeBegin(w http.ResponseWriter, r *http.Request) {
	ca, err := a.cfg.Decider.BeginResume(r.Context(), SessionFrom(r.Context()).ID)
	if errors.Is(err, decide.ErrAlreadyDone) {
		writeJSON(w, http.StatusConflict, apiError{"The emergency stop is already lifted.", "not_halted"})
		return
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ca)
}

func (a *App) resumeFinish(w http.ResponseWriter, r *http.Request) {
	err := a.cfg.Decider.FinishResume(r.Context(), SessionFrom(r.Context()).ID, r)
	a.cfg.Events.Changed()
	if err != nil {
		a.fail(w, err)
		return
	}
	a.cfg.Pusher.Resumed()
	writeJSON(w, http.StatusOK, answer{"Emergency stop lifted."})
}
