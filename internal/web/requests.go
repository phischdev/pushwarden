package web

import (
	"encoding/base64"
	"errors"
	"net/http"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
)

func (a *App) listRequests(w http.ResponseWriter, r *http.Request) {
	v, err := a.viewState(r.Context(), SessionFrom(r.Context()))
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (a *App) fullArgs(w http.ResponseWriter, r *http.Request) {
	reqs, err := a.cfg.Airlock.Pending(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	for _, x := range reqs {
		if x.ID == r.PathValue("id") {
			writeJSON(w, http.StatusOK, argsAnswer{shownOf(x), viewArgs(x.Args, true)})
			return
		}
	}
	_, code, msg := failure(airlock.ErrGone)
	writeJSON(w, http.StatusNotFound, apiError{msg, code})
}

func (a *App) begin(w http.ResponseWriter, r *http.Request) {
	var in struct{ Level, Shown string }
	if !readJSON(w, r, &in) {
		return
	}
	raw, err := base64.RawURLEncoding.DecodeString(in.Shown)
	if err != nil || len(raw) != 32 {
		a.fail(w, decide.ErrChanged)
		return
	}
	ca, err := a.cfg.Decider.Begin(r.Context(), SessionFrom(r.Context()).ID, r.PathValue("id"), decide.Level(in.Level), [32]byte(raw))
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ca)
}

func (a *App) finish(w http.ResponseWriter, r *http.Request) {
	res, err := a.cfg.Decider.Finish(r.Context(), SessionFrom(r.Context()).ID, r.PathValue("id"), r)
	a.cfg.Events.Changed()
	if err != nil {
		status, code, msg := failure(err)
		if code == "internal" {
			// After a verified passkey, what remains here is mostly Airlock refusing the approval (400).
			a.logError("approval refused", err)
			status, code, msg = 502, "refused", "That didn't work. Nothing was approved."
		}
		writeJSON(w, status, apiError{msg, code})
		return
	}
	msg := "Approved."
	switch n := len(res.IDs) - 1; {
	case n == 1:
		msg = "Approved, plus 1 more waiting request."
	case n > 1:
		msg = "Approved, plus more waiting requests. The log shows which."
	}
	if res.Incomplete {
		msg = "Approved. Airlock did not confirm that the timed approval is active."
	}
	writeJSON(w, http.StatusOK, answer{msg})
}

func (a *App) deny(w http.ResponseWriter, r *http.Request) {
	err := a.cfg.Decider.Deny(r.Context(), SessionFrom(r.Context()).ID, r.PathValue("id"))
	a.cfg.Events.Changed()
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, answer{"Denied."})
	case errors.Is(err, airlock.ErrUnavailable):
		writeJSON(w, http.StatusBadGateway, apiError{"Airlock didn't answer. It's unclear whether the denial arrived. Try again.", "deny_unclear"})
	default:
		a.fail(w, err)
	}
}

func (a *App) seen(w http.ResponseWriter, r *http.Request) {
	a.cfg.Pusher.Seen(SessionFrom(r.Context()).ID, r.PathValue("id"))
	w.WriteHeader(http.StatusNoContent)
}
