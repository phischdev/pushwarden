package web

import (
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/phischdev/pushwarden/internal/store"
)

func (a *Auth) logout(w http.ResponseWriter, r *http.Request) {
	a.end(w, r, SessionFrom(r.Context()).ID)
}

func (a *Auth) endSession(w http.ResponseWriter, r *http.Request) {
	a.end(w, r, r.PathValue("id"))
}

func (a *Auth) end(w http.ResponseWriter, r *http.Request, id string) {
	err := a.st.EndSession(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "session not found")
		return
	}
	if err != nil {
		a.internal(w, err)
		return
	}
	a.cfg.OnSessionEnd(id)
	slog.Info("session ended", "session", id)
	if id == SessionFrom(r.Context()).ID {
		a.setCookie(w, SessionCookie, "", 0)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *Auth) listSessions(w http.ResponseWriter, r *http.Request) {
	ss, err := a.st.Sessions(r.Context(), a.cfg.Now())
	if err != nil {
		a.internal(w, err)
		return
	}
	type row struct {
		ID      string    `json:"id"`
		Name    string    `json:"name"`
		Created time.Time `json:"created"`
		Used    time.Time `json:"used"`
		Expires time.Time `json:"expires"`
		Current bool      `json:"current"`
		Push    bool      `json:"push"`
	}
	out := make([]row, 0, len(ss))
	for _, s := range ss {
		out = append(out, row{s.ID, s.Name, s.CreatedAt.UTC(), s.UsedAt.UTC(), s.ExpiresAt.UTC(),
			s.ID == SessionFrom(r.Context()).ID, s.HasPush})
	}
	writeJSON(w, http.StatusOK, out)
}
