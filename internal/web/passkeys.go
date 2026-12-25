package web

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/phischdev/pushwarden/internal/store"
)

func (a *Auth) listPasskeys(w http.ResponseWriter, r *http.Request) {
	ps, err := a.st.Passkeys(r.Context())
	if err != nil {
		a.internal(w, err)
		return
	}
	type row struct {
		ID      string     `json:"id"`
		Name    string     `json:"name"`
		Created time.Time  `json:"created"`
		Used    *time.Time `json:"used"`
	}
	rows := make([]row, 0, len(ps))
	for _, p := range ps {
		x := row{ID: base64.RawURLEncoding.EncodeToString(p.ID), Name: p.Name, Created: p.CreatedAt.UTC()}
		if !p.UsedAt.IsZero() {
			u := p.UsedAt.UTC()
			x.Used = &u
		}
		rows = append(rows, x)
	}
	writeJSON(w, http.StatusOK, map[string]any{"passkeys": rows, "needs_reserve": len(rows) < 2})
}

// removable returns the passkey with this ID, unless it is the last one.
func (a *App) removable(ctx context.Context, id string) (store.Passkey, error) {
	ps, err := a.cfg.Store.Passkeys(ctx)
	if err != nil {
		return store.Passkey{}, err
	}
	i := slices.IndexFunc(ps, func(p store.Passkey) bool { return base64.RawURLEncoding.EncodeToString(p.ID) == id })
	switch {
	case i < 0:
		return store.Passkey{}, store.ErrNotFound
	case len(ps) == 1:
		return store.Passkey{}, store.ErrLastPasskey
	}
	return ps[i], nil
}

func (a *App) removePasskeyBegin(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := a.removable(r.Context(), id); err != nil {
		a.failPasskey(w, err)
		return
	}
	ca, err := a.cfg.Decider.BeginRemovePasskey(r.Context(), SessionFrom(r.Context()).ID, id)
	if err != nil {
		a.failPasskey(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ca)
}

func (a *App) removePasskeyFinish(w http.ResponseWriter, r *http.Request) {
	id, session := r.PathValue("id"), SessionFrom(r.Context()).ID
	entry := store.LogEntry{SessionID: session}
	var ended []string
	err := a.cfg.Decider.FinishRemovePasskey(r.Context(), id, r, &entry, func(ctx context.Context) error {
		p, err := a.removable(ctx, id)
		if err != nil {
			return err
		}
		entry.Tool = p.Name
		// RemovePasskey itself makes sure that one passkey stays, even if two are removed at once.
		ended, err = a.cfg.Store.RemovePasskey(ctx, p.ID, session)
		return err
	})
	if err != nil {
		a.failPasskey(w, err)
		return
	}
	for _, s := range ended {
		a.cfg.Auth.cfg.OnSessionEnd(s)
	}
	slog.Info("passkey removed", "ended_sessions", len(ended))
	writeJSON(w, http.StatusOK, answer{"Passkey removed."})
}

func (a *App) failPasskey(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, apiError{"This passkey no longer exists.", "gone"})
	case errors.Is(err, store.ErrLastPasskey):
		writeJSON(w, http.StatusConflict, apiError{"The last passkey can’t be removed.", "last_passkey"})
	default:
		a.fail(w, err)
	}
}
