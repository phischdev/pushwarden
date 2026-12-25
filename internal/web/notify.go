package web

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"net/http"
	"net/netip"

	"github.com/SherClockHolmes/webpush-go"

	"github.com/phischdev/pushwarden/internal/push"
	"github.com/phischdev/pushwarden/internal/store"
)

func (a *App) subscribe(w http.ResponseWriter, r *http.Request) {
	var in webpush.Subscription
	if !readJSON(w, r, &in) {
		return
	}
	err := a.cfg.Pusher.Subscribe(r.Context(), SessionFrom(r.Context()).ID, in)
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, push.ErrSubscription):
		writeJSON(w, http.StatusBadRequest, apiError{"This browser uses a push service Warden doesn't know. Use Safari.", "push"})
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusUnauthorized, "not signed in")
	default:
		a.fail(w, err)
	}
}

func (a *App) presence(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Tab        string
		Foreground *bool
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Foreground == nil || in.Tab == "" || len(in.Tab) > 64 {
		writeError(w, http.StatusBadRequest, "request not readable")
		return
	}
	a.cfg.Pusher.Presence(SessionFrom(r.Context()).ID, in.Tab, *in.Foreground, a.now())
	w.WriteHeader(http.StatusNoContent)
}

// hook is Airlock's webhook. It only triggers a poll; its content does not matter and is dropped.
func (a *App) hook(w http.ResponseWriter, r *http.Request) {
	addr, err := netip.ParseAddrPort(r.RemoteAddr)
	want := sha256.Sum256([]byte("Bearer " + a.cfg.HookToken))
	got := sha256.Sum256([]byte(r.Header.Get("Authorization")))
	if err != nil || !addr.Addr().Unmap().IsLoopback() || subtle.ConstantTimeCompare(want[:], got[:]) != 1 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	select {
	case a.cfg.Kick <- struct{}{}:
	default:
	}
	// Read it to the end, so Airlock sees no aborted connection for normal sizes.
	io.Copy(io.Discard, io.LimitReader(r.Body, maxBody))
	w.WriteHeader(http.StatusNoContent)
}
