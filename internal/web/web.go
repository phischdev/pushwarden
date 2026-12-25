package web

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/SherClockHolmes/webpush-go"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
	"github.com/phischdev/pushwarden/internal/push"
	"github.com/phischdev/pushwarden/internal/store"
)

// Source liefert die offenen Anfragen (airlock.Client erfüllt das).
type Source interface {
	Pending(ctx context.Context) ([]airlock.Request, error)
}

type AppConfig struct {
	Auth    *Auth
	Store   *store.Store
	Airlock Source
	Decider *decide.Decider
	Pusher  *push.Pusher
	Events  *Events
	// HookToken leer: Die Route /hook gibt es nicht.
	HookToken string
	// Kick löst einen sofortigen Abgleich aus; gepuffert, gesendet wird nie blockierend.
	Kick chan<- struct{}
}

// App ist die Freigabeseite samt ihrer Schnittstelle.
type App struct {
	cfg       AppConfig
	selection selection
	tools     toolCache
	policy    policyCache
}

func NewApp(cfg AppConfig) *App { return &App{cfg: cfg} }

func (a *App) now() time.Time { return a.cfg.Auth.cfg.Now() }

func (a *App) routes() []route {
	return []route{
		{"GET /api/requests", false, a.listRequests},
		{"GET /api/requests/{id}/args", false, a.fullArgs},
		{"POST /api/requests/{id}/begin", false, a.begin},
		{"POST /api/requests/{id}/finish", false, a.finish},
		{"POST /api/requests/{id}/deny", false, a.deny},
		{"POST /api/requests/{id}/seen", false, a.seen},
		{"POST /api/halt", false, a.halt},
		{"POST /api/resume/begin", false, a.resumeBegin},
		{"POST /api/resume/finish", false, a.resumeFinish},
		{"POST /api/passkeys/code/begin", false, a.passkeyCodeBegin},
		{"POST /api/passkeys/code/finish", false, a.passkeyCodeFinish},
		{"GET /api/log", false, a.log},
		{"GET /api/activity", false, a.activity},
		{"GET /api/rules", false, a.rules},
		{"GET /api/rules/config", false, a.configRules},
		{"GET /api/clients", false, a.clients},
		{"POST /api/clients/{agent}/pause", false, a.pauseClient},
		{"GET /api/catalog", false, a.catalog},
		{"DELETE /api/rules/{id}", false, a.revokeRule},
		{"POST /api/rules/{id}/unblock/begin", false, a.unblockBegin},
		{"POST /api/rules/{id}/unblock/finish", false, a.unblockFinish},
		{"POST /api/push", false, a.subscribe},
		{"POST /api/presence", false, a.presence},
		{"GET /api/events", false, a.stream},
	}
}

// Handler enthält alles, auch die Routen der Anmeldung.
func (a *App) Handler() http.Handler {
	mux := http.NewServeMux()
	a.cfg.Auth.Mount(mux)
	for _, r := range a.routes() {
		mux.Handle(r.pattern, a.cfg.Auth.RequireSession(r.handler))
	}
	for _, f := range staticFiles {
		mux.Handle("GET "+f.route, f)
	}
	if a.cfg.HookToken != "" {
		mux.HandleFunc("POST /hook", a.hook)
	}
	return secureHeaders(mux)
}

func secureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
			// Der Browser sagt selbst, von wo eine Anfrage kommt, auch bei GET ohne Origin.
			if site, ok := r.Header["Sec-Fetch-Site"]; ok && len(site) > 0 && (len(site) != 1 || site[0] != "same-origin") {
				writeError(w, http.StatusForbidden, "fremde Herkunft")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

//go:embed static
var static embed.FS

type staticFile struct{ route, name, ctype, etag string }

var staticFiles = func() []staticFile {
	out := []staticFile{
		{route: "/{$}", name: "index.html", ctype: "text/html; charset=utf-8"},
		{route: "/app.css", ctype: "text/css; charset=utf-8"},
		{route: "/app.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/logic.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/passkey.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/pull.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/search.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/logpages.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/clients.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/log.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/rules.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/catalog.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/sw.js", ctype: "text/javascript; charset=utf-8"},
		{route: "/manifest.webmanifest", ctype: "application/manifest+json"},
		{route: "/icon-192.png", ctype: "image/png"},
		{route: "/icon-512.png", ctype: "image/png"},
		{route: "/apple-touch-icon.png", ctype: "image/png"},
	}
	for i := range out {
		f := &out[i]
		if f.name == "" {
			f.name = f.route[1:]
		}
		raw, err := static.ReadFile("static/" + f.name)
		if err != nil {
			panic(err)
		}
		sum := sha256.Sum256(raw)
		f.etag = `"` + hex.EncodeToString(sum[:8]) + `"`
	}
	return out
}()

func (f staticFile) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	file, err := static.Open("static/" + f.name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer file.Close()
	// no-cache heißt nachfragen: Nach einem Update läuft sofort die neue Seite, sonst kostet es nur ein 304.
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Type", f.ctype)
	w.Header().Set("ETag", f.etag)
	http.ServeContent(w, r, "", time.Time{}, file.(io.ReadSeeker))
}

type apiError struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

// answer ist die Antwort auf eine gelungene Entscheidung.
type answer struct {
	Message string `json:"message"`
}

var errClosing = errors.New("web: Dienst beendet sich")

// failure übersetzt Fehler in Sätze für die Seite. Der Fehlertext selbst geht nie hinaus.
func failure(err error) (status int, code, msg string) {
	switch {
	// Vor ErrUnavailable: Ein unklarer Ausgang enthält auch diesen Fehler.
	case errors.Is(err, decide.ErrUnclear):
		return 409, "unclear", "Outcome unclear: Airlock did not confirm the approval. Warden won't send it again; you can only deny."
	case errors.Is(err, decide.ErrAlreadyDone), errors.Is(err, airlock.ErrGone):
		return 409, "done", "Already done. The request expired or was decided on another device."
	case errors.Is(err, decide.ErrChanged):
		return 409, "changed", "The request has changed. Nothing was approved. Take another look."
	case errors.Is(err, decide.ErrHalted):
		return 423, "halted", "Emergency stop is on. Nothing was approved."
	case errors.Is(err, decide.ErrLevel):
		return 403, "level", "This approval is not allowed for this request."
	case errors.Is(err, decide.ErrCeremony):
		return 403, "ceremony", "The passkey check was invalid or expired. Try again."
	case errors.Is(err, airlock.ErrNoSession):
		return 409, "no_session", "The request belongs to no session, so “This session” doesn't work here. Use “Once”."
	case errors.Is(err, airlock.ErrScopeUnsupported):
		return 409, "scope", "Airlock doesn't support this scope yet. Nothing was approved. Use “Once”."
	case errors.Is(err, airlock.ErrUnavailable):
		return 503, "airlock_down", "Airlock is unreachable. Nothing was approved."
	case errors.Is(err, errClosing):
		return 503, "closing", "Warden is restarting."
	}
	return 500, "internal", "Something went wrong in Warden. Try again."
}

// haltFailure: Der Halt kann trotz Fehler gelten, das muss die Meldung auseinanderhalten.
func haltFailure(err error) (status int, code, msg string) {
	if errors.Is(err, decide.ErrHaltLifted) {
		return 409, "halt_lifted", "The emergency stop was lifted before it finished. Not everything was denied or revoked. Trigger it again if needed."
	}
	return 502, "halt_incomplete", "Emergency stop is on, but Airlock didn't confirm everything. Open requests or timed approvals may remain. Trigger it again."
}

func (a *App) logError(what string, err error) {
	if !errors.Is(err, context.Canceled) {
		slog.Error("Seite: "+what, "fehler", err)
	}
}

func (a *App) fail(w http.ResponseWriter, err error) {
	status, code, msg := failure(err)
	if code == "internal" {
		a.logError("interner Fehler", err)
	}
	writeJSON(w, status, apiError{msg, code})
}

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
			// Nach geprüftem Passkey bleibt hier im Wesentlichen, dass Airlock die Freigabe ablehnt (400).
			a.logError("Freigabe abgelehnt", err)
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

func (a *App) halt(w http.ResponseWriter, r *http.Request) {
	err := a.cfg.Decider.Halt(r.Context(), SessionFrom(r.Context()).ID)
	a.cfg.Events.Changed()
	if err != nil {
		a.logError("Notfall-Aus unvollständig", err)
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

func (a *App) log(w http.ResponseWriter, r *http.Request) {
	v, err := a.viewLog(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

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

// hook ist Airlocks Webhook. Er löst nur einen Abgleich aus; sein Inhalt ist unerheblich und wird verworfen.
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
	// Auslesen, damit Airlock bei üblicher Größe keinen Verbindungsabbruch sieht.
	io.Copy(io.Discard, io.LimitReader(r.Body, maxBody))
	w.WriteHeader(http.StatusNoContent)
}
