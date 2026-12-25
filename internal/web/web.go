package web

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
	"github.com/phischdev/pushwarden/internal/push"
	"github.com/phischdev/pushwarden/internal/store"
)

// Source returns the open requests.
type Source interface {
	Pending(ctx context.Context) ([]airlock.Request, error)
}

type AppConfig struct {
	Auth    *Auth
	Store   *store.Store
	Airlock Gateway
	Decider *decide.Decider
	Pusher  *push.Pusher
	Events  *Events
	// HookToken: if empty, the route /hook does not exist.
	HookToken string
	// Kick triggers an immediate poll; it is buffered, and sending never blocks.
	Kick chan<- struct{}
}

// App is the approval page and its API.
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
		{"POST /api/passkeys/{id}/remove/begin", false, a.removePasskeyBegin},
		{"POST /api/passkeys/{id}/remove/finish", false, a.removePasskeyFinish},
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

// Handler contains everything, including the sign-in routes.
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
	return secureHeaders(strictTransport(a.cfg.Auth.cfg.Origin), mux)
}

// strictTransport returns the HSTS header for this origin. Browsers apply it to every port of a host, so localhost never
// gets one: other local services there run over http. Subdomains are left out, they may not belong to Warden.
func strictTransport(origin string) string {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "localhost" || strings.HasSuffix(u.Hostname(), ".localhost") {
		return ""
	}
	return "max-age=31536000"
}

func secureHeaders(hsts string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		if hsts != "" {
			h.Set("Strict-Transport-Security", hsts)
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
			// The browser itself says where a request comes from, even for GET without Origin.
			if site, ok := r.Header["Sec-Fetch-Site"]; ok && len(site) > 0 && (len(site) != 1 || site[0] != "same-origin") {
				writeError(w, http.StatusForbidden, "foreign origin")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (a *App) logError(what string, err error) {
	if !errors.Is(err, context.Canceled) {
		slog.Error("app: "+what, "err", err)
	}
}

func (a *App) fail(w http.ResponseWriter, err error) {
	status, code, msg := failure(err)
	if code == "internal" {
		a.logError("internal error", err)
	}
	writeJSON(w, status, apiError{msg, code})
}
