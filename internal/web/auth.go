// Package web is Warden's HTTP interface.
package web

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/phischdev/pushwarden/internal/store"
)

const (
	// SessionCookie carries the secret token. On http://localhost the cookies have no __Host- prefix and are not
	// Secure: the prefix requires Secure, and not every browser accepts Secure cookies over http. Only Session.ID
	// ever leaves Warden or reaches a log.
	SessionCookie  = "__Host-warden"
	loginCookie    = "__Host-warden-login"
	registerCookie = "__Host-warden-register"

	sessionTTL  = 30 * 24 * time.Hour
	ceremonyTTL = 2 * time.Minute
	codeTTL     = 10 * time.Minute
	maxBody     = 64 << 10
	// A passkey answer needs only a few KiB.
	maxPublicBody = 16 << 10

	// Visitors without a session share a few slots, so they cannot slow down the routes with a session.
	maxPublic  = 4
	publicWait = 5 * time.Second

	maxFails   = 10
	failWindow = time.Minute

	// Crockford base32: no I, L, O or U, so the code is easy to type.
	codeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	codeLen      = 20
)

type AuthConfig struct {
	// Origin is the one allowed origin, e.g. https://warden.example.test.
	Origin string
	// OnSessionEnd is called with the public ID of every session that ends early.
	OnSessionEnd func(sessionID string)
	// Now is only for tests; empty means time.Now.
	Now func() time.Time
}

type Auth struct {
	// secure: the app runs over https. False only on http://localhost.
	secure bool
	st     *store.Store
	wa     *webauthn.WebAuthn
	cfg    AuthConfig
	// seal seals login ceremonies in the cookie. The key lives only as long as the process.
	seal   cipher.AEAD
	public chan struct{}
	warns  warner

	failMu    sync.Mutex
	failStart time.Time
	fails     int
}

func NewAuth(st *store.Store, wa *webauthn.WebAuthn, cfg AuthConfig) *Auth {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.OnSessionEnd == nil {
		cfg.OnSessionEnd = func(string) {}
	}
	key := make([]byte, 32)
	rand.Read(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err) // only with a wrong key length
	}
	seal, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		panic(err)
	}
	return &Auth{secure: !strings.HasPrefix(cfg.Origin, "http://"), st: st, wa: wa, cfg: cfg, seal: seal, public: make(chan struct{}, maxPublic)}
}

type route struct {
	pattern string
	public  bool
	handler http.HandlerFunc
}

func (a *Auth) routes() []route {
	return []route{
		{"POST /api/login/begin", true, a.loginBegin},
		{"POST /api/login/finish", true, a.loginFinish},
		{"POST /api/register/begin", true, a.registerBegin},
		{"POST /api/register/finish", true, a.registerFinish},
		{"POST /api/logout", false, a.logout},
		{"GET /api/sessions", false, a.listSessions},
		{"DELETE /api/sessions/{id}", false, a.endSession},
		{"GET /api/passkeys", false, a.listPasskeys},
	}
}

func (a *Auth) Mount(mux *http.ServeMux) {
	for _, r := range a.routes() {
		if r.public {
			mux.Handle(r.pattern, a.RequireOrigin(a.limitPublic(r.handler)))
		} else {
			mux.Handle(r.pattern, a.RequireSession(r.handler))
		}
	}
}

// RequireOrigin demands exactly our own origin for changing requests. A missing header is not enough: browsers
// always send it with these methods.
func (a *Auth) RequireOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if o := r.Header.Values("Origin"); len(o) != 1 || o[0] != a.cfg.Origin {
				writeError(w, http.StatusForbidden, "foreign origin")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// limitPublic reads the whole body first: a slow sender must not hold a slot.
func (a *Auth) limitPublic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPublicBody))
		if err != nil {
			writeError(w, http.StatusBadRequest, "request not readable")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		ctx, cancel := context.WithTimeout(r.Context(), publicWait)
		defer cancel()
		select {
		case a.public <- struct{}{}:
			defer func() { <-a.public }()
		case <-ctx.Done():
			w.Header().Set("Retry-After", "5")
			writeError(w, http.StatusServiceUnavailable, "busy right now, please try again shortly")
			return
		}
		next.ServeHTTP(w, r)
	})
}

type sessionKey struct{}

// SessionFrom returns the session behind RequireSession. Its ID identifies it for the decider and the pusher.
func SessionFrom(ctx context.Context) store.Session {
	s, _ := ctx.Value(sessionKey{}).(store.Session)
	return s
}

// RequireSession includes RequireOrigin, so no route can forget it.
func (a *Auth) RequireSession(next http.Handler) http.Handler {
	return a.RequireOrigin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, err := a.session(r)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "not signed in")
			return
		}
		if err != nil {
			a.internal(w, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionKey{}, s)))
	}))
}

func (a *Auth) session(r *http.Request) (store.Session, error) {
	h, ok := cookieHash(r, a.cookie(SessionCookie))
	if !ok {
		return store.Session{}, store.ErrNotFound
	}
	return a.st.SessionByToken(r.Context(), h, a.cfg.Now())
}
