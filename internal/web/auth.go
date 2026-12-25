// Package web ist Wardens HTTP-Schnittstelle.
package web

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/phischdev/pushwarden/internal/store"
)

const (
	// SessionCookie trägt das geheime Token. Auf http://localhost heißen die Cookies ohne __Host- und sind nicht Secure:
	// Der Präfix verlangt Secure, und nicht jeder Browser nimmt Secure-Cookies über http an. Nach außen und ins Protokoll geht nur Session.ID.
	SessionCookie  = "__Host-warden"
	loginCookie    = "__Host-warden-login"
	registerCookie = "__Host-warden-register"

	sessionTTL  = 30 * 24 * time.Hour
	ceremonyTTL = 2 * time.Minute
	codeTTL     = 10 * time.Minute
	maxBody     = 64 << 10
	// Eine Passkey-Antwort braucht wenige KiB.
	maxPublicBody = 16 << 10

	// Unangemeldete teilen sich wenige Plätze, damit sie die Routen mit Sitzung nicht ausbremsen.
	maxPublic  = 4
	publicWait = 5 * time.Second

	maxFails   = 10
	failWindow = time.Minute

	// Crockford-Base32: ohne I, L, O und U, damit sich der Code abtippen lässt.
	codeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	codeLen      = 20
)

type AuthConfig struct {
	// Origin ist die eine erlaubte Herkunft, z. B. https://warden.example.test.
	Origin string
	// OnSessionEnd wird mit der öffentlichen ID jeder vorzeitig beendeten Sitzung aufgerufen.
	OnSessionEnd func(sessionID string)
	// Now ist nur für Tests; leer heißt time.Now.
	Now func() time.Time
}

type Auth struct {
	// secure: die App läuft über https. Nur auf http://localhost nicht.
	secure bool
	st     *store.Store
	wa     *webauthn.WebAuthn
	cfg    AuthConfig
	// seal versiegelt Login-Zeremonien im Cookie. Der Schlüssel lebt nur so lange wie der Prozess.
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
		panic(err) // nur bei falscher Schlüssellänge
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
		{"DELETE /api/passkeys/{id}", false, a.removePasskey},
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

// RequireOrigin verlangt bei ändernden Anfragen genau die eigene Herkunft. Ein fehlender Header
// reicht nicht: Browser schicken ihn bei diesen Methoden immer.
func (a *Auth) RequireOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if o := r.Header.Values("Origin"); len(o) != 1 || o[0] != a.cfg.Origin {
				writeError(w, http.StatusForbidden, "fremde Herkunft")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// limitPublic liest zuerst den ganzen Körper: Wer langsam sendet, soll keinen Platz belegen.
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

// SessionFrom liefert die Sitzung hinter RequireSession. Ihre ID ist die Kennung für Decider und Pusher.
func SessionFrom(ctx context.Context) store.Session {
	s, _ := ctx.Value(sessionKey{}).(store.Session)
	return s
}

// RequireSession schließt RequireOrigin ein, damit keine Route es vergessen kann.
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

// cookieHash liefert den SHA-256 des Tokens, so wie er in der Datenbank steht.
func cookieHash(r *http.Request, name string) ([32]byte, bool) {
	c, err := r.Cookie(name)
	if err != nil {
		return [32]byte{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil || len(raw) != 32 {
		return [32]byte{}, false
	}
	return sha256.Sum256(raw), true
}

func newToken() (value string, hash [32]byte) {
	raw := make([]byte, 32)
	rand.Read(raw)
	return base64.RawURLEncoding.EncodeToString(raw), sha256.Sum256(raw)
}

// cookie: der Name, wie er bei dieser Origin heißt.
func (a *Auth) cookie(name string) string {
	if a.secure {
		return name
	}
	return strings.TrimPrefix(name, "__Host-")
}

func (a *Auth) setCookie(w http.ResponseWriter, name, value string, ttl time.Duration) {
	c := &http.Cookie{Name: a.cookie(name), Value: value, Path: "/", MaxAge: int(ttl / time.Second),
		Secure: a.secure, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if ttl <= 0 {
		c.MaxAge = -1
	}
	http.SetCookie(w, c)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (a *Auth) internal(w http.ResponseWriter, err error) {
	if !errors.Is(err, context.Canceled) {
		slog.Error("Anmeldung: interner Fehler", "fehler", err)
	}
	writeError(w, http.StatusInternalServerError, "interner Fehler")
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err == nil {
		err = json.Unmarshal(raw, v)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "request not readable")
	}
	return err == nil
}

// cleanName: Der Name ist frei gewählt und steht später in Listen.
func cleanName(s, fallback string) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s))
	if rs := []rune(s); len(rs) > 60 {
		s = string(rs[:60])
	}
	if s == "" {
		return fallback
	}
	return s
}

// IssueCode legt einen Einmal-Code für einen neuen Passkey an (10 Minuten).
func IssueCode(ctx context.Context, st *store.Store, now time.Time) (string, error) {
	raw := make([]byte, codeLen)
	rand.Read(raw)
	for i, b := range raw {
		raw[i] = codeAlphabet[b&31]
	}
	return string(raw), st.AddCode(ctx, sha256.Sum256(raw), now, now.Add(codeTTL))
}

func codeHash(s string) [32]byte {
	s = strings.NewReplacer(" ", "", "-", "", "O", "0", "I", "1", "L", "1").Replace(strings.ToUpper(s))
	return sha256.Sum256([]byte(s))
}

// codeFailed zählt Fehlversuche aller Absender zusammen. Ein richtiger Code gilt immer, auch über der
// Grenze: Sonst könnte ein Angreifer mit Dauerfeuer den Nutzer aussperren. Erraten lässt sich ein Code mit
// 100 Bit in 10 Minuten auch ohne Grenze nicht.
func (a *Auth) codeFailed(w http.ResponseWriter) {
	now := a.cfg.Now()
	a.failMu.Lock()
	if now.Sub(a.failStart) >= failWindow {
		a.failStart, a.fails = now, 0
	}
	a.fails++
	n, wait := a.fails, failWindow-now.Sub(a.failStart)
	a.failMu.Unlock()
	a.warns.warn("Einmal-Code abgelehnt")
	if n > maxFails {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
		writeError(w, http.StatusTooManyRequests, "too many failed attempts")
		return
	}
	writeError(w, http.StatusForbidden, "code invalid or expired")
}

func (a *Auth) registerBegin(w http.ResponseWriter, r *http.Request) {
	var in struct{ Code, Name string }
	if !readJSON(w, r, &in) {
		return
	}
	if in.Code == "" {
		writeError(w, http.StatusBadRequest, "code missing")
		return
	}
	u, err := a.st.User(r.Context())
	if err != nil {
		a.internal(w, err)
		return
	}
	cc, sess, err := a.wa.BeginRegistration(u,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationRequired,
		}),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
		webauthn.WithExclusions(webauthn.Credentials(u.Passkeys).CredentialDescriptors()),
		func(o *protocol.PublicKeyCredentialCreationOptions) error {
			o.Timeout = int(ceremonyTTL.Milliseconds())
			return nil
		})
	if err != nil {
		a.internal(w, err)
		return
	}
	now := a.cfg.Now()
	token, hash := newToken()
	err = a.st.StartRegistration(r.Context(), codeHash(in.Code), hash, store.AuthCeremony{
		Name: cleanName(in.Name, "Passkey"), Session: *sess, ExpiresAt: now.Add(ceremonyTTL)}, now)
	if errors.Is(err, store.ErrNotFound) {
		a.codeFailed(w)
		return
	}
	if err != nil {
		a.internal(w, err)
		return
	}
	a.setCookie(w, registerCookie, token, ceremonyTTL)
	writeJSON(w, http.StatusOK, cc)
}

// takeRegistration verbraucht die Zeremonie dieses Browsers, bevor irgendetwas geprüft wird. Nur gelesen
// wird vorher: Ein Verbindungsabbruch soll keinen Einmal-Code kosten.
func (a *Auth) takeRegistration(w http.ResponseWriter, r *http.Request) (store.AuthCeremony, []byte, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		writeError(w, http.StatusBadRequest, "request not readable")
		return store.AuthCeremony{}, nil, false
	}
	a.setCookie(w, registerCookie, "", 0)
	hash, ok := cookieHash(r, a.cookie(registerCookie))
	if !ok {
		writeError(w, http.StatusForbidden, "this step expired, please start again")
		return store.AuthCeremony{}, nil, false
	}
	c, err := a.st.TakeAuthCeremony(r.Context(), hash, a.cfg.Now())
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusForbidden, "this step expired, please start again")
		return c, nil, false
	}
	if err != nil {
		a.internal(w, err)
		return c, nil, false
	}
	return c, raw, true
}

func (a *Auth) rejectPasskey(w http.ResponseWriter, what string, err error) {
	a.warns.warn(what+" abgelehnt", "fehler", err)
	writeError(w, http.StatusForbidden, "passkey check failed")
}

func (a *Auth) registerFinish(w http.ResponseWriter, r *http.Request) {
	c, raw, ok := a.takeRegistration(w, r)
	if !ok {
		return
	}
	u, err := a.st.User(r.Context())
	if err != nil {
		a.internal(w, err)
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(raw)
	if err != nil {
		a.rejectPasskey(w, "Registrierung", err)
		return
	}
	cred, err := a.wa.CreateCredential(u, c.Session, parsed)
	if err != nil {
		a.rejectPasskey(w, "Registrierung", err)
		return
	}
	for _, p := range u.Passkeys {
		if bytes.Equal(p.ID, cred.ID) {
			writeError(w, http.StatusConflict, "this passkey is already registered")
			return
		}
	}
	if err := a.st.AddPasskey(r.Context(), c.Name, *cred, a.cfg.Now()); err != nil {
		a.internal(w, err)
		return
	}
	slog.Info("Passkey angelegt", "name", c.Name)
	writeJSON(w, http.StatusCreated, map[string]int{"passkeys": len(u.Passkeys) + 1})
}

// loginState ist eine Login-Zeremonie, versiegelt im Cookie statt in der Datenbank.
type loginState struct {
	Name      string
	Session   webauthn.SessionData
	ExpiresAt time.Time
}

// loginAD bindet das Siegel an diesen einen Zweck.
var loginAD = []byte("warden-login-v1")

func (a *Auth) sealLogin(s loginState) (string, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(a.seal.Seal(nil, nil, raw, loginAD)), nil
}

func (a *Auth) openLogin(r *http.Request) (loginState, error) {
	var s loginState
	c, err := r.Cookie(a.cookie(loginCookie))
	if err != nil {
		return s, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil {
		return s, err
	}
	if raw, err = a.seal.Open(nil, nil, raw, loginAD); err != nil {
		return s, err
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		return s, err
	}
	if !a.cfg.Now().Before(s.ExpiresAt) {
		return s, errors.New("abgelaufen")
	}
	return s, nil
}

// loginBegin nennt keine Passkey-IDs (auffindbare Passkeys), weil hier noch niemand angemeldet ist.
// Es fasst die Datenbank nicht an.
func (a *Auth) loginBegin(w http.ResponseWriter, r *http.Request) {
	var in struct{ Name string }
	if !readJSON(w, r, &in) {
		return
	}
	ca, sess, err := a.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired),
		func(o *protocol.PublicKeyCredentialRequestOptions) error {
			o.Timeout = int(ceremonyTTL.Milliseconds())
			return nil
		})
	if err != nil {
		a.internal(w, err)
		return
	}
	sealed, err := a.sealLogin(loginState{Name: cleanName(in.Name, "Browser"), Session: *sess, ExpiresAt: a.cfg.Now().Add(ceremonyTTL)})
	if err != nil {
		a.internal(w, err)
		return
	}
	a.setCookie(w, loginCookie, sealed, ceremonyTTL)
	writeJSON(w, http.StatusOK, ca)
}

func (a *Auth) loginFinish(w http.ResponseWriter, r *http.Request) {
	a.setCookie(w, loginCookie, "", 0)
	c, err := a.openLogin(r)
	if err != nil {
		writeError(w, http.StatusForbidden, "this step expired, please start again")
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(r.Body)
	if err != nil {
		a.rejectPasskey(w, "Anmeldung", err)
		return
	}
	u, err := a.st.User(r.Context())
	if err != nil {
		a.internal(w, err)
		return
	}
	_, cred, err := a.wa.ValidatePasskeyLogin(func(_, handle []byte) (webauthn.User, error) {
		if !bytes.Equal(handle, u.ID) {
			return nil, errors.New("unbekannter Benutzer")
		}
		return u, nil
	}, c.Session, parsed)
	// Rückläufiger Zähler heißt: womöglich kopiert. Dauerhaft 0 (iCloud) löst das nicht aus.
	if err == nil && cred.Authenticator.CloneWarning {
		err = errors.New("Zähler rückläufig")
	}
	if err != nil {
		a.rejectPasskey(w, "Anmeldung", err)
		return
	}
	var old webauthn.Credential
	for _, p := range u.Passkeys {
		if bytes.Equal(p.ID, cred.ID) {
			old = p
		}
	}
	prev, err := a.session(r)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		a.internal(w, err)
		return
	}
	now := a.cfg.Now()
	id := make([]byte, 16)
	rand.Read(id)
	sess := store.Session{ID: base64.RawURLEncoding.EncodeToString(id), Name: c.Name, ExpiresAt: now.Add(sessionTTL)}
	token, hash := newToken()
	// Erst hier, nach gültiger Unterschrift, wird die Challenge verbraucht.
	err = a.st.StartSession(r.Context(), old, *cred, sess, hash, sha256.Sum256([]byte(c.Session.Challenge)), prev.ID, now)
	if errors.Is(err, store.ErrNotFound) {
		a.rejectPasskey(w, "Anmeldung", errors.New("Vorgang schon verbraucht oder Passkey inzwischen benutzt oder entfernt"))
		return
	}
	if err != nil {
		a.internal(w, err)
		return
	}
	if prev.ID != "" {
		a.cfg.OnSessionEnd(prev.ID)
	}
	slog.Info("Angemeldet", "sitzung", sess.ID, "name", sess.Name)
	a.setCookie(w, SessionCookie, token, sessionTTL)
	writeJSON(w, http.StatusOK, map[string]string{"session": sess.ID})
}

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
	slog.Info("Sitzung beendet", "sitzung", id)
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

func (a *Auth) removePasskey(w http.ResponseWriter, r *http.Request) {
	id, err := base64.RawURLEncoding.DecodeString(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "passkey not found")
		return
	}
	ended, err := a.st.RemovePasskey(r.Context(), id, SessionFrom(r.Context()).ID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "passkey not found")
		return
	case errors.Is(err, store.ErrLastPasskey):
		writeError(w, http.StatusConflict, "the last passkey can't be removed")
		return
	case err != nil:
		a.internal(w, err)
		return
	}
	for _, s := range ended {
		a.cfg.OnSessionEnd(s)
	}
	slog.Info("Passkey entfernt", "beendete_sitzungen", len(ended))
	w.WriteHeader(http.StatusNoContent)
}
