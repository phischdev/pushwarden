package web

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/phischdev/pushwarden/internal/store"
)

// loginState is a login ceremony, sealed in the cookie instead of stored in the database.
type loginState struct {
	Name      string
	Session   webauthn.SessionData
	ExpiresAt time.Time
}

// loginAD binds the seal to this one purpose.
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
		return s, errors.New("expired")
	}
	return s, nil
}

// loginBegin names no passkey IDs (discoverable passkeys), because nobody is signed in yet. It does not touch the
// database.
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
		a.rejectPasskey(w, "sign-in", err)
		return
	}
	u, err := a.st.User(r.Context())
	if err != nil {
		a.internal(w, err)
		return
	}
	_, cred, err := a.wa.ValidatePasskeyLogin(func(_, handle []byte) (webauthn.User, error) {
		if !bytes.Equal(handle, u.ID) {
			return nil, errors.New("unknown user")
		}
		return u, nil
	}, c.Session, parsed)
	// A counter that goes backwards means the passkey may have been copied. A counter that stays 0 (iCloud) does
	// not trigger this.
	if err == nil && cred.Authenticator.CloneWarning {
		err = errors.New("signature counter went backwards")
	}
	if err != nil {
		a.rejectPasskey(w, "sign-in", err)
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
	// The challenge is used up only here, after a valid signature.
	err = a.st.StartSession(r.Context(), old, *cred, sess, hash, sha256.Sum256([]byte(c.Session.Challenge)), prev.ID, now)
	if errors.Is(err, store.ErrNotFound) {
		a.rejectPasskey(w, "sign-in", errors.New("ceremony already used, or passkey used or removed in the meantime"))
		return
	}
	if err != nil {
		a.internal(w, err)
		return
	}
	if prev.ID != "" {
		a.cfg.OnSessionEnd(prev.ID)
	}
	slog.Info("signed in", "session", sess.ID, "name", sess.Name)
	a.setCookie(w, SessionCookie, token, sessionTTL)
	writeJSON(w, http.StatusOK, map[string]string{"session": sess.ID})
}
