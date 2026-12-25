package web

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/phischdev/pushwarden/internal/store"
)

// cleanName: the name is chosen freely and appears in lists later.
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

// IssueCode creates a one-time code for a new passkey (10 minutes).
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

// codeFailed counts the failures of all senders together. A correct code always works, even above the limit:
// otherwise an attacker could lock the user out by sending wrong codes nonstop. A code of 100 bits cannot be
// guessed in 10 minutes even without a limit.
func (a *Auth) codeFailed(w http.ResponseWriter) {
	now := a.cfg.Now()
	a.failMu.Lock()
	if now.Sub(a.failStart) >= failWindow {
		a.failStart, a.fails = now, 0
	}
	a.fails++
	n, wait := a.fails, failWindow-now.Sub(a.failStart)
	a.failMu.Unlock()
	a.warns.warn("one-time code rejected")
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

// takeRegistration uses up this browser's ceremony before anything is checked. Only the body is read first: a
// dropped connection should not cost a one-time code.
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
	a.warns.warn(what+" rejected", "err", err)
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
		a.rejectPasskey(w, "registration", err)
		return
	}
	cred, err := a.wa.CreateCredential(u, c.Session, parsed)
	if err != nil {
		a.rejectPasskey(w, "registration", err)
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
	slog.Info("passkey added", "name", c.Name)
	writeJSON(w, http.StatusCreated, map[string]int{"passkeys": len(u.Passkeys) + 1})
}
