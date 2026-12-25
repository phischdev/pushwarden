package web

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strings"
	"time"
)

// cookieHash returns the SHA-256 of the token, as stored in the database.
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

// cookie returns the cookie's name for this origin.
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
