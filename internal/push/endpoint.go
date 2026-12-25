package push

import (
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/SherClockHolmes/webpush-go"

	"github.com/phischdev/pushwarden/internal/store"
)

// ErrSubscription: Die Anmeldung ist unbrauchbar oder zeigt auf einen fremden Host.
var ErrSubscription = errors.New("push: ungültige Anmeldung")

// Warden ruft diese Adressen später selbst auf. Ohne feste Liste wäre das ein Weg ins interne Netz.
var hostRE = regexp.MustCompile(`^(?:(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+push\.apple\.com|fcm\.googleapis\.com|updates\.push\.services\.mozilla\.com)$`)

func checkEndpoint(s string) error {
	if len(s) > 2048 {
		return fmt.Errorf("%w: Adresse zu lang", ErrSubscription)
	}
	u, err := url.Parse(s)
	// Den Grund nicht weitergeben: Er enthielte die Adresse, und die ist ein Geheimnis.
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("%w: Adresse", ErrSubscription)
	}
	if host := strings.TrimSuffix(u.Host, ":443"); !hostRE.MatchString(host) {
		return fmt.Errorf("%w: Host", ErrSubscription)
	}
	return nil
}

func checkSubscription(s webpush.Subscription) (store.PushSub, error) {
	if err := checkEndpoint(s.Endpoint); err != nil {
		return store.PushSub{}, err
	}
	decode := func(v string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(v, "="))
		if err != nil {
			return nil
		}
		return b
	}
	pub, auth := decode(s.Keys.P256dh), decode(s.Keys.Auth)
	if _, err := ecdh.P256().NewPublicKey(pub); err != nil || len(auth) != 16 {
		return store.PushSub{}, fmt.Errorf("%w: Schlüssel", ErrSubscription)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	return store.PushSub{Endpoint: s.Endpoint, P256dh: b64(pub), Auth: b64(auth)}, nil
}

// Subject prüft die Kontaktangabe für den Push-Dienst (RFC 8292) und bringt sie in die Form,
// die webpush-go erwartet: Die Bibliothek setzt "mailto:" selbst davor.
func Subject(s string) (string, error) {
	if addr, ok := strings.CutPrefix(s, "mailto:"); ok {
		if a, err := mail.ParseAddress(addr); err == nil && a.Address == addr {
			return addr, nil
		}
	} else if u, err := url.Parse(s); err == nil && u.Scheme == "https" && u.Host != "" {
		return s, nil
	}
	return "", errors.New("push: Kontaktangabe muss mit mailto: oder https:// beginnen")
}

// NewHTTPClient folgt keinen Weiterleitungen und nutzt keinen Proxy aus der Umgebung, sonst ließe
// sich die Host-Liste umgehen.
func NewHTTPClient() *http.Client { return newHTTPClient(dialTimeout) }

func newHTTPClient(dial time.Duration) *http.Client {
	return &http.Client{
		Timeout:       sendTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			Proxy: nil,
			// Kürzer als sendTimeout, damit ein hängender Aufbau als solcher erkennbar ist und wiederholt wird.
			DialContext:         (&net.Dialer{Timeout: dial}).DialContext,
			ForceAttemptHTTP2:   true,
			TLSHandshakeTimeout: sendTimeout,
			IdleConnTimeout:     90 * time.Second,
			MaxIdleConnsPerHost: 4,
		},
	}
}
