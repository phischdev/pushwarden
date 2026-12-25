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

// ErrSubscription: the subscription is unusable or points to a foreign host.
var ErrSubscription = errors.New("push: invalid subscription")

// Warden calls these addresses itself later. Without a fixed list that would be a way into the internal
// network.
var hostRE = regexp.MustCompile(`^(?:(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+push\.apple\.com|fcm\.googleapis\.com|updates\.push\.services\.mozilla\.com)$`)

func checkEndpoint(s string) error {
	if len(s) > 2048 {
		return fmt.Errorf("%w: address too long", ErrSubscription)
	}
	u, err := url.Parse(s)
	// Do not pass on the reason: it would contain the address, and that is a secret.
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("%w: address", ErrSubscription)
	}
	if host := strings.TrimSuffix(u.Host, ":443"); !hostRE.MatchString(host) {
		return fmt.Errorf("%w: host", ErrSubscription)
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
		return store.PushSub{}, fmt.Errorf("%w: key", ErrSubscription)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	return store.PushSub{Endpoint: s.Endpoint, P256dh: b64(pub), Auth: b64(auth)}, nil
}

// Subject checks the contact for the push service (RFC 8292) and returns it in the form webpush-go expects: the
// library adds "mailto:" itself.
func Subject(s string) (string, error) {
	if addr, ok := strings.CutPrefix(s, "mailto:"); ok {
		if a, err := mail.ParseAddress(addr); err == nil && a.Address == addr {
			return addr, nil
		}
	} else if u, err := url.Parse(s); err == nil && u.Scheme == "https" && u.Host != "" {
		return s, nil
	}
	return "", errors.New("push: contact must start with mailto: or https://")
}

// NewHTTPClient follows no redirects and uses no proxy from the environment, otherwise the host list could be
// bypassed.
func NewHTTPClient() *http.Client { return newHTTPClient(dialTimeout) }

func newHTTPClient(dial time.Duration) *http.Client {
	return &http.Client{
		Timeout:       sendTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			Proxy: nil,
			// Shorter than sendTimeout, so a hanging connection attempt can be recognised as such and is
			// repeated.
			DialContext:         (&net.Dialer{Timeout: dial}).DialContext,
			ForceAttemptHTTP2:   true,
			TLSHandshakeTimeout: sendTimeout,
			IdleConnTimeout:     90 * time.Second,
			MaxIdleConnsPerHost: 4,
		},
	}
}
