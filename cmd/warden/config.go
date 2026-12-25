package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"unicode"

	"github.com/phischdev/pushwarden/internal/decide"
	"github.com/phischdev/pushwarden/internal/push"
)

type config struct {
	listen, db, origin, rpID  string
	airlockURL, airlockSecret string
	vapidSubject              string
	hookToken                 string   // empty: no /hook route
	pushProxy                 *url.URL // nil: call the push services directly
	decide                    decide.Config
}

// loadConfig reports all errors at once. They name variables only, never the value of a secret.
func loadConfig(env func(string) string) (config, error) {
	var errs []error
	get := func(name, def string) string {
		if v := env(name); v != "" {
			return v
		}
		if def == "" {
			errs = append(errs, fmt.Errorf("%s is missing", name))
		}
		return def
	}
	c := config{
		listen:     get("WARDEN_LISTEN", "127.0.0.1:8798"),
		db:         get("WARDEN_DB", ""),
		origin:     get("WARDEN_ORIGIN", ""),
		rpID:       get("WARDEN_RP_ID", ""),
		airlockURL: get("WARDEN_AIRLOCK_URL", "http://127.0.0.1:4113"),
		hookToken:  env("WARDEN_HOOK_TOKEN"),
	}
	if _, _, err := net.SplitHostPort(c.listen); err != nil {
		errs = append(errs, errors.New("WARDEN_LISTEN: expected address:port"))
	}
	if c.origin != "" {
		errs = append(errs, checkOrigin(c.origin, c.rpID))
	}
	if u, err := url.Parse(c.airlockURL); err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.User != nil {
		errs = append(errs, errors.New("WARDEN_AIRLOCK_URL: expected http(s)://host:port without credentials"))
	}
	if strings.ContainsFunc(c.hookToken, unicode.IsSpace) {
		errs = append(errs, errors.New("WARDEN_HOOK_TOKEN: spaces and line breaks are not allowed"))
	}
	var err error
	c.airlockSecret, err = airlockSecret(env)
	errs = append(errs, err)
	c.vapidSubject, err = vapidSubject(env("WARDEN_VAPID_SUBJECT"), c.origin)
	errs = append(errs, err)
	if v := env("WARDEN_PUSH_PROXY"); v != "" {
		if c.pushProxy, err = push.ParseProxyURL(v); err != nil {
			errs = append(errs, errors.New("WARDEN_PUSH_PROXY: expected http://host:port"))
		}
	}
	c.decide, err = decide.LoadConfig(env("WARDEN_CALL_GRANTS"), env("WARDEN_HARMLESS_FILE"))
	errs = append(errs, err)
	c.decide.Rules, err = decide.ParseSwitch("WARDEN_RULES", env("WARDEN_RULES"))
	errs = append(errs, err)
	return c, errors.Join(errs...) // Join skips the nil ones
}

func checkOrigin(origin, rpID string) error {
	u, err := url.Parse(origin)
	if err != nil || !isLocalOrigin(origin, u) && !isPublicOrigin(origin, u) {
		return errors.New("WARDEN_ORIGIN: expected https://name in lowercase and without a path, or http://localhost[:port]")
	}
	if _, err := netip.ParseAddr(u.Hostname()); err == nil {
		return errors.New("WARDEN_ORIGIN: passkeys do not work with an IP address, use a host name")
	}
	if rpID != "" && u.Hostname() != rpID && !strings.HasSuffix(u.Hostname(), "."+rpID) {
		return errors.New("WARDEN_RP_ID does not match WARDEN_ORIGIN")
	}
	return nil
}

// isLocalOrigin: http is accepted for localhost only. Browsers treat it as secure, so passkeys and service workers work
// there without a certificate.
func isLocalOrigin(origin string, u *url.URL) bool {
	return u.Scheme == "http" && u.Hostname() == "localhost" && origin == "http://"+u.Host && u.Port() != "80"
}

func isPublicOrigin(origin string, u *url.URL) bool {
	return u.Scheme == "https" && u.Hostname() != "" && origin == "https://"+strings.ToLower(u.Host) && u.Port() != "443"
}

// vapidSubject returns the contact address for the push services. By default it is the origin, which RFC 8292 allows for
// https addresses only.
func vapidSubject(subject, origin string) (string, error) {
	if subject == "" {
		if strings.HasPrefix(origin, "http://") {
			return "mailto:warden@localhost", nil
		}
		return origin, nil
	}
	if _, err := push.Subject(subject); err != nil {
		return "", errors.New("WARDEN_VAPID_SUBJECT: expected mailto:... or https://...")
	}
	return subject, nil
}

func airlockSecret(env func(string) string) (string, error) {
	s, file := env("WARDEN_AIRLOCK_SECRET"), env("WARDEN_AIRLOCK_SECRET_FILE")
	switch {
	case s != "" && file != "":
		return "", errors.New("set only one of WARDEN_AIRLOCK_SECRET and WARDEN_AIRLOCK_SECRET_FILE")
	case s == "" && file == "":
		return "", errors.New("WARDEN_AIRLOCK_SECRET or WARDEN_AIRLOCK_SECRET_FILE is missing")
	case file != "":
		raw, err := os.ReadFile(file)
		if err != nil {
			return "", fmt.Errorf("WARDEN_AIRLOCK_SECRET_FILE: %w", err)
		}
		s = string(raw)
	}
	if s = strings.TrimSpace(s); s == "" || strings.ContainsAny(s, "\r\n") {
		return "", errors.New("the Airlock secret is empty or has more than one line")
	}
	return s, nil
}
