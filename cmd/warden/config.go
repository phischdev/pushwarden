package main

import (
	"errors"
	"fmt"
	"net"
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
	hookToken                 string   // leer: keine Route /hook
	pushProxy                 *url.URL // nil: Push-Dienste direkt aufrufen
	decide                    decide.Config
}

// loadConfig meldet alle Fehler auf einmal und nennt nur Namen, nie Werte von Geheimnissen.
func loadConfig(env func(string) string) (config, error) {
	var errs []error
	get := func(name, def string) string {
		if v := env(name); v != "" {
			return v
		}
		if def == "" {
			errs = append(errs, fmt.Errorf("%s fehlt", name))
		}
		return def
	}
	c := config{
		listen:     get("WARDEN_LISTEN", "127.0.0.1:8798"),
		db:         get("WARDEN_DB", ""),
		origin:     get("WARDEN_ORIGIN", ""),
		rpID:       get("WARDEN_RP_ID", ""),
		airlockURL: get("WARDEN_AIRLOCK_URL", "http://127.0.0.1:4113"),
	}
	if _, _, err := net.SplitHostPort(c.listen); err != nil {
		errs = append(errs, errors.New("WARDEN_LISTEN: erwartet Adresse:Port"))
	}
	if c.origin != "" {
		u, err := url.Parse(c.origin)
		// http nur für localhost: Browser halten es für sicher, Passkeys und Service Worker gehen dort ohne Zertifikat.
		local := err == nil && u.Scheme == "http" && u.Hostname() == "localhost" && c.origin == "http://"+u.Host && u.Port() != "80"
		if err != nil || !local && (u.Scheme != "https" || u.Hostname() == "" || c.origin != "https://"+strings.ToLower(u.Host) || u.Port() == "443") {
			errs = append(errs, errors.New("WARDEN_ORIGIN: erwartet https://name ohne Pfad, klein geschrieben, oder http://localhost[:Port]"))
		} else if c.rpID != "" && u.Hostname() != c.rpID && !strings.HasSuffix(u.Hostname(), "."+c.rpID) {
			errs = append(errs, errors.New("WARDEN_RP_ID passt nicht zu WARDEN_ORIGIN"))
		}
	}
	if u, err := url.Parse(c.airlockURL); err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.User != nil {
		errs = append(errs, errors.New("WARDEN_AIRLOCK_URL: erwartet http(s)://host:port ohne Zugangsdaten"))
	}
	var err error
	if c.airlockSecret, err = airlockSecret(env); err != nil {
		errs = append(errs, err)
	}
	if c.hookToken = env("WARDEN_HOOK_TOKEN"); strings.ContainsFunc(c.hookToken, unicode.IsSpace) {
		errs = append(errs, errors.New("WARDEN_HOOK_TOKEN: keine Leerzeichen oder Umbrüche"))
	}
	// Die eigene Adresse ist nach RFC 8292 eine gültige Kontaktangabe.
	if c.vapidSubject = env("WARDEN_VAPID_SUBJECT"); c.vapidSubject == "" {
		c.vapidSubject = c.origin
		if strings.HasPrefix(c.origin, "http://") {
			c.vapidSubject = "mailto:warden@localhost" // http ist dort keine gültige Kontaktangabe
		}
	} else if _, err := push.Subject(c.vapidSubject); err != nil {
		errs = append(errs, errors.New("WARDEN_VAPID_SUBJECT: erwartet mailto:... oder https://..."))
	}
	if v := env("WARDEN_PUSH_PROXY"); v != "" {
		if c.pushProxy, err = push.ParseProxyURL(v); err != nil {
			errs = append(errs, errors.New("WARDEN_PUSH_PROXY: erwartet http://host:port"))
		}
	}
	if c.decide, err = decide.LoadConfig(env("WARDEN_CALL_GRANTS"), env("WARDEN_HARMLESS_FILE")); err != nil {
		errs = append(errs, err)
	}
	if c.decide.Rules, err = decide.ParseSwitch("WARDEN_RULES", env("WARDEN_RULES")); err != nil {
		errs = append(errs, err)
	}
	return c, errors.Join(errs...)
}

func airlockSecret(env func(string) string) (string, error) {
	s, file := env("WARDEN_AIRLOCK_SECRET"), env("WARDEN_AIRLOCK_SECRET_FILE")
	switch {
	case s != "" && file != "":
		return "", errors.New("nur eines von WARDEN_AIRLOCK_SECRET und WARDEN_AIRLOCK_SECRET_FILE setzen")
	case s == "" && file == "":
		return "", errors.New("WARDEN_AIRLOCK_SECRET oder WARDEN_AIRLOCK_SECRET_FILE fehlt")
	case file != "":
		raw, err := os.ReadFile(file)
		if err != nil {
			return "", fmt.Errorf("WARDEN_AIRLOCK_SECRET_FILE: %w", err)
		}
		s = string(raw)
	}
	if s = strings.TrimSpace(s); s == "" || strings.ContainsAny(s, "\r\n") {
		return "", errors.New("Airlock-Geheimnis ist leer oder mehrzeilig")
	}
	return s, nil
}
