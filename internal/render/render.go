// Package render legt Wardens Teil zu Airlocks Konfiguration: die airlock.yaml des Nutzers (mit Diensten, Ebenen und
// Agenten in Airlocks eigenem Format) plus die Einstellungen aus warden.yaml. Reine Funktionen ohne
// Dateizugriff; die Dateien liest und schreibt files.go.
package render

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	nameRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)
	hostRE   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	secretRE = regexp.MustCompile(`(?i)authorization|token|key|secret|cookie`)
	durRE    = regexp.MustCompile(`^(\d+)(s|m|h)$`)
)

// tenYears: „always“ ist eine Freigabe mit sehr langer Laufzeit.
const tenYears = 10 * 365 * 24 * 3600 * 1000

var closedBuiltins = []string{"airlock/request_approval", "airlock/await_approval", "airlock/ask_user"}

// Error: Die Eingabe ist falsch. Die Meldung nennt die Stelle und wiederholt keine Geheimnisse.
type Error struct{ msg string }

func (e *Error) Error() string { return e.msg }

func fail(where, text string) error { return &Error{where + ": " + text} }

func only(where string, v *value, keys ...string) error {
	if !v.isMap() {
		return fail(where, "expected a map")
	}
	for _, k := range v.keys {
		if !slices.Contains(keys, k) {
			return fail(where, fmt.Sprintf("unknown key %q (known: %s)", k, strings.Join(keys, ", ")))
		}
	}
	return nil
}

// names: Fehlt der Schlüssel, ist die Liste leer. Ein leerer Wert ist dagegen keine Liste.
func names(where string, v *value) ([]string, error) {
	if v == nil {
		return nil, nil
	}
	if v.kind != sequence {
		return nil, fail(where, "expected a list of names")
	}
	out := make([]string, 0, len(v.list))
	for _, item := range v.list {
		s, ok := item.str()
		if !ok {
			return nil, fail(where, "expected a list of names")
		}
		out = append(out, s)
	}
	return out, nil
}

func duration(where string, v *value) (int64, error) {
	s, _ := v.str()
	m := durRE.FindStringSubmatch(s)
	var ms int64
	if m != nil {
		n, err := strconv.ParseInt(m[1], 10, 64)
		if err == nil && n < 1<<40 {
			ms = n * map[string]int64{"s": 1e3, "m": 6e4, "h": 36e5}[m[2]]
		}
	}
	if ms < 10_000 || ms > 24*36e5 {
		return 0, fail(where, "expected a time between 10s and 24h, such as 30m")
	}
	return ms, nil
}

// Config: was aus warden.yaml gelesen ist. Clients sind die Agenten aus airlock.yaml (agents), sobald sie gelesen ist.
type Config struct {
	Domain, HTTPS string
	TimeoutMS     int64
	Clients       []string
	// Notes: Hinweise ohne Fehler, etwa ein Geheimnis im Klartext.
	Notes []string
}

// Origin: Adresse der App, an die Passkeys gebunden sind.
func (c *Config) Origin() string {
	if c.Domain == "localhost" {
		return "http://localhost:8798"
	}
	return "https://" + c.Domain
}

// moved: Was früher in warden.yaml stand, steht jetzt in Airlocks eigener Datei. Warden übersetzt nichts mehr.
var moved = map[string]string{
	"servers": "the levels of a server are tool_groups in airlock.yaml now",
	"clients": "clients are agents in airlock.yaml now, with the services they get",
}

func parse(doc *value) (*Config, error) {
	for _, k := range doc.keys {
		if why, ok := moved[k]; ok {
			return nil, fail(k, why)
		}
	}
	if err := only("warden.yaml", doc, "domain", "https", "approval_timeout"); err != nil {
		return nil, err
	}
	domain, ok := doc.get("domain").str()
	// localhost ist erlaubt: Browser halten es für sicher, Passkeys gehen dort auch ohne Zertifikat.
	if !ok || domain != "localhost" && (len(domain) > 253 || !hostRE.MatchString(domain)) {
		return nil, fail("domain", "expected a lowercase host name such as warden.example.com")
	}
	c := &Config{Domain: domain, HTTPS: "none", TimeoutMS: 30 * 6e4}
	if v := doc.get("https"); v != nil && v.kind != null {
		c.HTTPS, _ = v.str()
	}
	if c.HTTPS != "caddy" && c.HTTPS != "none" {
		return nil, fail("https", "caddy or none")
	}
	// localhost braucht kein Zertifikat: Browser halten es für sicher, Passkeys gehen über http am veröffentlichten Port.
	if domain == "localhost" && c.HTTPS == "caddy" {
		return nil, fail("https", "use none with domain localhost")
	}
	if v := doc.get("approval_timeout"); v != nil && v.kind != null {
		var err error
		if c.TimeoutMS, err = duration("approval_timeout", v); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// placeholderHash: Für einen Client ohne Token ein Hash, zu dem niemand den Token kennt. Er existiert, kann sich aber
// noch nicht anmelden.
func placeholderHash(client, secret string) string {
	sum := sha256.Sum256([]byte("no token yet: " + client + " " + secret))
	return hex.EncodeToString(sum[:])
}
