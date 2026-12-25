// Package render builds Airlock's configuration: the user's airlock.yaml (services, levels and agents in Airlock's own
// format) plus the settings from warden.yaml. This file has no file access; files.go reads and writes.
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
	// Browsers read every host whose last part is a number as an IPv4 address, also short or hexadecimal ones.
	addressRE = regexp.MustCompile(`\.(\d+|0x[0-9a-f]*)$`)
)

// tenYears: an approval for "always" is one that lasts very long.
const tenYears = 10 * 365 * 24 * 3600 * 1000

var closedBuiltins = []string{"airlock/request_approval", "airlock/await_approval", "airlock/ask_user"}

// Error means the input is wrong. The message names the place and never repeats a secret.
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

// Config holds the values from warden.yaml. Clients are the agents from airlock.yaml, once that file is read.
type Config struct {
	Domain, HTTPS string
	TimeoutMS     int64
	Clients       []string
	// Notes are hints that are not errors, such as a secret in plain text.
	Notes []string
}

// Origin is the address of the app. Passkeys are bound to it.
func (c *Config) Origin() string {
	if c.Domain == "localhost" {
		return "http://localhost:8798"
	}
	return "https://" + c.Domain
}

// moved: keys that used to be in warden.yaml and now belong in Airlock's own file.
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
	domain, err := parseDomain(doc.get("domain"))
	if err != nil {
		return nil, err
	}
	c := &Config{Domain: domain, HTTPS: "none", TimeoutMS: 30 * 6e4}
	if v := doc.get("https"); v != nil && v.kind != null {
		c.HTTPS, _ = v.str()
	}
	if c.HTTPS != "caddy" && c.HTTPS != "none" {
		return nil, fail("https", "caddy or none")
	}
	if domain == "localhost" && c.HTTPS == "caddy" {
		return nil, fail("https", "use none with domain localhost")
	}
	if v := doc.get("approval_timeout"); v != nil && v.kind != null {
		if c.TimeoutMS, err = duration("approval_timeout", v); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func parseDomain(v *value) (string, error) {
	domain, ok := v.str()
	// Browsers treat localhost as secure: passkeys work there over plain http, without a certificate.
	if domain == "localhost" {
		return domain, nil
	}
	if addressRE.MatchString(domain) {
		return "", fail("domain", "passkeys do not work with an IP address, use a host name such as warden.example.com")
	}
	if !ok || len(domain) > 253 || !hostRE.MatchString(domain) {
		return "", fail("domain", "expected a lowercase host name such as warden.example.com")
	}
	return domain, nil
}

// placeholderHash stands in for a client without a token. Nobody knows a token for it, so the client exists but cannot
// sign in yet.
func placeholderHash(client, secret string) string {
	sum := sha256.Sum256([]byte("no token yet: " + client + " " + secret))
	return hex.EncodeToString(sum[:])
}
