package render

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func air(t *testing.T, s string) *value {
	t.Helper()
	v, err := decodeLoose(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func doc(t *testing.T, s string) *value {
	t.Helper()
	v, err := readJSON(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

const base = `{"domain":"warden.example.com"}`

func with(t *testing.T, key, v string) *value {
	t.Helper()
	d := doc(t, base)
	put(d, key, doc(t, v))
	return d
}

func rejects(t *testing.T, d *value, text string) {
	t.Helper()
	_, err := parse(d)
	var e *Error
	if !errors.As(err, &e) || !strings.Contains(err.Error(), text) {
		t.Errorf("want %q, got %v", text, err)
	}
}

func TestBadInputIsNamed(t *testing.T) {
	rejects(t, with(t, "domain", `"https://x"`), "domain")
	rejects(t, with(t, "domian", `"x"`), `unknown key "domian"`)
	rejects(t, with(t, "https", `"yes"`), "https")
}

func TestDomainMustBeAName(t *testing.T) {
	for _, bad := range []string{"127.0.0.1", "192.168.178.20", "10.1", "1.2.3.0x4"} {
		rejects(t, with(t, "domain", `"`+bad+`"`), "domain: passkeys do not work with an IP address")
	}
	for _, good := range []string{"1.example.com", "10.0.0.1.example", "warden.0xyz"} {
		if _, err := parse(with(t, "domain", `"`+good+`"`)); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
}

// Levels and clients are now in Airlock's file. An old warden.yaml gets told where.
func TestOldSectionsPointToAirlock(t *testing.T) {
	rejects(t, with(t, "servers", `{"a":{"tools":{"read":["x"]}}}`), "servers: the levels of a server are tool_groups in airlock.yaml now")
	rejects(t, with(t, "clients", `{"bot":{}}`), "clients: clients are agents in airlock.yaml now")
}

func TestDuration(t *testing.T) {
	if ms, err := duration("x", doc(t, `"30m"`)); ms != 18e5 || err != nil {
		t.Error(ms, err)
	}
	for _, v := range []string{`"5s"`, `"25h"`, `"30"`, `30`, `null`} {
		if _, err := duration("x", doc(t, v)); err == nil {
			t.Error(v)
		}
	}
}

func TestLocalhost(t *testing.T) {
	if _, err := parse(with(t, "domain", `"localhost"`)); err != nil {
		t.Error(err)
	}
	rejects(t, with(t, "domain", `"localhost."`), "domain")
}

func TestRun(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("warden.yaml", base)
	write("airlock.yaml", `{"providers":{"mail":{"type":"http","url":"http://mail:1/mcp"}},"agents":{"bot":{"services":["mail"]},"new":{}}}`)
	o := Options{Input: filepath.Join(dir, "warden.yaml"), Hashes: filepath.Join(dir, "clients.json"), Secret: filepath.Join(dir, "management"), Airlock: filepath.Join(dir, "airlock.yaml"), Output: filepath.Join(dir, "out.yaml")}
	res, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Changed || !slices.Equal(res.Missing, []string{"bot", "new"}) || !slices.Equal(res.Config.Clients, []string{"bot", "new"}) {
		t.Errorf("%+v", res)
	}
	// Without a change nothing is written again, and the secret stays.
	before, _ := os.ReadFile(o.Output)
	if res, err = Run(o); err != nil || res.Changed {
		t.Errorf("%+v %v", res, err)
	}
	if after, _ := os.ReadFile(o.Output); string(after) != string(before) {
		t.Error("content changed")
	}
	if st, _ := os.Stat(o.Output); st.Mode().Perm() != 0o600 {
		t.Error(st.Mode())
	}
	if st, _ := os.Stat(o.Secret); st.Mode().Perm() != 0o400 {
		t.Error(st.Mode())
	}
	// The session key is created next to it, is a different one, and survives a new management secret.
	key, err := os.ReadFile(filepath.Join(dir, "session-id-key"))
	secret, _ := os.ReadFile(o.Secret)
	if err != nil || len(key) != 64 || string(key) == string(secret) || !strings.Contains(string(before), string(key)) {
		t.Error("session key", err, len(key))
	}
	os.Remove(o.Secret)
	if _, err = Run(o); err != nil {
		t.Error(err)
	}
	if again, _ := os.ReadFile(filepath.Join(dir, "session-id-key")); string(again) != string(key) {
		t.Error("session key changed")
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			t.Error("leftover temporary file:", e.Name())
		}
	}
	// Without an agent there is nobody Warden could ask for.
	write("airlock.yaml", `{"providers":{"mail":{}}}`)
	if _, err := Run(o); err == nil || !strings.Contains(err.Error(), "airlock.yaml: agents: at least one agent") {
		t.Error(err)
	}
	write("airlock.yaml", `{"agents":{"Bot":{}}}`)
	if _, err := Run(o); err == nil || !strings.Contains(err.Error(), "agents.Bot") {
		t.Error(err)
	}
}

// An empty secret would protect nothing, and an empty session key would give every session the same key.
func TestEmptySecretIsRefused(t *testing.T) {
	for _, name := range []string{"management", "session-id-key"} {
		_, o := files(t, base)
		empty := filepath.Join(filepath.Dir(o.Secret), name)
		os.WriteFile(empty, []byte(" \n"), 0o600)
		_, err := Run(o)
		var e *Error
		if !errors.As(err, &e) || !strings.Contains(err.Error(), empty+" is empty") {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := os.Stat(o.Output); err == nil {
			t.Errorf("%s: configuration written anyway", name)
		}
	}
}

func TestMissingFile(t *testing.T) {
	_, err := Run(Options{Input: filepath.Join(t.TempDir(), "warden.yaml")})
	if err == nil || !strings.Contains(err.Error(), "cp warden.example.yaml") {
		t.Error(err)
	}
}

func TestLocalhostNeedsNoCaddy(t *testing.T) {
	d := with(t, "domain", `"localhost"`)
	put(d, "https", doc(t, `"caddy"`))
	rejects(t, d, "https: use none with domain localhost")
	c, err := parse(with(t, "domain", `"localhost"`))
	if err != nil || c.Origin() != "http://localhost:8798" {
		t.Error(c, err)
	}
	if c, _ := parse(doc(t, base)); c.Origin() != "https://warden.example.com" {
		t.Error(c.Origin())
	}
}
