package render

import (
	"encoding/json"
	"fmt"
	"math"
	"path/filepath"
	"slices"
	"strings"
)

// Die airlock.yaml des Nutzers ist Airlocks eigenes Format. Warden reicht sie durch, auch was es nicht kennt: Provider,
// Dienste und Ebenen (tool_groups), Agenten mit ihren Diensten. Ob das Ergebnis gültig ist, prüft Airlock.
//
// Warden gehören einige Werte, an denen die Sicherheit hängt, und an jedem Agenten der Token. Steht dort in der Datei
// etwas anderes, ist das ein Fehler. Still überschrieben wird nichts.

const airlockFile = "airlock.yaml"

func readAirlock(name string) (*value, error) {
	v, err := readWith(name, decodeLoose)
	if err != nil {
		return nil, err
	}
	if !v.isMap() {
		return nil, fail(airlockFile, "expected a map")
	}
	return v, nil
}

// plain: der Wert, wie ihn encoding/json schreibt.
func (v *value) plain() any {
	if v == nil {
		return nil
	}
	switch v.kind {
	case mapping:
		m := make(map[string]any, len(v.keys))
		for _, k := range v.keys {
			m[k] = v.items[k].plain()
		}
		return m
	case sequence:
		l := make([]any, len(v.list))
		for i, x := range v.list {
			l[i] = x.plain()
		}
		return l
	case text:
		return v.text
	case number:
		if v.num == math.Trunc(v.num) && math.Abs(v.num) < 1<<53 {
			return int64(v.num)
		}
		return v.num
	case boolean:
		return v.yes
	}
	return nil
}

// section: ein Teil der Datei zum Ergänzen. Fehlt er oder ist er leer, entsteht er.
type section struct {
	at string
	m  map[string]any
}

func (s section) sub(key string) (section, error) {
	at := strings.TrimPrefix(s.at+"."+key, ".")
	if s.m[key] == nil {
		s.m[key] = map[string]any{}
	}
	m, ok := s.m[key].(map[string]any)
	if !ok {
		return section{}, fail(airlockFile+": "+at, "expected a map")
	}
	return section{at, m}, nil
}

func same(a, b any) bool {
	x, err1 := json.Marshal(a)
	y, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && string(x) == string(y)
}

// fix setzt einen Wert, der Warden gehört. Derselbe Wert in der Datei stört nicht.
func (s section) fix(key string, want any, why string) error {
	if got, ok := s.m[key]; ok && !same(got, want) {
		return fail(airlockFile+": "+strings.TrimPrefix(s.at+"."+key, "."), why)
	}
	s.m[key] = want
	return nil
}

type fixed struct {
	path string
	want any
	why  string
}

const (
	whySafe    = "is fixed by Warden for safety, remove it"
	whyOwn     = "is set by Warden, remove it"
	whyTimeout = "set approval_timeout in warden.yaml instead"
)

// secrets: was Warden selbst erzeugt und nur der Gateway kennt (management auch die App).
type secrets struct{ management, sessionKey string }

func (c *Config) fixedValues(secret secrets) []fixed {
	return []fixed{
		{"server.port", 4111, whyOwn}, {"server.host", "0.0.0.0", whyOwn},
		{"server.auth_required", true, whySafe}, {"server.require_agent_tokens", true, whySafe}, {"server.expose_tools_api", "none", whySafe},
		{"server.management_api.enabled", true, whyOwn}, {"server.management_api.api_secret", secret.management, whyOwn},
		// Ohne den Schlüssel würfelte Airlock die Session-IDs, und Regeln für „diese Session“ überstünden keinen Neustart.
		{"server.session_id_key", secret.sessionKey, whyOwn},
		{"server.management_api.host", "127.0.0.1", whySafe}, {"server.management_api.port", 4113, whyOwn},
		{"server.management_api.insecure_remote_bind", false, whySafe}, {"server.management_api.expose_hook_api", false, whySafe},
		// Entscheidungen kommen nur aus der App, die die Management-API fragt. Darum kein eigener Freigabe-Kanal.
		{"approvals.provider", []string{}, "Warden is the only place for approvals, remove it"},
		{"approvals.timeout_ms", c.TimeoutMS, whyTimeout},
		{"approvals.grants.max_duration_ms", int64(tenYears), whyOwn}, // sonst ginge „always“ nicht
		{"audit.db_path", "/data/airlock-audit.db", whyOwn},
		// Leer: Sonst verbirgt Airlock harmlose Felder wie „key“ vor dem Nutzer, ausgeführt wird trotzdem der echte Wert.
		{"audit.redact_fields", []string{}, "would hide values you are asked to approve, remove it; audit.redact_tool_fields works"},
		{"providers.airlock.type", "builtin", whyOwn}, {"providers.airlock.enabled", false, whySafe},
	}
}

// oldSwitches: veraltete Schreibweisen von Airlock, die die festen Werte wieder umschalten würden.
var oldSwitches = map[string]bool{"expose_management_api": true, "expose_hook_api": false}

// airlockConfig: user ist die airlock.yaml des Nutzers, hashes je Client der SHA-256 seines Tokens.
func (c *Config) airlockConfig(user *value, hashes map[string]string, secret secrets) (map[string]any, error) {
	out, _ := user.plain().(map[string]any)
	if out == nil {
		out = map[string]any{}
	}
	root := section{"", out}
	for _, f := range c.fixedValues(secret) {
		s, path := root, strings.Split(f.path, ".")
		for _, key := range path[:len(path)-1] {
			var err error
			if s, err = s.sub(key); err != nil {
				return nil, err
			}
		}
		if f.path == "server.expose_tools_api" && s.m["expose_tools_api"] == false {
			delete(s.m, "expose_tools_api") // so schrieb Airlock „none“ früher
		}
		if err := s.fix(path[len(path)-1], f.want, f.why); err != nil {
			return nil, err
		}
	}
	server, _ := root.sub("server")
	for key, want := range oldSwitches {
		if got, ok := server.m[key]; ok && !same(got, want) {
			return nil, fail(airlockFile+": server."+key, whySafe)
		}
	}
	approvals, _ := root.sub("approvals")
	if _, ok := approvals.m["mode"]; !ok {
		approvals.m["mode"] = "sync"
	}
	hideByDefault(out)
	return out, c.addAgents(root, hashes)
}

// hideByDefault: Zwei Vorgaben von Airlock dreht Warden um, der Nutzer kann sie je Eintrag wieder einschalten.
// forward_meta: Was ein Agent in _meta mitschickt, steht nicht in der Anfrage und nicht im Log. inherit_env: Ein
// Kommandozeilen-Werkzeug bekäme sonst alle Geheimnisse des Gateways.
func hideByDefault(out map[string]any) {
	providers, _ := out["providers"].(map[string]any)
	for _, p := range providers {
		p, _ := p.(map[string]any)
		switch p["type"] {
		case "http", "sse", "stdio":
			if _, ok := p["forward_meta"]; !ok {
				p["forward_meta"] = false
			}
		}
	}
	clis, _ := out["clis"].(map[string]any)
	for _, c := range clis {
		if c, ok := c.(map[string]any); ok && c["inherit_env"] == nil {
			c["inherit_env"] = false
		}
	}
}

// readAgents: Die Clients sind die Agenten aus airlock.yaml. Ihre Namen tauchen in Tokens und in der App auf.
func (c *Config) readAgents(user *value) error {
	agents := user.get("agents")
	if !agents.isMap() || len(agents.keys) == 0 {
		return fail(airlockFile+": agents", "at least one agent is needed")
	}
	for _, name := range agents.keys {
		if !nameRE.MatchString(name) {
			return fail(airlockFile+": agents."+name, "use lowercase letters, digits and hyphens")
		}
	}
	c.Clients = slices.Clone(agents.keys)
	return nil
}

// addAgents gibt jedem Agenten seinen Token und schließt Airlocks Vorgaben aus: Er darf nur, was ihm gegeben ist.
func (c *Config) addAgents(root section, hashes map[string]string) error {
	s, err := root.sub("agents")
	if err != nil {
		return err
	}
	for _, n := range c.Clients {
		a, err := s.sub(n)
		if err != nil {
			return err
		}
		if _, ok := a.m["token"]; ok {
			return fail(airlockFile+": agents."+n+".token", "Warden hands out tokens, remove it and run ./warden token "+n)
		}
		if h := hashes[n]; h != "" {
			if err := a.fix("token_sha256", h, "Warden hands out tokens, remove it and run ./warden token "+n); err != nil {
				return err
			}
		} else if _, ok := a.m["token_sha256"]; ok {
			return fail(airlockFile+": agents."+n+".token_sha256", "Warden hands out tokens, remove it and run ./warden token "+n)
		}
		if err := a.fix("inherit_default", false, "is fixed by Warden for safety: an agent gets only its own services"); err != nil {
			return err
		}
		// Airlocks eigene Werkzeuge für Freigaben bleiben zu: Freigeben geht nur in Warden. Als einzelne Rohnamen nimmt
		// Airlock sie auch bei einem Agenten mit services an.
		deny, _ := a.m["deny"].([]any)
		for _, b := range closedBuiltins {
			if !slices.ContainsFunc(deny, func(x any) bool { return x == b }) {
				deny = append(deny, b)
			}
		}
		a.m["deny"] = deny
	}
	return nil
}

// airlockNotes: Hinweise zur Datei des Nutzers, ohne Werte zu nennen.
func (c *Config) airlockNotes(user *value) []string {
	var notes []string
	providers := user.get("providers")
	if !providers.isMap() {
		return nil
	}
	for _, name := range providers.keys {
		p := providers.items[name]
		if h := p.get("headers"); h.isMap() {
			for _, k := range h.keys {
				if v, _ := h.items[k].str(); v != "" && secretRE.MatchString(k) && !refsRE.MatchString(v) {
					notes = append(notes, fmt.Sprintf("airlock.yaml: providers.%s.headers.%s looks like a secret in plain text; ${NAME} here and NAME=… in secrets.env keeps it out of this file", name, k))
				}
			}
		}
	}
	return notes
}

// samePath: Die Datei des Nutzers und die erzeugte heißen beide leicht airlock.yaml. Überschreiben wäre fatal.
func samePath(a, b string) bool {
	x, err1 := filepath.Abs(a)
	y, err2 := filepath.Abs(b)
	if err1 != nil || err2 != nil {
		return a == b
	}
	if rx, err := filepath.EvalSymlinks(x); err == nil {
		x = rx
	}
	if ry, err := filepath.EvalSymlinks(y); err == nil {
		y = ry
	}
	return x == y
}
