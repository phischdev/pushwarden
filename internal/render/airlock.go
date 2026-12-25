package render

import (
	"encoding/json"
	"fmt"
	"math"
	"path/filepath"
	"slices"
	"strings"
)

// The user's airlock.yaml is in Airlock's own format. Warden passes it on, including what it does not know: providers,
// services and levels (tool_groups), agents with their services. Airlock checks whether the result is valid.
//
// Warden owns some values that safety depends on, and the token of each agent. If the file says something else there,
// that is an error. Nothing is overwritten silently.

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

// plain returns the value in the form encoding/json writes.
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

// section is a part of the file that Warden adds to. at is its path, for error messages.
type section struct {
	at string
	m  map[string]any
}

// sub returns the section below key and creates it if it is missing or empty.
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

// fix sets a value that Warden owns. The same value in the file is fine.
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

// secrets are created by Warden and known only to the gateway; the app knows management as well.
type secrets struct{ management, sessionKey string }

func (c *Config) fixedValues(secret secrets) []fixed {
	return []fixed{
		{"server.port", 4111, whyOwn}, {"server.host", "0.0.0.0", whyOwn},
		{"server.auth_required", true, whySafe}, {"server.require_agent_tokens", true, whySafe}, {"server.expose_tools_api", "none", whySafe},
		{"server.management_api.enabled", true, whyOwn}, {"server.management_api.api_secret", secret.management, whyOwn},
		// Without this key Airlock picks random session ids, and rules for "this session" would not survive a restart.
		{"server.session_id_key", secret.sessionKey, whyOwn},
		{"server.management_api.host", "127.0.0.1", whySafe}, {"server.management_api.port", 4113, whyOwn},
		{"server.management_api.insecure_remote_bind", false, whySafe}, {"server.management_api.expose_hook_api", false, whySafe},
		// Decisions come only from the app, through the management API. So Airlock gets no approval channel of its own.
		{"approvals.provider", []string{}, "Warden is the only place for approvals, remove it"},
		{"approvals.timeout_ms", c.TimeoutMS, whyTimeout},
		{"approvals.grants.max_duration_ms", int64(tenYears), whyOwn}, // otherwise "always" would not work
		{"audit.db_path", "/data/airlock-audit.db", whyOwn},
		// Empty: otherwise Airlock hides harmless fields such as "key" from the user but still runs the real value.
		{"audit.redact_fields", []string{}, "would hide values you are asked to approve, remove it; audit.redact_tool_fields works"},
		{"providers.airlock.type", "builtin", whyOwn}, {"providers.airlock.enabled", false, whySafe},
	}
}

// oldSwitches are outdated Airlock keys that would undo the fixed values.
var oldSwitches = map[string]bool{"expose_management_api": true, "expose_hook_api": false}

// airlockConfig merges Warden's values into the user's airlock.yaml. hashes holds the SHA-256 of each client's token.
func (c *Config) airlockConfig(user *value, hashes map[string]string, secret secrets) (map[string]any, error) {
	out, _ := user.plain().(map[string]any)
	if out == nil {
		out = map[string]any{}
	}
	root := section{"", out}
	for _, f := range c.fixedValues(secret) {
		if err := root.apply(f); err != nil {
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

// apply sets one fixed value, given by its path from this section.
func (s section) apply(f fixed) error {
	path := strings.Split(f.path, ".")
	last := len(path) - 1
	for _, key := range path[:last] {
		var err error
		if s, err = s.sub(key); err != nil {
			return err
		}
	}
	if f.path == "server.expose_tools_api" && s.m["expose_tools_api"] == false {
		delete(s.m, "expose_tools_api") // Airlock's older spelling of "none"
	}
	return s.fix(path[last], f.want, f.why)
}

// hideByDefault turns two of Airlock's defaults around; the user can switch each entry back on.
// forward_meta: what an agent sends in _meta shows up neither in the request nor in the log. inherit_env: a command line
// tool would otherwise get all secrets of the gateway.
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

// readAgents: the clients are the agents from airlock.yaml. Their names appear in tokens and in the app.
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

// addAgents locks every agent of the file.
func (c *Config) addAgents(root section, hashes map[string]string) error {
	agents, err := root.sub("agents")
	if err != nil {
		return err
	}
	for _, name := range c.Clients {
		agent, err := agents.sub(name)
		if err != nil {
			return err
		}
		if err := agent.lock(name, hashes[name]); err != nil {
			return err
		}
	}
	return nil
}

// lock gives an agent its token and shuts out Airlock's defaults: it may only do what it was given.
func (s section) lock(name, hash string) error {
	where := airlockFile + ": agents." + name
	handsOut := "Warden hands out tokens, remove it and run ./warden token " + name
	if _, ok := s.m["token"]; ok {
		return fail(where+".token", handsOut)
	}
	if hash != "" {
		if err := s.fix("token_sha256", hash, handsOut); err != nil {
			return err
		}
	} else if _, ok := s.m["token_sha256"]; ok {
		return fail(where+".token_sha256", handsOut)
	}
	if err := s.fix("inherit_default", false, "is fixed by Warden for safety: an agent gets only its own services"); err != nil {
		return err
	}
	// Airlock's own approval tools stay closed: approving is only possible in Warden. Airlock accepts single raw names
	// here even for an agent with services.
	deny, isList := s.m["deny"].([]any)
	if !isList && s.m["deny"] != nil {
		return fail(where+".deny", "expected a list, for example [github/delete_repo]")
	}
	for _, b := range closedBuiltins {
		if !slices.Contains(deny, any(b)) {
			deny = append(deny, b)
		}
	}
	s.m["deny"] = deny
	return nil
}

// airlockNotes returns hints about the user's file, without naming values.
func (c *Config) airlockNotes(user *value) []string {
	providers := user.get("providers")
	if !providers.isMap() {
		return nil
	}
	var notes []string
	for _, name := range providers.keys {
		headers := providers.items[name].get("headers")
		if !headers.isMap() {
			continue
		}
		for _, k := range headers.keys {
			if v, _ := headers.items[k].str(); v != "" && secretRE.MatchString(k) && !refsRE.MatchString(v) {
				notes = append(notes, fmt.Sprintf("airlock.yaml: providers.%s.headers.%s looks like a secret in plain text; ${NAME} here and NAME=… in secrets.env keeps it out of this file", name, k))
			}
		}
	}
	return notes
}

// samePath reports whether both names lead to one file. The user's file and the generated one can both be called
// airlock.yaml, and overwriting the user's would destroy it.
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
