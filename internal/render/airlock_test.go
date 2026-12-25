package render

import (
	"encoding/json"
	"strings"
	"testing"
)

const two = `{"domain":"localhost","approval_timeout":"30m"}`

func merged(t *testing.T, airlock string) (map[string]any, []string, error) {
	t.Helper()
	c, err := parse(doc(t, two))
	if err != nil {
		t.Fatal(err)
	}
	user := air(t, airlock)
	if user.get("agents") == nil {
		put(user, "agents", air(t, "bot: {}"))
	}
	if err := c.readAgents(user); err != nil {
		return nil, nil, err
	}
	out, err := c.airlockConfig(user, map[string]string{"bot": "h"}, secrets{"mgmt-secret", "session-key"})
	if err != nil {
		return nil, nil, err
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]any{}
	json.Unmarshal(raw, &m)
	return m, c.airlockNotes(user), nil
}

func at(m map[string]any, path string) any {
	var v any = m
	for _, k := range strings.Split(path, "|") {
		x, _ := v.(map[string]any)
		v = x[k]
	}
	return v
}

// Everything Warden does not know arrives unchanged, also options that do not exist yet.
func TestAirlockFilePassesThrough(t *testing.T) {
	m, _, err := merged(t, `
providers:
  github:
    type: http
    url: https://api.githubcopilot.com/mcp/
    oauth: true
    oauth_callback_port: 18432
    request_timeout_ms: 120000
    future_option: { a: [1, 2.5, true, null, 2026-01-01, "x"], 7: seven }
  Local_Tool: { type: stdio, command: npx, args: [-y, thing], env: { K: "${K}" } }
approvals:
  batch_window_ms: 500
  previews: { "github/merge": { tool: github/get_me } }
audit: { retention_days: 0, redact_tool_fields: { github/merge: [note] } }
server: { allowed_origins: [https://x.example] }
security: { limits: { max_concurrent_calls_per_agent: 3 } }
tool_groups: { gh: { match: "github/*", read: { tools: [get_me] } } }
agents: { bot: { services: [gh], groups: [coding] }, mine: { allow: [github/get_me] } }
profiles: { mine: { ask: ["github/*"] } }
something_new: { deep: { er: 0x1F } }
`)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"providers|github|future_option": `{"7":"seven","a":[1,2.5,true,null,"2026-01-01","x"]}`,
		"providers|github|oauth":         `true`, "providers|github|request_timeout_ms": `120000`,
		"providers|Local_Tool|env|K": `"${K}"`,
		"approvals|batch_window_ms":  `500`, "approvals|previews|github/merge|tool": `"github/get_me"`,
		"audit|retention_days": `0`, "audit|redact_tool_fields|github/merge": `["note"]`,
		"server|allowed_origins": `["https://x.example"]`, "security|limits|max_concurrent_calls_per_agent": `3`,
		"agents|mine|allow": `["github/get_me"]`, "profiles|mine|ask": `["github/*"]`, "something_new|deep|er": `31`,
		"tool_groups|gh|read|tools": `["get_me"]`, "agents|bot|services": `["gh"]`, "agents|bot|groups": `["coding"]`,
		// Next to it, Warden's part:
		"server|management_api|host": `"127.0.0.1"`, "server|auth_required": `true`, "approvals|provider": `[]`, "approvals|timeout_ms": `1800000`,
		"audit|redact_fields": `[]`, "providers|airlock|enabled": `false`, "agents|bot|inherit_default": `false`,
		"agents|bot|token_sha256": `"h"`, "agents|mine|inherit_default": `false`,
		"agents|bot|deny":  `["airlock/request_approval","airlock/await_approval","airlock/ask_user"]`,
		"agents|mine|deny": `["airlock/request_approval","airlock/await_approval","airlock/ask_user"]`,
	} {
		if got, _ := json.Marshal(at(m, path)); string(got) != want {
			t.Errorf("%s: %s, want %s", path, got, want)
		}
	}
}

func TestFixedValuesAreNotOverwrittenSilently(t *testing.T) {
	const p = "providers: { github: {} }\n"
	for in, want := range map[string]string{
		"server: { port: 80 }":                                       "server.port",
		"server: { host: 127.0.0.1 }":                                "server.host",
		"server: { auth_required: false }":                           "server.auth_required",
		"server: { require_agent_tokens: false }":                    "server.require_agent_tokens",
		"server: { expose_tools_api: all }":                          "server.expose_tools_api",
		"server: { expose_management_api: false }":                   "server.expose_management_api",
		"server: { expose_hook_api: true }":                          "server.expose_hook_api",
		"server: { management_api: { host: 0.0.0.0 } }":              "server.management_api.host",
		"server: { management_api: { api_secret: hunter2 } }":        "server.management_api.api_secret",
		"server: { session_id_key: hunter2 }":                        "server.session_id_key",
		"server: { management_api: { insecure_remote_bind: true } }": "server.management_api.insecure_remote_bind",
		"approvals: { provider: { type: stdio } }":                   "approvals.provider",
		"approvals: { timeout_ms: 5 }":                               "approval_timeout in warden.yaml",
		"approvals: { grants: { max_duration_ms: 5 } }":              "approvals.grants.max_duration_ms",
		"audit: { db_path: /x }":                                     "audit.db_path",
		"audit: { redact_fields: [key] }":                            "audit.redact_fields",
		"server: [1]":                                                "server: expected a map",
		"agents: { bot: { token: x } }":                              "agents.bot.token: Warden hands out tokens",
		"agents: { bot: { token_sha256: abc } }":                     "agents.bot.token_sha256: Warden hands out tokens",
		"agents: { bot: { inherit_default: true } }":                 "agents.bot.inherit_default",
	} {
		_, _, err := merged(t, p+in)
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "mgmt-secret") {
			t.Errorf("%s: %v", in, err)
		}
	}
	if _, _, err := merged(t, "providers: { github: {}, airlock: { type: builtin, enabled: true } }"); err == nil || !strings.Contains(err.Error(), "providers.airlock.enabled") {
		t.Error(err)
	}
	// The same values may be there.
	if _, _, err := merged(t, p+"server: { port: 4111, auth_required: true, expose_tools_api: false, management_api: { enabled: true } }\naudit: { redact_fields: [] }\napprovals:\n"); err != nil {
		t.Error(err)
	}
}

// default_profile applies to no client: it may only do what it was given itself.
func TestDefaultProfileReachesNoClient(t *testing.T) {
	m, _, err := merged(t, "providers: { github: {} }\ndefault_profile: open\nprofiles: { open: { allow: ['*'] } }")
	if err != nil {
		t.Fatal(err)
	}
	if at(m, "agents|bot|inherit_default") != false {
		t.Error("default_profile would apply to the client")
	}
	// A block that is already there is not added twice.
	m, _, _ = merged(t, "agents: { bot: { deny: [airlock/ask_user, x/y] } }")
	if got, _ := json.Marshal(at(m, "agents|bot|deny")); string(got) != `["airlock/ask_user","x/y","airlock/request_approval","airlock/await_approval"]` {
		t.Errorf("%s", got)
	}
}

func TestPlainSecretIsOnlyANote(t *testing.T) {
	_, notes, err := merged(t, "providers: { github: { headers: { Authorization: Bearer hunter2, X-Key: '${K}', Accept: x } } }")
	if err != nil || len(notes) != 1 || !strings.Contains(notes[0], "providers.github.headers.Authorization") || strings.Contains(notes[0], "hunter2") {
		t.Error(notes, err)
	}
}

// _meta from the agent and the environment of the gateway stay closed unless the user opens them.
func TestHiddenByDefault(t *testing.T) {
	m, _, _ := merged(t, "providers: { a: { type: http, url: 'http://a:1/mcp' }, b: { type: http, url: 'http://b:1/mcp', forward_meta: true }, c: { type: builtin } }\nclis: { x: { commands: {} }, y: { inherit_env: true } }\nagents: { bot: {} }")
	for path, want := range map[string]any{"providers|a|forward_meta": false, "providers|b|forward_meta": true, "clis|x|inherit_env": false, "clis|y|inherit_env": true, "providers|c|forward_meta": nil, "providers|airlock|forward_meta": nil} {
		if got := at(m, path); got != want {
			t.Errorf("%s = %v", path, got)
		}
	}
}

// A block written as text instead of a list must never vanish: Airlock would only see Warden's own entries.
func TestDenyMustBeAList(t *testing.T) {
	for _, bad := range []string{`"github/delete_repo"`, `github:elevated`, `{ github: true }`, `true`, `0`} {
		_, _, err := merged(t, "agents: { bot: { allow: [\"github/*\"], deny: "+bad+" } }")
		if err == nil || !strings.Contains(err.Error(), "agents.bot.deny") {
			t.Errorf("deny: %s: got %v, want an error that names agents.bot.deny", bad, err)
		}
	}
	for _, good := range []string{`[github/delete_repo]`, `[]`, ``} {
		m, _, err := merged(t, "agents:\n  bot:\n    allow: [\"github/*\"]\n    deny: "+good+"\n")
		if err != nil {
			t.Fatalf("deny: %s: %v", good, err)
		}
		deny, _ := at(m, "agents|bot|deny").([]any)
		if want := len(closedBuiltins) + strings.Count(good, "/"); len(deny) != want {
			t.Errorf("deny: %s: %v, want %d entries", good, deny, want)
		}
	}
}
