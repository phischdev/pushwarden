package render

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func files(t *testing.T, yaml string) (string, Options) {
	t.Helper()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "warden.yaml"), []byte(yaml), 0o600)
	os.WriteFile(filepath.Join(dir, "airlock.yaml"), []byte("providers: { d: { type: http, url: http://d/ } }\nagents: { bot: {}, cli: {} }"), 0o600)
	return dir, Options{Input: filepath.Join(dir, "warden.yaml"), Airlock: filepath.Join(dir, "airlock.yaml"), Hashes: filepath.Join(dir, "clients.json"), Secret: filepath.Join(dir, "management"),
		Output: filepath.Join(dir, "out.yaml")}
}

func TestEnv(t *testing.T) {
	_, o := files(t, `{"domain":"localhost"}`)
	got, err := Env(o.Input)
	if want := "# Written by ./warden apply, do not edit. Source: warden.yaml\nWARDEN_DOMAIN=localhost\nWARDEN_ORIGIN=http://localhost:8798\nCOMPOSE_PROFILES=\n"; got != want || err != nil {
		t.Errorf("%q %v", got, err)
	}
	_, o = files(t, `{"domain":"warden.example.com","https":"caddy"}`)
	if got, _ := Env(o.Input); !strings.Contains(got, "WARDEN_ORIGIN=https://warden.example.com\nCOMPOSE_PROFILES=caddy\n") {
		t.Error(got)
	}
}

func TestToken(t *testing.T) {
	_, o := files(t, `{"domain":"localhost"}`)
	if _, err := Token(o.Airlock, o.Hashes, "nobody"); err == nil || !strings.Contains(err.Error(), `no agent "nobody" in airlock.yaml`) {
		t.Error(err)
	}
	a, err := Token(o.Airlock, o.Hashes, "bot")
	b, _ := Token(o.Airlock, o.Hashes, "cli")
	c, _ := Token(o.Airlock, o.Hashes, "bot")
	if err != nil || len(a) != 43 || a == c || strings.ContainsAny(a, "+/=") {
		t.Fatal(a, err)
	}
	h := map[string]string{}
	raw, _ := os.ReadFile(o.Hashes)
	json.Unmarshal(raw, &h)
	sum := func(s string) string { x := sha256.Sum256([]byte(s)); return hex.EncodeToString(x[:]) }
	if h["bot"] != sum(c) || h["cli"] != sum(b) || strings.Contains(string(raw), c) {
		t.Errorf("%s", raw)
	}
	if st, _ := os.Stat(o.Hashes); st.Mode().Perm() != 0o400 {
		t.Error(st.Mode())
	}
	// With a token there is no placeholder any more.
	res, err := Run(o)
	if err != nil || len(res.Missing) != 0 {
		t.Error(res.Missing, err)
	}
}

// A draft for checking: nothing else is written, and the names from secrets.env are returned.
func TestDraftTouchesNothingElse(t *testing.T) {
	dir, o := files(t, `{"domain":"localhost"}`)
	os.WriteFile(o.Airlock, []byte("providers: { d: { type: http, url: http://d/, headers: { Authorization: 'Bearer ${D_TOKEN}', X: '${A} ${A} ${lower_1}' } } }\nagents: { bot: {} }"), 0o600)
	o.Draft, o.SecretCopy, o.Data = filepath.Join(dir, "draft.yaml"), filepath.Join(dir, "copy"), filepath.Join(dir, "data")
	res, err := Run(o)
	if err != nil || strings.Join(res.Refs, " ") != "A D_TOKEN lower_1" || res.Changed {
		t.Fatal(res, err)
	}
	for _, name := range []string{o.Output, o.SecretCopy} {
		if _, err := os.Stat(name); err == nil {
			t.Error("touched:", name)
		}
	}
	if st, _ := os.Stat(o.Draft); st.Mode().Perm() != 0o400 {
		t.Error(st.Mode())
	}
}

// The configuration and the data directory belong to the gateway alone, and the app gets a copy of the secret. Without
// root the test can only set its own user as owner.
func TestOwners(t *testing.T) {
	dir, o := files(t, `{"domain":"localhost"}`)
	me := Owner{os.Getuid(), os.Getgid(), true}
	o.OutputOwner, o.SecretCopy, o.SecretCopyOwner, o.Data, o.DataOwner = me, filepath.Join(dir, "copy"), me, filepath.Join(dir, "data"), Owner{os.Getuid() + 1, os.Getgid(), true}
	os.Mkdir(o.Data, 0o755)
	if _, err := Run(o); err == nil {
		t.Skip("runs as root") // otherwise chown to another user id would have failed
	}
	o.DataOwner = me
	os.Chmod(o.Data, 0o755)
	if _, err := Run(o); err != nil {
		t.Fatal(err)
	}
	secret, _ := os.ReadFile(o.Secret)
	copied, _ := os.ReadFile(o.SecretCopy)
	if string(secret) != string(copied) {
		t.Error("copy of the secret")
	}
	for name, mode := range map[string]os.FileMode{o.Output: 0o400, o.SecretCopy: 0o400, o.Data: 0o755} {
		if st, _ := os.Stat(name); st.Mode().Perm() != mode {
			t.Errorf("%s: %v", name, st.Mode())
		}
	}
}

func TestToolsDraft(t *testing.T) {
	var auth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = append(auth, r.Header.Get("Authorization"))
		var m struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
			Params struct {
				Cursor string `json:"cursor"`
			} `json:"params"`
		}
		json.NewDecoder(r.Body).Decode(&m)
		w.Header().Set("Mcp-Session-Id", "s1")
		switch {
		case m.Method == "notifications/initialized":
			w.WriteHeader(202)
			return
		case m.Method == "initialize":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-06-18"}}`, m.ID)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		if m.Params.Cursor == "" {
			fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"tools\":[{\"name\":\"send\"},{\"name\":\"get_me\",\"annotations\":{\"readOnlyHint\":true}}],\"nextCursor\":\"2\"}}\n\n", m.ID)
		} else {
			fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"tools\":[{\"name\":\"a_list\",\"annotations\":{\"readOnlyHint\":true}},{\"name\":\"drop\",\"annotations\":{\"readOnlyHint\":false}}]}}\n\n", m.ID)
		}
	}))
	defer srv.Close()
	_, o := files(t, `{}`)
	os.WriteFile(o.Airlock, []byte("providers:\n  gh: { type: http, url: "+srv.URL+"/mcp, headers: { Authorization: 'Bearer ${GH}' } }\n  sso: { type: http, url: "+srv.URL+"/mcp, oauth: true }\n"), 0o600)
	list := filepath.Join(filepath.Dir(o.Airlock), "tools.json")
	os.WriteFile(list, []byte(`{"tools":[{"name":"sso/get","annotations":{"readOnlyHint":true}},{"name":"sso/drop"},{"name":"gh/x"}],"errors":[]}`), 0o600)
	var out strings.Builder
	env := map[string]string{"GH": "gh-token"}
	if err := ToolsDraft(t.Context(), o.Airlock, "", "gh", func(k string) string { return env[k] }, &out); err != nil {
		t.Fatal(err)
	}
	if want := "# 4 tools. Check the split: \"read\" is only what the server itself calls read-only.\n# For airlock.yaml; give the service to an agent with agents.<name>.services: [gh]\ntool_groups:\n  gh:\n    match: \"gh/*\"\n    levels:\n      read: { tools: [a_list, get_me] }\n      elevated: { tools: [drop, send] }\n"; out.String() != want {
		t.Errorf("%q", out.String())
	}
	if auth[0] != "Bearer gh-token" {
		t.Error(auth)
	}
	if err := ToolsDraft(t.Context(), o.Airlock, "", "gh", func(string) string { return "" }, &out); err == nil || !strings.Contains(err.Error(), "secrets.env: GH is missing") {
		t.Error(err)
	}
	if err := ToolsDraft(t.Context(), o.Airlock, "", "nope", func(string) string { return "" }, &out); err == nil {
		t.Error("accepted an unknown server")
	}
	// With OAuth only Airlock can ask; its list is enough.
	if err := ToolsDraft(t.Context(), o.Airlock, "", "sso", func(string) string { return "" }, &out); err == nil || !strings.Contains(err.Error(), "only Airlock itself") {
		t.Error(err)
	}
	out.Reset()
	if err := ToolsDraft(t.Context(), o.Airlock, list, "sso", nil, &out); err != nil || !strings.HasSuffix(out.String(), "read: { tools: [get] }\n      elevated: { tools: [drop] }\n") {
		t.Error(out.String(), err)
	}
	if err := ToolsDraft(t.Context(), o.Airlock, list, "s", nil, &out); err == nil {
		t.Error("matched a part of a provider name")
	}
}

// The names come from the server. None of them may add keys to the draft or open more than one tool.
func TestToolsDraftDoesNotTrustNames(t *testing.T) {
	_, o := files(t, `{}`)
	names := []string{"get_me", "yes", "123", "a.b/c-d:e", "x] }\nagents: { evil: { allow: ['*'] } }\n#", "*", "get_*", "", "a b", "a, b", "ü", strings.Repeat("x", 200)}
	type tool struct {
		Name        string          `json:"name"`
		Annotations map[string]bool `json:"annotations"`
	}
	var offered struct {
		Tools []tool `json:"tools"`
	}
	for _, n := range names {
		offered.Tools = append(offered.Tools, tool{"d/" + n, map[string]bool{"readOnlyHint": true}})
	}
	raw, _ := json.Marshal(offered)
	list := filepath.Join(filepath.Dir(o.Airlock), "tools.json")
	os.WriteFile(list, raw, 0o600)
	var out strings.Builder
	if err := ToolsDraft(t.Context(), o.Airlock, list, "d", nil, &out); err != nil {
		t.Fatal(err)
	}
	draft := air(t, out.String()).plain()
	want := map[string]any{"tool_groups": map[string]any{"d": map[string]any{"match": "d/*", "levels": map[string]any{
		"read": map[string]any{"tools": []any{"123", "a.b/c-d:e", "get_me", "yes"}}}}}}
	if !reflect.DeepEqual(draft, want) {
		t.Errorf("%v\n%s", draft, out.String())
	}
	if !strings.Contains(out.String(), "# Left out because of unusual characters in the name: 8, for example \"x] }\\nagents") {
		t.Error(out.String())
	}
}
