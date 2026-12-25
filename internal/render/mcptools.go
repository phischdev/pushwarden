package render

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// ToolsDraft schreibt für einen Server aus airlock.yaml einen Entwurf für dessen tool_groups dort: ein Dienst mit den
// Ebenen read und elevated. Unter read steht nur, was der Server selbst als nur lesend bezeichnet; das ist seine
// Behauptung, entschieden wird von Hand.
//
// offered ist Airlocks Antwort auf GET /admin/tools als Datei. Damit geht es bei jedem Provider, auch mit OAuth. Ohne sie
// fragt Warden den Server selbst; das geht nur bei einfachen HTTP-Servern.
func ToolsDraft(ctx context.Context, airlock, offered, server string, env func(string) string, out io.Writer) error {
	user, err := readAirlock(airlock)
	if err != nil {
		return err
	}
	s := user.get("providers").get(server)
	if s == nil && offered == "" {
		return &Error{fmt.Sprintf("no provider %q in airlock.yaml", server)}
	}
	var found []listed
	if offered != "" {
		found, err = listedBy(offered, server)
	} else {
		found, err = ask(ctx, s, server, env)
	}
	if err != nil {
		return err
	}
	var read, rest []string
	for _, t := range found {
		if t.readOnly {
			read = append(read, t.name)
		} else {
			rest = append(rest, t.name)
		}
	}
	slices.Sort(read)
	slices.Sort(rest)
	fmt.Fprintf(out, "# %d tools. Check the split: \"read\" is only what the server itself calls read-only.\n# For airlock.yaml; give the service to an agent with agents.<name>.services: [%s]\ntool_groups:\n  %s:\n    match: \"%s/*\"\n    levels:\n",
		len(read)+len(rest), serviceID(server), serviceID(server), server)
	for _, l := range []struct {
		name  string
		tools []string
	}{{"read", read}, {"elevated", rest}} {
		if len(l.tools) > 0 {
			// Ohne includes: Was ein Allow auf elevated mit einschließt, entscheidet der Nutzer selbst.
			fmt.Fprintf(out, "      %s: { tools: [%s] }\n", l.name, strings.Join(l.tools, ", "))
		}
	}
	return nil
}

// serviceID: Dienste heißen in Airlock nur klein, mit Ziffern und Bindestrichen.
func serviceID(provider string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
			return r
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		}
		return '-'
	}, provider)
}

type listed struct {
	name     string
	readOnly bool
}

type wireTool struct {
	Name        string `json:"name"`
	Annotations struct {
		ReadOnlyHint bool `json:"readOnlyHint"`
	} `json:"annotations"`
}

func listedBy(name, server string) ([]listed, error) {
	raw, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	var all struct {
		Tools []wireTool `json:"tools"`
	}
	if json.Unmarshal(raw, &all) != nil {
		return nil, &Error{filepath.Base(name) + ": not a tool list from Airlock"}
	}
	var out []listed
	for _, t := range all.Tools {
		if original, ok := strings.CutPrefix(t.Name, server+"/"); ok {
			out = append(out, listed{original, t.Annotations.ReadOnlyHint})
		}
	}
	if out == nil {
		return nil, &Error{fmt.Sprintf("Airlock lists no tools of %s. Is it in airlock.yaml, applied and reachable?", server)}
	}
	return out, nil
}

// direct: Warden kann selbst fragen, mit nichts als Adresse und Headern.
func direct(s *value) bool {
	kind, _ := s.get("type").str()
	for _, k := range []string{"oauth", "client_credentials", "bearer_token_file"} {
		if v := s.get(k); v != nil && v.kind != null && (v.kind != boolean || v.yes) {
			return false
		}
	}
	return kind == "http"
}

func ask(ctx context.Context, s *value, server string, env func(string) string) ([]listed, error) {
	if !direct(s) {
		return nil, &Error{fmt.Sprintf("providers.%s: only Airlock itself can list these tools; apply first, then ask again", server)}
	}
	addr, _ := s.get("url").str()
	headers := map[string]string{"content-type": "application/json", "accept": "application/json, text/event-stream"}
	if h := s.get("headers"); h.isMap() {
		for _, k := range h.keys {
			v, _ := h.items[k].str()
			var missing string
			v = refsRE.ReplaceAllStringFunc(v, func(ref string) string {
				name := refsRE.FindStringSubmatch(ref)[1]
				val := env(name)
				if val == "" && missing == "" {
					missing = name
				}
				return val
			})
			if missing != "" {
				return nil, &Error{fmt.Sprintf("secrets.env: %s is missing", missing)}
			}
			headers[strings.ToLower(k)] = v
		}
	}
	client := &http.Client{Timeout: 20 * time.Second}
	call := func(id int, method string, params any) (json.RawMessage, error) {
		msg := map[string]any{"jsonrpc": "2.0", "method": method, "params": params}
		if id > 0 {
			msg["id"] = id
		}
		body, _ := json.Marshal(msg)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, addr, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		res, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", server, err)
		}
		defer res.Body.Close()
		if res.StatusCode/100 != 2 {
			return nil, &Error{fmt.Sprintf("%s answers %s with HTTP %d", server, method, res.StatusCode)}
		}
		if session := res.Header.Get("mcp-session-id"); session != "" {
			headers["mcp-session-id"] = session
		}
		if id == 0 {
			return nil, nil
		}
		raw, err := io.ReadAll(io.LimitReader(res.Body, 16<<20))
		if err != nil {
			return nil, err
		}
		var messages [][]byte
		if strings.Contains(res.Header.Get("content-type"), "event-stream") {
			sc := bufio.NewScanner(bytes.NewReader(raw))
			sc.Buffer(nil, 16<<20)
			for sc.Scan() {
				if data, ok := strings.CutPrefix(sc.Text(), "data:"); ok {
					messages = append(messages, []byte(data))
				}
			}
		} else {
			messages = [][]byte{raw}
		}
		for _, m := range messages {
			var a struct {
				ID     int             `json:"id"`
				Result json.RawMessage `json:"result"`
				Error  *struct {
					Message string `json:"message"`
				} `json:"error"`
			}
			if json.Unmarshal(m, &a) != nil || a.ID != id {
				continue
			}
			if a.Result == nil {
				reason := "no answer"
				if a.Error != nil {
					reason = a.Error.Message
				}
				return nil, &Error{server + ": " + reason}
			}
			return a.Result, nil
		}
		return nil, &Error{server + ": no answer"}
	}
	raw, err := call(1, "initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]string{"name": "warden-setup", "version": "1"}})
	if err != nil {
		return nil, err
	}
	var hello struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	json.Unmarshal(raw, &hello)
	headers["mcp-protocol-version"] = hello.ProtocolVersion
	if _, err := call(0, "notifications/initialized", map[string]any{}); err != nil {
		return nil, err
	}
	var out []listed
	cursor := ""
	for page := 2; page < 50; page++ {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		raw, err := call(page, "tools/list", params)
		if err != nil {
			return nil, err
		}
		var list struct {
			Tools      []wireTool `json:"tools"`
			NextCursor string     `json:"nextCursor"`
		}
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, &Error{server + ": tools/list is not readable"}
		}
		for _, t := range list.Tools {
			out = append(out, listed{t.Name, t.Annotations.ReadOnlyHint})
		}
		if cursor = list.NextCursor; cursor == "" {
			break
		}
	}
	return out, nil
}
