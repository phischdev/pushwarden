package render

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	maxAnswer = 16 << 20
	maxPages  = 48
)

// direct reports whether Warden can ask the server itself, with nothing but its address and headers.
func direct(s *value) bool {
	kind, _ := s.get("type").str()
	for _, k := range []string{"oauth", "client_credentials", "bearer_token_file"} {
		if v := s.get(k); v != nil && v.kind != null && (v.kind != boolean || v.yes) {
			return false
		}
	}
	return kind == "http"
}

// ask lists the tools of a server that direct accepts.
func ask(ctx context.Context, s *value, server string, env func(string) string) ([]listed, error) {
	if !direct(s) {
		return nil, &Error{fmt.Sprintf("providers.%s: only Airlock itself can list these tools; apply first, then ask again", server)}
	}
	addr, _ := s.get("url").str()
	headers, err := fillHeaders(s.get("headers"), env)
	if err != nil {
		return nil, err
	}
	c := &mcpClient{server: server, addr: addr, headers: headers, http: &http.Client{Timeout: 20 * time.Second}}
	if err := c.initialize(ctx); err != nil {
		return nil, err
	}
	return c.tools(ctx)
}

// fillHeaders replaces ${NAME} in the headers of a provider with values from env.
func fillHeaders(h *value, env func(string) string) (map[string]string, error) {
	headers := map[string]string{"content-type": "application/json", "accept": "application/json, text/event-stream"}
	if !h.isMap() {
		return headers, nil
	}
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
	return headers, nil
}

// mcpClient speaks just enough MCP over HTTP to list tools.
type mcpClient struct {
	server, addr string
	headers      map[string]string
	http         *http.Client
	lastID       int
}

func (c *mcpClient) initialize(ctx context.Context) error {
	raw, err := c.call(ctx, "initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]string{"name": "warden-setup", "version": "1"}})
	if err != nil {
		return err
	}
	var hello struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	json.Unmarshal(raw, &hello)
	c.headers["mcp-protocol-version"] = hello.ProtocolVersion
	res, err := c.post(ctx, map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized", "params": map[string]any{}}, "notifications/initialized")
	if err != nil {
		return err
	}
	return res.Body.Close()
}

func (c *mcpClient) tools(ctx context.Context) ([]listed, error) {
	var out []listed
	params := map[string]any{}
	for range maxPages {
		raw, err := c.call(ctx, "tools/list", params)
		if err != nil {
			return nil, err
		}
		var list struct {
			Tools      []wireTool `json:"tools"`
			NextCursor string     `json:"nextCursor"`
		}
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, &Error{c.server + ": tools/list is not readable"}
		}
		for _, t := range list.Tools {
			out = append(out, listed{t.Name, t.Annotations.ReadOnlyHint})
		}
		if list.NextCursor == "" {
			break
		}
		params = map[string]any{"cursor": list.NextCursor}
	}
	return out, nil
}

// call sends one request and returns its result.
func (c *mcpClient) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.lastID++
	res, err := c.post(ctx, map[string]any{"jsonrpc": "2.0", "id": c.lastID, "method": method, "params": params}, method)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer))
	if err != nil {
		return nil, err
	}
	messages := [][]byte{raw}
	if strings.Contains(res.Header.Get("content-type"), "event-stream") {
		messages = eventData(raw)
	}
	return c.answerTo(c.lastID, messages)
}

// post sends one message and keeps the session id. The caller closes the body.
func (c *mcpClient) post(ctx context.Context, msg map[string]any, method string) (*http.Response, error) {
	body, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.addr, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", c.server, err)
	}
	if res.StatusCode/100 != 2 {
		res.Body.Close()
		return nil, &Error{fmt.Sprintf("%s answers %s with HTTP %d", c.server, method, res.StatusCode)}
	}
	if session := res.Header.Get("mcp-session-id"); session != "" {
		c.headers["mcp-session-id"] = session
	}
	return res, nil
}

// eventData returns the data lines of an event stream.
func eventData(raw []byte) [][]byte {
	var out [][]byte
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(nil, maxAnswer)
	for sc.Scan() {
		if data, ok := strings.CutPrefix(sc.Text(), "data:"); ok {
			out = append(out, []byte(data))
		}
	}
	return out
}

// answerTo finds the answer with this id among the messages of a response.
func (c *mcpClient) answerTo(id int, messages [][]byte) (json.RawMessage, error) {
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
		if a.Result != nil {
			return a.Result, nil
		}
		if a.Error != nil {
			return nil, &Error{c.server + ": " + a.Error.Message}
		}
		break
	}
	return nil, &Error{c.server + ": no answer"}
}
