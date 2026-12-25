package airlock

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

// Tool ist ein Werkzeug, wie Airlock es vom MCP-Server kennt (Originalname, nicht der Alias).
type Tool struct{ Name, Description string }

// Health: Verbindungen von Airlock zu seinen MCP-Servern. Was hinter MCPJungle liegt, sieht Airlock nur als eine.
type Health struct {
	Providers   map[string]string // Name -> ok, degraded, down
	Fingerprint string            // ändert sich, wenn sich die Werkzeugliste ändert
}

// Tools liest die ganze Liste. Die Schemas werden verworfen.
func (c *Client) Tools(ctx context.Context) ([]Tool, error) {
	var resp struct {
		Tools []Tool `json:"tools"`
	}
	if err := c.getJSON(ctx, "/admin/tools", &resp); err != nil {
		return nil, err
	}
	return resp.Tools, nil
}

func (c *Client) Health(ctx context.Context) (Health, error) {
	var resp struct {
		MCPHealth   map[string]string `json:"mcpHealth"`
		ToolCatalog json.RawMessage   `json:"toolCatalog"`
	}
	if err := c.getJSON(ctx, "/health", &resp); err != nil {
		return Health{}, err
	}
	return Health{Providers: resp.MCPHealth, Fingerprint: string(resp.ToolCatalog)}, nil
}

func (c *Client) getJSON(ctx context.Context, path string, out any) error {
	status, data, err := c.do(ctx, http.MethodGet, path, nil, maxBody)
	if err != nil {
		return err
	}
	if err := c.check(status, data, false); err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%w: Antwort nicht lesbar", ErrUnavailable)
	}
	return nil
}
