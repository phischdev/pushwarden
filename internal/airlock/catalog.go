package airlock

import (
	"context"
	"encoding/json"
)

// Tool is a tool as Airlock knows it from the MCP server (original name, not the alias).
type Tool struct{ Name, Description string }

// Health lists Airlock's connections to its MCP servers. Airlock sees everything behind an aggregator such as
// MCPJungle as one.
type Health struct {
	Providers   map[string]string // name -> ok, degraded, down
	Fingerprint string            // changes when the tool list changes
}

// Tools reads the whole list. The schemas are dropped.
func (c *Client) Tools(ctx context.Context) ([]Tool, error) {
	var resp struct {
		Tools []Tool `json:"tools"`
	}
	if err := c.getJSON(ctx, "/admin/tools", maxBody, &resp); err != nil {
		return nil, err
	}
	return resp.Tools, nil
}

func (c *Client) Health(ctx context.Context) (Health, error) {
	var resp struct {
		MCPHealth   map[string]string `json:"mcpHealth"`
		ToolCatalog json.RawMessage   `json:"toolCatalog"`
	}
	if err := c.getJSON(ctx, "/health", maxBody, &resp); err != nil {
		return Health{}, err
	}
	return Health{Providers: resp.MCPHealth, Fingerprint: string(resp.ToolCatalog)}, nil
}
