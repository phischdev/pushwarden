package airlock

import (
	"context"
	"net/http"
)

func (c *Client) Grants(ctx context.Context) ([]string, error) {
	var resp struct {
		Grants []struct {
			ID     string `json:"id"`
			Effect string `json:"effect"`
		} `json:"grants"`
	}
	if err := c.getJSON(ctx, "/hitl/grants", maxBody, &resp); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(resp.Grants))
	for _, g := range resp.Grants {
		// Approvals only: the emergency stop revokes them all, and blocks must stay.
		if g.ID != "" && g.Effect != "deny" {
			ids = append(ids, g.ID)
		}
	}
	return ids, nil
}

func (c *Client) RevokeGrant(ctx context.Context, id string) error {
	eid, err := escID(id)
	if err != nil {
		return err
	}
	return c.send(ctx, http.MethodDelete, "/hitl/grants/"+eid, nil, true)
}
