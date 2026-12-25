package airlock

import (
	"io"
	"net/http"
	"testing"
)

func TestToolsAndHealth(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			io.WriteString(w, `{"mcpHealth":{"mj":"ok"},"toolCatalog":{"mj":{"count":1,"fingerprint":"x"}}}`)
			return
		}
		io.WriteString(w, `{"tools":[{"name":"mj/a","description":"A","inputSchema":{"type":"object"}}],"errors":[]}`)
	})
	tools, err := c.Tools(t.Context())
	h, err2 := c.Health(t.Context())
	if err != nil || err2 != nil || len(tools) != 1 || tools[0] != (Tool{"mj/a", "A"}) || h.Providers["mj"] != "ok" || h.Fingerprint == "" {
		t.Fatalf("%v %v %v %v", tools, h, err, err2)
	}
}
