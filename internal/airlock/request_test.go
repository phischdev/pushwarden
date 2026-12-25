package airlock

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

const pendingJSON = `[{
 "id":"550e8400-e29b-41d4-a716-446655440000","code":"A1B2C3","agentId":"claude-code",
 "tool":"exec/run","args":{"command":"git push","n":12345678901234567890,"f":1.50},
 "context":{"reason":"Deploy","note":"Note"},
 "kind":"call","mode":"sync","tier":"destructive","provider":"exec","escalated":true,
 "escalationReason":"suspicious",
 "createdAt":"2026-12-12T10:00:00.000Z","expiresAt":"2026-12-12T10:05:00.000Z"}]`

func TestPendingParsesReasonAndExpiry(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/policy" { // for paths from the tool tree
			w.WriteHeader(404)
			return
		}
		if r.Method != "GET" || r.URL.Path != "/hitl/pending" {
			t.Errorf("unexpected %s %s", r.Method, r.URL)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+testSecret {
			t.Errorf("auth = %q", got)
		}
		io.WriteString(w, pendingJSON)
	})
	got, err := c.Pending(context.Background())
	if err != nil || len(got) != 1 {
		t.Fatalf("got %v, %v", got, err)
	}
	r := got[0]
	if r.ID != "550e8400-e29b-41d4-a716-446655440000" || r.AgentID != "claude-code" || r.Tool != "exec/run" ||
		r.Reason != "Deploy" || r.Note != "Note" || r.Kind != "call" || r.Mode != "sync" ||
		r.Tier != "destructive" || r.Provider != "exec" || !r.Escalated || r.EscalationReason != "suspicious" {
		t.Fatalf("fields: %+v", r)
	}
	if !r.ExpiresAt.Equal(time.Date(2026, 12, 12, 10, 5, 0, 0, time.UTC)) || !r.CreatedAt.Equal(time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("times: %v %v", r.CreatedAt, r.ExpiresAt)
	}
	// Numbers stay unchanged (no detour through float64).
	if !strings.Contains(string(r.Args), "12345678901234567890") || !strings.Contains(string(r.Args), "1.50") {
		t.Fatalf("args changed: %s", r.Args)
	}
}

func TestPendingDropsCode(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, pendingJSON) })
	got, _ := c.Pending(context.Background())
	if len(got) != 1 {
		t.Fatal("no request")
	}
	if s := fmt.Sprintf("%+v", got[0]); strings.Contains(s, "A1B2C3") {
		t.Fatalf("code leaked: %s", s)
	}
	b, _ := json.Marshal(got[0])
	if strings.Contains(string(b), "A1B2C3") {
		t.Fatalf("code in JSON: %s", b)
	}
}

func TestPendingSkipsEntriesWithoutID(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `[{"tool":"x"},{"id":"a","tool":"y"}]`)
	})
	got, err := c.Pending(context.Background())
	if err != nil || len(got) != 1 || got[0].ID != "a" {
		t.Fatalf("%v %v", got, err)
	}
}

func TestPendingReadsCallChain(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/policy" {
			w.WriteHeader(404)
			return
		}
		io.WriteString(w, `[{"id":"1","agentId":"browser-login","tool":"store/get","kind":"call","trace_id":"t1","caused_by":"r0","caused_by_path":[{"agent":"agent-a","tool":"browser-login/login"}]},{"id":"2","agentId":"a","tool":"x/y","kind":"call","trace_id":"t2"}]`)
	})
	got, err := c.Pending(context.Background())
	if err != nil || got[0].CausedBy != "r0" || got[0].TraceID != "t1" || len(got[0].Chain) != 1 || got[0].Chain[0] != (Step{Agent: "agent-a", Tool: "browser-login/login"}) ||
		got[1].CausedBy != "" || got[1].Chain != nil {
		t.Fatal(got, err)
	}
}
