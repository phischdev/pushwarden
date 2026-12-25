package airlock

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const testSecret = "geheim-123"

func newTestClient(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return New(srv.URL, testSecret, nil)
}

const pendingJSON = `[{
 "id":"550e8400-e29b-41d4-a716-446655440000","code":"A1B2C3","agentId":"claude-code",
 "tool":"exec/run","args":{"command":"git push","n":12345678901234567890,"f":1.50},
 "context":{"reason":"Deploy","note":"Notiz"},
 "kind":"call","mode":"sync","tier":"destructive","provider":"exec","escalated":true,
 "escalationReason":"verdaechtig",
 "createdAt":"2026-12-12T10:00:00.000Z","expiresAt":"2026-12-12T10:05:00.000Z"}]`

func TestPendingParsesReasonAndExpiry(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/policy" { // für Pfade aus dem Werkzeugbaum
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
		r.Reason != "Deploy" || r.Note != "Notiz" || r.Kind != "call" || r.Mode != "sync" ||
		r.Tier != "destructive" || r.Provider != "exec" || !r.Escalated || r.EscalationReason != "verdaechtig" {
		t.Fatalf("fields: %+v", r)
	}
	if !r.ExpiresAt.Equal(time.Date(2026, 12, 12, 10, 5, 0, 0, time.UTC)) || !r.CreatedAt.Equal(time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("times: %v %v", r.CreatedAt, r.ExpiresAt)
	}
	// Zahlen bleiben unverändert (kein float64-Umweg)
	if !strings.Contains(string(r.Args), "12345678901234567890") || !strings.Contains(string(r.Args), "1.50") {
		t.Fatalf("args verändert: %s", r.Args)
	}
}

func TestPendingDropsCode(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, pendingJSON) })
	got, _ := c.Pending(context.Background())
	if len(got) != 1 {
		t.Fatal("keine Anfrage")
	}
	if s := fmt.Sprintf("%+v", got[0]); strings.Contains(s, "A1B2C3") {
		t.Fatalf("code durchgesickert: %s", s)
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

func TestApproveSendsExactBody(t *testing.T) {
	cases := []struct {
		name string
		g    *Grant
		body string
	}{
		{"once", nil, ``},
		{"session", &Grant{Scope: "call", DurationMS: 3600000, SessionOnly: true}, `{"grant":{"scope":"call","duration_ms":3600000,"session_only":true}}`},
		{"15m", &Grant{Scope: "call", DurationMS: 900000}, `{"grant":{"scope":"call","duration_ms":900000}}`},
		{"tool15m", &Grant{Scope: "tool", DurationMS: 900000}, `{"grant":{"scope":"tool","duration_ms":900000}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotBody, gotPath, gotMethod, gotCT string
			c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				gotBody, gotPath, gotMethod, gotCT = string(b), r.URL.Path, r.Method, r.Header.Get("Content-Type")
				io.WriteString(w, `{"ok":true,"approved":["id1","id2"],"grant":{"id":"g1"}}`)
			})
			res, err := c.Approve(context.Background(), "id1", tc.g)
			if err != nil {
				t.Fatal(err)
			}
			if gotMethod != "POST" || gotPath != "/hitl/approve/id1" || gotBody != tc.body {
				t.Fatalf("%s %s body=%q", gotMethod, gotPath, gotBody)
			}
			if tc.body != "" && !strings.HasPrefix(gotCT, "application/json") {
				t.Fatalf("content-type %q", gotCT)
			}
			if len(res.IDs) != 2 || res.IDs[1] != "id2" || res.GrantID != "g1" {
				t.Fatalf("res %+v", res)
			}
		})
	}
}

func TestApproveRejectsUnknownScopeLocally(t *testing.T) {
	called := false
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) { called = true })
	for _, g := range []*Grant{{Scope: "tier", DurationMS: 1}, {Scope: "call", DurationMS: 0}, {Scope: "node", DurationMS: 1}, {Scope: "node", Node: "a|b", DurationMS: 1}, {Scope: "node", Node: "tv", DurationMS: 1}, {Scope: "profile", DurationMS: 1}} {
		if _, err := c.Approve(context.Background(), "x", g); err == nil {
			t.Fatalf("erwartet Fehler für %+v", g)
		}
	}
	if called {
		t.Fatal("darf nichts senden")
	}
}

func TestApprove404IsErrGone(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		io.WriteString(w, `{"error":"No pending approval found for id"}`)
	})
	if _, err := c.Approve(context.Background(), "x", nil); !errors.Is(err, ErrGone) {
		t.Fatalf("%v", err)
	}
	if err := c.Deny(context.Background(), "x", ""); !errors.Is(err, ErrGone) {
		t.Fatalf("deny %v", err)
	}
	if err := c.RevokeGrant(context.Background(), "x"); !errors.Is(err, ErrGone) {
		t.Fatalf("revoke %v", err)
	}
}

func TestApproveNoSession400IsErrNoSession(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		io.WriteString(w, `{"error":"This request has no session to bind a session-only grant to"}`)
	})
	_, err := c.Approve(context.Background(), "x", &Grant{Scope: "call", DurationMS: 1, SessionOnly: true})
	if !errors.Is(err, ErrNoSession) {
		t.Fatalf("%v", err)
	}
}

func TestApproveUnsupportedScope400NeverRetries(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(b))
		mu.Unlock()
		w.WriteHeader(400)
		io.WriteString(w, `{"error":"grant.scope must be tool, tier, provider or profile"}`)
	})
	_, err := c.Approve(context.Background(), "x", &Grant{Scope: "call", DurationMS: 900000})
	if !errors.Is(err, ErrScopeUnsupported) {
		t.Fatalf("%v", err)
	}
	if errors.Is(err, ErrNoSession) || errors.Is(err, ErrGone) {
		t.Fatal("falsche Fehlerart")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 1 {
		t.Fatalf("Approve wurde %d-mal gesendet", len(bodies))
	}
}

func TestApproveNeverRetriesOnServerError(t *testing.T) {
	n := 0
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) { n++; w.WriteHeader(503) })
	if _, err := c.Approve(context.Background(), "x", nil); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("%v", err)
	}
	if n != 1 {
		t.Fatalf("%d Versuche", n)
	}
}

func TestApproveUnparsableSuccessStillApproved(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `nicht json`) })
	res, err := c.Approve(context.Background(), "x", nil)
	if err != nil || len(res.IDs) != 1 || res.IDs[0] != "x" {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestTimeoutIsErrUnavailable(t *testing.T) {
	if requestTimeout != 5*time.Second {
		t.Fatalf("Zeitlimit = %v, erwartet 5s", requestTimeout)
	}
	old := requestTimeout
	requestTimeout = 50 * time.Millisecond
	t.Cleanup(func() { requestTimeout = old })
	done := make(chan struct{})
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	})
	t.Cleanup(func() { close(done) })
	if _, err := c.Pending(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("%v", err)
	}
}

func TestCallerCancelIsNotUnavailable(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Pending(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
}

func TestConnectionRefusedIsErrUnavailable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	c := New(url, testSecret, nil)
	if _, err := c.Pending(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("%v", err)
	}
}

func TestServerErrorAndAuthAreUnavailable(t *testing.T) {
	for _, code := range []int{401, 403, 500, 502, 429} {
		c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) })
		if _, err := c.Pending(context.Background()); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("%d: %v", code, err)
		}
	}
}

func TestIDsAreEscaped(t *testing.T) {
	var uri string
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		uri = r.RequestURI
		io.WriteString(w, `{"ok":true}`)
	})
	id := "a/b?c#d e"
	if _, err := c.Approve(context.Background(), id, nil); err != nil {
		t.Fatal(err)
	}
	if uri != "/hitl/approve/a%2Fb%3Fc%23d%20e" {
		t.Fatalf("uri = %s", uri)
	}
	if err := c.Deny(context.Background(), id, "nein"); err != nil {
		t.Fatal(err)
	}
	if uri != "/hitl/deny/a%2Fb%3Fc%23d%20e" {
		t.Fatalf("uri = %s", uri)
	}
	if err := c.RevokeGrant(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if uri != "/hitl/grants/a%2Fb%3Fc%23d%20e" {
		t.Fatalf("uri = %s", uri)
	}
}

func TestEmptyIDRejected(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) { t.Error("kein Aufruf erwartet") })
	if _, err := c.Approve(context.Background(), "", nil); err == nil {
		t.Fatal("Approve")
	}
	if err := c.Deny(context.Background(), "", ""); err == nil {
		t.Fatal("Deny")
	}
	if err := c.RevokeGrant(context.Background(), ""); err == nil {
		t.Fatal("Revoke")
	}
}

func TestDenySendsReason(t *testing.T) {
	var body, method string
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body, method = string(b), r.Method
		io.WriteString(w, `{"ok":true}`)
	})
	if err := c.Deny(context.Background(), "x", "Nicht erlaubt"); err != nil {
		t.Fatal(err)
	}
	if method != "POST" || body != `{"reason":"Nicht erlaubt"}` {
		t.Fatalf("%s %q", method, body)
	}
}

func TestGrantsAndRevoke(t *testing.T) {
	var method, path string
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.Path
		if r.Method == "GET" {
			io.WriteString(w, `{"grants":[{"id":"g1","scope":{}},{"id":"g2"}]}`)
			return
		}
		io.WriteString(w, `{"ok":true}`)
	})
	ids, err := c.Grants(context.Background())
	if err != nil || len(ids) != 2 || ids[0] != "g1" || ids[1] != "g2" || path != "/hitl/grants" {
		t.Fatalf("%v %v %s", ids, err, path)
	}
	if err := c.RevokeGrant(context.Background(), "g1"); err != nil {
		t.Fatal(err)
	}
	if method != "DELETE" || path != "/hitl/grants/g1" {
		t.Fatalf("%s %s", method, path)
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		if r.Header.Get("Authorization") != "" {
			t.Error("Geheimnis an Weiterleitungsziel gesendet")
		}
	}))
	defer other.Close()
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	})
	if _, err := c.Pending(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("%v", err)
	}
	if hit {
		t.Fatal("Weiterleitung wurde befolgt")
	}
}

func TestRedirectNotFollowedWithCustomClient(t *testing.T) {
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, 302)
	}))
	defer srv.Close()
	c := New(srv.URL, testSecret, &http.Client{})
	if _, err := c.Pending(context.Background()); err == nil || hit {
		t.Fatalf("err=%v hit=%v", err, hit)
	}
}

func TestResponseBodyIsLimited(t *testing.T) {
	old := maxPendingBody
	maxPendingBody = 1024
	t.Cleanup(func() { maxPendingBody = old })
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `[{"id":"a","tool":"`+strings.Repeat("x", 4096)+`"}]`)
	})
	if _, err := c.Pending(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("%v", err)
	}
	if old != 64<<20 || maxBody != 16<<20 {
		t.Fatalf("Standardgrenzen = %d / %d", old, maxBody)
	}
}

func TestOtherResponsesUseSmallerLimit(t *testing.T) {
	oldB, oldP := maxBody, maxPendingBody
	maxBody, maxPendingBody = 1024, 8192
	t.Cleanup(func() { maxBody, maxPendingBody = oldB, oldP })
	big := strings.Repeat("x", 4096)
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hitl/pending" {
			io.WriteString(w, `[{"id":"a","tool":"`+big+`"}]`)
			return
		}
		io.WriteString(w, `{"grants":[{"id":"`+big+`"}]}`)
	})
	if got, err := c.Pending(context.Background()); err != nil || len(got) != 1 {
		t.Fatalf("Pending bis 64 MiB-Grenze: %v", err)
	}
	if _, err := c.Grants(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Grants: %v", err)
	}
}

func TestSecretNeverInErrors(t *testing.T) {
	// Selbst wenn Airlock das Geheimnis zurückschickt, taucht es in Fehlern nicht auf.
	// Ohne "scope"/"no session" im Text läuft message() wirklich durch.
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		io.WriteString(w, `{"error":"bad `+testSecret+` value"}`)
	})
	_, err := c.Approve(context.Background(), "x", &Grant{Scope: "call", DurationMS: 1})
	if err == nil || !strings.Contains(err.Error(), "bad") || strings.Contains(err.Error(), testSecret) {
		t.Fatalf("%v", err)
	}
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	_, err = New(url, testSecret, nil).Pending(context.Background())
	if err == nil || strings.Contains(err.Error(), testSecret) {
		t.Fatalf("%v", err)
	}
	c2 := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		io.WriteString(w, testSecret)
	})
	if _, err := c2.Pending(context.Background()); err == nil || strings.Contains(err.Error(), testSecret) {
		t.Fatalf("%v", err)
	}
}

func TestCancelAfterSendIsUnavailableAndContext(t *testing.T) {
	started := make(chan struct{}, 1)
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-started; cancel() }()
	_, err := c.Approve(ctx, "x", nil)
	if !errors.Is(err, ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("Approve: %v", err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	go func() { <-started; cancel() }()
	err = c.Deny(ctx, "x", "")
	if !errors.Is(err, ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("Deny: %v", err)
	}
}

func TestPendingAndGrants404AreUnavailable(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) })
	if _, err := c.Pending(context.Background()); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrGone) {
		t.Fatalf("Pending: %v", err)
	}
	if _, err := c.Grants(context.Background()); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrGone) {
		t.Fatalf("Grants: %v", err)
	}
}

func TestApproveIncompleteFlag(t *testing.T) {
	g := &Grant{Scope: "tool", DurationMS: 900000}
	cases := []struct {
		name, body string
		grant      *Grant
		want       bool
	}{
		{"ohne grant.id", `{"ok":true,"approved":["x"]}`, g, true},
		{"unlesbar", `kaputt`, g, true},
		{"vollständig", `{"ok":true,"approved":["x"],"grant":{"id":"g1"}}`, g, false},
		{"ohne Grant verlangt", `{"ok":true,"approved":["x"]}`, nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, tc.body) })
			res, err := c.Approve(context.Background(), "x", tc.grant)
			if err != nil || len(res.IDs) != 1 || res.Incomplete != tc.want {
				t.Fatalf("%+v %v", res, err)
			}
		})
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
