package airlock

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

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
			t.Fatalf("want an error for %+v", g)
		}
	}
	if called {
		t.Fatal("must not send anything")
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
		t.Fatal("wrong kind of error")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 1 {
		t.Fatalf("Approve was sent %d times", len(bodies))
	}
}

func TestApproveNeverRetriesOnServerError(t *testing.T) {
	n := 0
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) { n++; w.WriteHeader(503) })
	if _, err := c.Approve(context.Background(), "x", nil); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("%v", err)
	}
	if n != 1 {
		t.Fatalf("%d attempts", n)
	}
}

func TestApproveUnparsableSuccessStillApproved(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `not json`) })
	res, err := c.Approve(context.Background(), "x", nil)
	if err != nil || len(res.IDs) != 1 || res.IDs[0] != "x" {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestApproveIncompleteFlag(t *testing.T) {
	g := &Grant{Scope: "tool", DurationMS: 900000}
	cases := []struct {
		name, body string
		grant      *Grant
		want       bool
	}{
		{"no grant.id", `{"ok":true,"approved":["x"]}`, g, true},
		{"unreadable", `broken`, g, true},
		{"complete", `{"ok":true,"approved":["x"],"grant":{"id":"g1"}}`, g, false},
		{"no grant requested", `{"ok":true,"approved":["x"]}`, nil, false},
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

func TestDenySendsReason(t *testing.T) {
	var body, method string
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body, method = string(b), r.Method
		io.WriteString(w, `{"ok":true}`)
	})
	if err := c.Deny(context.Background(), "x", "Not allowed"); err != nil {
		t.Fatal(err)
	}
	if method != "POST" || body != `{"reason":"Not allowed"}` {
		t.Fatalf("%s %q", method, body)
	}
}
