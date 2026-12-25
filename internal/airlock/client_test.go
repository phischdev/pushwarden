package airlock

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const testSecret = "secret-123"

func newTestClient(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return New(srv.URL, testSecret, nil)
}

func TestTimeoutIsErrUnavailable(t *testing.T) {
	if requestTimeout != 5*time.Second {
		t.Fatalf("time limit = %v, want 5s", requestTimeout)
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
	if err := c.Deny(context.Background(), id, "no"); err != nil {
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
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) { t.Error("no call expected") })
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
			t.Error("secret sent to the redirect target")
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
		t.Fatal("redirect was followed")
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
		t.Fatalf("default limits = %d / %d", old, maxBody)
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
		t.Fatalf("Pending up to the 64 MiB limit: %v", err)
	}
	if _, err := c.Grants(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Grants: %v", err)
	}
}

func TestSecretNeverInErrors(t *testing.T) {
	// Even if Airlock sends the secret back, it does not show up in errors. Without "scope" or "no session" in
	// the text, message() really runs.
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

func TestPendingAndGrants404AreUnavailable(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) })
	if _, err := c.Pending(context.Background()); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrGone) {
		t.Fatalf("Pending: %v", err)
	}
	if _, err := c.Grants(context.Background()); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrGone) {
		t.Fatalf("Grants: %v", err)
	}
}
