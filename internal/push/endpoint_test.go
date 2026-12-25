package push

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/SherClockHolmes/webpush-go"

	"github.com/phischdev/pushwarden/internal/store"
)

func TestPushHostAllowlist(t *testing.T) {
	good := []string{
		"https://web.push.apple.com/abc", "https://web.push.apple.com:443/abc", "https://api.push.apple.com/x?y=1",
		"https://fcm.googleapis.com/fcm/send/abc", "https://updates.push.services.mozilla.com/wpush/v2/abc",
	}
	bad := []string{
		"", "http://web.push.apple.com/a", "https://web.push.apple.com:8443/a", "https://push.apple.com/a",
		"https://.push.apple.com/a", "https://a..push.apple.com/a", "https://web.push.apple.com./a",
		"https://evilpush.apple.com/a", "https://web.push.apple.com.evil.com/a", "https://evil.com/.push.apple.com",
		"https://user@web.push.apple.com/a", "https://u:p@fcm.googleapis.com/a", "https://fcm.googleapis.com@evil.com/a",
		"https://x.fcm.googleapis.com/a", "https://googleapis.com/a", "https://127.0.0.1/a", "https://localhost/a",
		"https://evil.com#.push.apple.com", "https://evil.com\\.push.apple.com/a", "https://a%2eb.push.apple.com/a",
		"//web.push.apple.com/a", "https://web.push.apple.com/" + strings.Repeat("a", 3000), "https://web.push.apple.com:/a",
	}
	for _, u := range good {
		if err := checkEndpoint(u); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	for _, u := range bad {
		if checkEndpoint(u) == nil {
			t.Errorf("%q accepted", u)
		}
	}
}

func TestSubscribeChecks(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		s := subscription("x")
		s.Endpoint = "https://evil.com/x"
		noKey, badKey := subscription("x"), subscription("x")
		noKey.Keys.Auth = ""
		badKey.Keys.P256dh = base64.RawURLEncoding.EncodeToString(append([]byte{4}, make([]byte, 64)...))
		for i, s := range []webpush.Subscription{s, noKey, badKey} {
			if err := e.p.Subscribe(t.Context(), "a", s); !errors.Is(err, ErrSubscription) {
				t.Errorf("%d: %v", i, err)
			}
		}
		if err := e.p.Subscribe(t.Context(), "unknown", subscription("x")); !errors.Is(err, store.ErrNotFound) {
			t.Fatal(err)
		}
		// The same device after a new sign-in: the subscription moves over, and it rings only once.
		e.session("a2")
		if err := e.p.Subscribe(t.Context(), "a2", subscription("a")); err != nil {
			t.Fatal(err)
		}
		e.notify("agent-a", "r1")
		e.want("a", "b")
	})
}

func TestHTTPClientIgnoresRedirectsAndProxy(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Redirect(w, r, "/next", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c := NewHTTPClient()
	resp, err := c.Post(srv.URL, "text/plain", strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect || hits != 1 {
		t.Fatalf("redirect followed: %d, %d calls", resp.StatusCode, hits)
	}
	if c.Transport.(*http.Transport).Proxy != nil {
		t.Fatal("proxy from the environment")
	}
}

func TestSubject(t *testing.T) {
	for in, want := range map[string]string{
		"mailto:a@b.example": "a@b.example", "https://warden.example": "https://warden.example",
	} {
		if got, err := Subject(in); err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"", "a@b.example", "http://x", "mailto:", "https://"} {
		if _, err := Subject(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}
