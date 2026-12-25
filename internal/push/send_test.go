package push

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestPushPayloadIsFixedText(t *testing.T) {
	if payload != `{"title":"Warden","body":"New approval request"}` {
		t.Fatal(payload)
	}
	bubble(t, []string{"a"}, func(t *testing.T, e *env) {
		e.notify("agent-a", "r1")
		e.want("a")
		ttl, err := strconv.Atoi(e.svc.header.Get("TTL"))
		if err != nil || ttl < 1 || ttl > 300 || e.svc.header.Get("Urgency") != "high" {
			t.Fatalf("headers: %v", e.svc.header)
		}
	})
}

func TestPushRemoves404And410(t *testing.T) {
	bubble(t, []string{"a", "b", "c", "d"}, func(t *testing.T, e *env) {
		e.svc.setStatus("a", 404)
		e.svc.setStatus("b", 410)
		e.svc.setStatus("c", 400)
		e.notify("agent-a", "r1")
		e.want("a", "b", "c", "d")
		e.notify("codex", "r2")
		e.want("c", "d")
	})
}

func TestTransientFailureIsRetried(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		e.svc.setStatus("a", 503)
		e.notify("agent-a", "r1")
		e.want("a", "b")
		e.svc.setStatus("a", 201)
		time.Sleep(agentLimit)
		e.want("a")
		time.Sleep(time.Minute)
		e.want()
	})
}

func TestSlowPushDoesNotBlockOthers(t *testing.T) {
	bubble(t, []string{"slow", "b"}, func(t *testing.T, e *env) {
		e.svc.hang["slow"] = true
		e.notify("agent-a", "r1")
		e.want("b")
		e.notify("codex", "r2")
		e.want("b")
		time.Sleep(2 * time.Minute)
		e.want()
	})
}

func TestStopDuringSlowPush(t *testing.T) {
	bubble(t, []string{"slow"}, func(t *testing.T, e *env) {
		e.svc.hang["slow"] = true
		e.notify("agent-a", "r1")
		synctest.Wait()
		t0 := time.Now()
		e.stop()
		if d := time.Since(t0); d > stopGrace {
			t.Fatalf("stopping took %v", d)
		}
		e.start()
	})
}

func TestErrorTextHasNoEndpoint(t *testing.T) {
	err := &url.Error{Op: "Post", URL: "https://web.push.apple.com/secret", Err: errors.New("broken")}
	if s := fmt.Sprint(withoutURL(err)); strings.Contains(s, "secret") || s != "broken" {
		t.Fatal(s)
	}
}

func TestHangingDialCountsAsDialError(t *testing.T) {
	if dialTimeout >= sendTimeout {
		t.Fatal("the send limit would hit first")
	}
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	resp, err := newHTTPClient(time.Nanosecond).Post(srv.URL, "text/plain", strings.NewReader("x"))
	if err == nil {
		resp.Body.Close()
		t.Fatal("connection limit has no effect")
	}
	if !notSent(err) {
		t.Fatalf("not recognised as a connection error: %v", err)
	}
	bubble(t, []string{"a"}, func(t *testing.T, e *env) {
		e.svc.err["a"] = err
		e.notify("agent-a", "r1")
		synctest.Wait()
		e.svc.mu.Lock()
		delete(e.svc.err, "a")
		e.svc.mu.Unlock()
		time.Sleep(agentLimit)
		e.want("a")
	})
}
