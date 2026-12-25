package web

import (
	"bytes"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

// take returns all lines since the last call.
func (s *syncBuffer) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.b.Reset()
	return strings.Split(strings.TrimSuffix(s.b.String(), "\n"), "\n")
}

func captureLog(t *testing.T) *syncBuffer {
	b, old := &syncBuffer{}, slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(b, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return b
}

func TestWarnSummary(t *testing.T) {
	log := captureLog(t)
	synctest.Test(t, func(t *testing.T) {
		var l warner
		for range 250 {
			l.warn("rejected")
		}
		if n := len(log.take()); n != maxWarns {
			t.Fatalf("%d lines", n)
		}
		time.Sleep(warnWindow)
		synctest.Wait()
		if got := log.take(); len(got) != 1 || !strings.Contains(got[0], "count=240") {
			t.Fatal(got)
		}
		l.warn("rejected")
		time.Sleep(2 * warnWindow)
		synctest.Wait()
		if got := log.take(); len(got) != 1 || !strings.Contains(got[0], "rejected") || strings.Contains(got[0], "count") {
			t.Fatal("new window:", got)
		}
	})
}

// All ways in which visitors without a session cause a warning share the limit.
func TestRejectedLoginsDoNotFloodLog(t *testing.T) {
	e := newEnv(t)
	log := captureLog(t)
	for range 20 {
		b := e.browser()
		b.beginLogin()
		b.want(403, "POST", "/api/login/finish", "{}")
		b.beginRegister(e.code())
		b.want(403, "POST", "/api/register/finish", "{}")
		b.do("POST", "/api/register/begin", []byte(`{"code":"00000000000000000000"}`))
	}
	if got := log.take(); len(got) != maxWarns {
		t.Fatalf("%d lines: %v", len(got), got)
	}
}

func TestPublicBodyLimit(t *testing.T) {
	e := newEnv(t)
	body := func(n int) string { return `{"name":"` + strings.Repeat("a", n-11) + `"}` }
	for _, r := range e.a.routes() {
		if r.public {
			_, path, _ := strings.Cut(r.pattern, " ")
			e.browser().want(400, "POST", path, body(16<<10+1))
		}
	}
	e.browser().want(200, "POST", "/api/login/begin", body(16<<10))
}
