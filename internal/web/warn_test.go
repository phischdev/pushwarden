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

// take liefert alle Zeilen seit dem letzten Aufruf.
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
			l.warn("abgelehnt")
		}
		if n := len(log.take()); n != maxWarns {
			t.Fatalf("%d Zeilen", n)
		}
		time.Sleep(warnWindow)
		synctest.Wait()
		if got := log.take(); len(got) != 1 || !strings.Contains(got[0], "anzahl=240") {
			t.Fatal(got)
		}
		l.warn("abgelehnt")
		time.Sleep(2 * warnWindow)
		synctest.Wait()
		if got := log.take(); len(got) != 1 || !strings.Contains(got[0], "abgelehnt") || strings.Contains(got[0], "anzahl") {
			t.Fatal("neues Fenster:", got)
		}
	})
}

// Alle Wege, auf denen Unangemeldete eine Warnung auslösen, teilen sich die Grenze.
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
		t.Fatalf("%d Zeilen: %v", len(got), got)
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
