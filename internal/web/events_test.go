package web

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
	"github.com/phischdev/pushwarden/internal/store"
)

// live connects like a browser to a real server whose timeouts are shorter than the connection.
func (s *site) live(t *testing.T) (*httptest.Server, func() (*http.Response, *bufio.Scanner)) {
	srv := httptest.NewUnstartedServer(s.h)
	srv.Config.ReadTimeout, srv.Config.WriteTimeout = 300*time.Millisecond, 300*time.Millisecond
	srv.Start()
	t.Cleanup(srv.Close)
	t.Cleanup(s.events.Close)
	return srv, func() (*http.Response, *bufio.Scanner) {
		t.Helper()
		r, _ := http.NewRequest("GET", srv.URL+"/api/events", nil)
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: s.b.cookies[SessionCookie]})
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp, bufio.NewScanner(resp.Body)
	}
}

func next(t *testing.T, sc *bufio.Scanner) string {
	t.Helper()
	got := make(chan string, 1)
	go func() {
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), "data:") || strings.HasPrefix(sc.Text(), "event:") {
				got <- sc.Text()
				return
			}
		}
		got <- "END"
	}()
	select {
	case s := <-got:
		return s
	case <-time.After(5 * time.Second):
		t.Fatal("no event")
		return ""
	}
}

func TestEventsOutliveServerTimeouts(t *testing.T) {
	s := newSite(t, decide.Config{}, request("r1", "x", `{"a":"SECRET"}`))
	_, connect := s.live(t)
	resp, sc := connect()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal(resp.StatusCode, resp.Header)
	}
	// Reload right after connecting, so nothing is lost in between.
	if got := next(t, sc); got != "data: new" {
		t.Fatal(got)
	}
	time.Sleep(900 * time.Millisecond)
	s.events.Changed()
	if got := next(t, sc); got != "data: new" {
		t.Fatal(got)
	}
	s.b.want(200, "POST", "/api/requests/r1/deny", "")
	if got := next(t, sc); got != "data: new" {
		t.Fatal(got)
	}
	s.b.want(204, "POST", "/api/logout", "")
	if got := next(t, sc); got != "END" {
		t.Fatal(got)
	}
}

func TestEventsLimitAndClose(t *testing.T) {
	s := newSite(t, decide.Config{})
	_, connect := s.live(t)
	var scs []*bufio.Scanner
	for range maxStreams + 1 {
		_, sc := connect()
		next(t, sc)
		scs = append(scs, sc)
	}
	// The oldest connection makes room and should not come back at once.
	if got := next(t, scs[0]); got != "event: full" {
		t.Fatal(got)
	}
	next(t, scs[0])
	if got := next(t, scs[0]); got != "END" {
		t.Fatal(got)
	}
	s.events.Close()
	for _, sc := range scs[1:] {
		if got := next(t, sc); got != "END" {
			t.Fatal(got)
		}
	}
	if resp, _ := connect(); resp.StatusCode != 503 {
		t.Fatal(resp.StatusCode)
	}
}

// A broken database must not look like a session that ended: the page would ask for a new sign-in.
func TestEventsDatabaseErrorIsNotASignOut(t *testing.T) {
	s := newSite(t, decide.Config{})
	connect := func(cookie string) int {
		r := httptest.NewRequest("GET", "/api/events", nil)
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: cookie})
		w := httptest.NewRecorder()
		s.app.stream(w, r.WithContext(context.WithValue(r.Context(), sessionKey{}, store.Session{ID: s.id})))
		return w.Code
	}
	if c := connect("ended"); c != 401 {
		t.Errorf("ended session: %d", c)
	}
	s.st.Close()
	if c := connect(s.b.cookies[SessionCookie]); c != 500 {
		t.Errorf("broken database: %d", c)
	}
}

func TestEventsEndWithSession(t *testing.T) {
	e := NewEvents()
	sub, ok := e.add("a")
	other, _ := e.add("b")
	if !ok {
		t.Fatal()
	}
	e.EndSession("a")
	select {
	case <-sub.done:
	default:
		t.Fatal("still open")
	}
	select {
	case <-other.done:
		t.Fatal("ended a foreign session")
	default:
	}
	e.remove(sub)
	e.remove(other)
	if len(e.subs) != 0 {
		t.Fatal("not cleaned up")
	}
}

func TestWatchSignalsEveryChange(t *testing.T) {
	al := &fakeAirlock{}
	e := NewEvents()
	src := e.Watch(al)
	sub, _ := e.add("a")
	step := func(want bool, fn func(*fakeAirlock)) {
		t.Helper()
		al.set(fn)
		src.Pending(t.Context())
		if got := len(sub.changed) == 1; got != want {
			t.Fatalf("reported: %v", got)
		}
		select {
		case <-sub.changed:
		default:
		}
	}
	step(true, func(*fakeAirlock) {})
	step(true, func(f *fakeAirlock) { f.reqs = []airlock.Request{request("a", "x", "{}"), request("b", "x", "{}")} })
	step(false, func(f *fakeAirlock) { slices.Reverse(f.reqs) })
	step(true, func(f *fakeAirlock) { f.reqs = f.reqs[:1] })
	step(true, func(f *fakeAirlock) { f.err = airlock.ErrUnavailable })
	step(false, func(*fakeAirlock) {})
	step(true, func(f *fakeAirlock) { f.err = nil })
}
