package airlock

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// A page that goes away during a slow fetch must neither wait for it nor take the policy from the others.
func TestPolicyFetchSurvivesCancelledCaller(t *testing.T) {
	var asked atomic.Int32
	fetching, release := make(chan struct{}, 9), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		fetching <- struct{}{}
		select {
		case <-release:
		case <-r.Context().Done():
		}
		io.WriteString(w, `{"agents":["a"]}`)
	}))
	defer srv.Close()
	c := New(srv.URL, testSecret, nil)
	call := func(ctx context.Context) chan bool {
		done := make(chan bool, 1)
		go func() { _, ok := c.cachedPolicy(ctx); done <- ok }()
		return done
	}
	wait := func(what string, done chan bool, want bool) {
		t.Helper()
		select {
		case ok := <-done:
			if ok != want {
				t.Errorf("%s: got a policy: %v, want %v", what, ok, want)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("%s: still waiting", what)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	first := call(ctx)
	<-fetching
	gone, cancelGone := context.WithCancel(t.Context())
	cancelGone()
	wait("caller that is already gone", call(gone), false)
	cancel()
	wait("first caller", first, false)
	patient := call(t.Context())
	close(release)
	wait("patient caller", patient, true)
	wait("later caller", call(t.Context()), true)
	if n := asked.Load(); n != 1 {
		t.Errorf("policy fetched %d times", n)
	}
}
