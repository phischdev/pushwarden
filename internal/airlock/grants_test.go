package airlock

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The emergency stop cancels a running unblock. The error must say whether the call can have reached Airlock.
func TestRevokeCancelledBeforeAndAfterSending(t *testing.T) {
	arrived, calls := make(chan struct{}, 1), 0
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		calls++
		arrived <- struct{}{}
		<-r.Context().Done()
	}))
	defer srv.Close()
	c := New(srv.URL, testSecret, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := c.RevokeGrant(ctx, "g"); !errors.Is(err, context.Canceled) || errors.Is(err, ErrUnavailable) || calls != 0 {
		t.Errorf("before: %v, %d calls", err, calls)
	}
	ctx, cancel = context.WithCancel(t.Context())
	go func() { <-arrived; cancel() }()
	if err := c.RevokeGrant(ctx, "g"); !errors.Is(err, context.Canceled) || !errors.Is(err, ErrUnavailable) {
		t.Errorf("after: %v", err)
	}
}
