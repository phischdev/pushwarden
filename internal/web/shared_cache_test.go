package web

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func always(time.Duration) bool { return true }

// The caller that started the load leaves: the others still get the value, and nobody asks Airlock again.
func TestSharedCacheSurvivesAnAbortedCaller(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c sharedCache[string]
		var asked atomic.Int32
		slow := func(ctx context.Context) (string, error) {
			asked.Add(1)
			select {
			case <-time.After(5 * time.Second):
				return "value", nil
			case <-ctx.Done():
				return "", ctx.Err()
			}
		}
		ctx, cancel := context.WithCancel(t.Context())
		first, second := make(chan error, 1), make(chan string, 1)
		go func() {
			_, err := c.get(ctx, "k", time.Now(), always, slow)
			first <- err
		}()
		synctest.Wait()
		go func() {
			v, _ := c.get(t.Context(), "k", time.Now(), always, slow)
			second <- v
		}()
		synctest.Wait()
		cancel()
		synctest.Wait()
		select {
		case err := <-first:
			if !errors.Is(err, context.Canceled) {
				t.Error(err)
			}
		default:
			t.Error("an aborted caller still waits for Airlock")
		}
		if v := <-second; v != "value" {
			t.Errorf("%q", v)
		}
		if v, err := c.get(t.Context(), "k", time.Now(), always, slow); v != "value" || err != nil || asked.Load() != 1 {
			t.Error(v, err, asked.Load())
		}
	})
}

// A slow load for one key must not block callers that need another one.
func TestSharedCacheDoesNotLockWhileLoading(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c sharedCache[string]
		release := make(chan struct{})
		go c.get(t.Context(), "old", time.Now(), always, func(context.Context) (string, error) { <-release; return "old", nil })
		synctest.Wait()
		v, err := c.get(t.Context(), "new", time.Now(), always, func(context.Context) (string, error) { return "new", nil })
		if v != "new" || err != nil {
			t.Error(v, err)
		}
		close(release)
	})
}

func TestSharedCacheRetriesAfterAnError(t *testing.T) {
	var c sharedCache[string]
	fail := errors.New("down")
	if _, err := c.get(t.Context(), "", time.Now(), always, func(context.Context) (string, error) { return "", fail }); !errors.Is(err, fail) {
		t.Error(err)
	}
	if v, err := c.get(t.Context(), "", time.Now(), always, func(context.Context) (string, error) { return "up", nil }); v != "up" || err != nil {
		t.Error(v, err)
	}
	if v, _ := c.get(t.Context(), "", time.Now(), func(time.Duration) bool { return false }, func(context.Context) (string, error) { return "fresh", nil }); v != "fresh" {
		t.Error("an outdated value was returned:", v)
	}
}
