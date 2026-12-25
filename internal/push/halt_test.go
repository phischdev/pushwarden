package push

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestNoPushWhileHalted(t *testing.T) {
	bubble(t, []string{"open", "b"}, func(t *testing.T, e *env) {
		e.presence("open", false)
		e.notify("codex", "c1")
		e.want("open")
		e.halt.set(true, nil)
		e.notify("agent-a", "r1", "r2")
		e.beat(120, false, "open")
		e.want()
		if st, err := e.st.PushState(t.Context()); err != nil || st["r1"] != nil || st["r2"] != nil {
			t.Fatalf("recorded as reported during a stop: %v %v", st, err)
		}
		e.al.done("c1")
		e.al.done("r2")
		e.presence("open", false)
		synctest.Wait()
		e.halt.set(false, nil)
		e.p.Resumed()
		// The staging starts when the stop is lifted.
		e.want("open")
		e.beat(9, false, "open")
		e.want()
		time.Sleep(time.Second)
		e.want("b")
	})
}

// The stop comes while Airlock is still being asked for open requests.
func TestHaltDuringFetch(t *testing.T) {
	bubble(t, []string{"a"}, func(t *testing.T, e *env) {
		e.al.mu.Lock()
		e.al.onPending = func() { e.halt.set(true, nil) }
		e.al.mu.Unlock()
		e.notify("agent-a", "r1")
		time.Sleep(time.Minute)
		e.want()
	})
}

func TestHaltStateUnreadableDelaysPush(t *testing.T) {
	bubble(t, []string{"a"}, func(t *testing.T, e *env) {
		e.halt.set(false, errors.New("broken"))
		e.notify("agent-a", "r1")
		time.Sleep(20 * time.Second)
		e.want()
		e.halt.set(false, nil)
		time.Sleep(retryPending)
		e.want("a")
	})
}

func TestItemsAreCleanedUpWhileHalted(t *testing.T) {
	bubble(t, []string{"a"}, func(t *testing.T, e *env) {
		e.halt.set(true, nil)
		e.notify("agent-a", "r1")
		synctest.Wait()
		e.al.done("r1")
		time.Sleep(2 * cleanEvery)
		synctest.Wait()
		e.p.mu.Lock()
		defer e.p.mu.Unlock()
		if len(e.p.items) != 0 {
			t.Fatal("not cleaned up")
		}
	})
}

// Stage 1 went out before the stop: after it is lifted, the 10 s until stage 2 start over.
func TestStagingRestartsAfterHalt(t *testing.T) {
	bubble(t, []string{"open", "b"}, func(t *testing.T, e *env) {
		e.presence("open", false)
		e.notify("agent-a", "r1")
		e.want("open")
		e.halt.set(true, nil)
		e.beat(30, false, "open")
		e.presence("open", false)
		synctest.Wait()
		e.halt.set(false, nil)
		e.p.Resumed()
		e.beat(9, false, "open")
		e.want()
		time.Sleep(time.Second)
		e.want("b")
	})
}
