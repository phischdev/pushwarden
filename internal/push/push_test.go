package push

import (
	"encoding/base64"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestStagedPushFirstOpenAppThenRest(t *testing.T) {
	bubble(t, []string{"open", "b", "c"}, func(t *testing.T, e *env) {
		e.presence("open", false)
		e.notify("agent-a", "r1")
		e.want("open")
		e.beat(9, false, "open")
		e.want()
		time.Sleep(time.Second)
		e.want("b", "c")
		time.Sleep(time.Minute)
		e.want()
	})
}

func TestNoSecondStageIfDecided(t *testing.T) {
	bubble(t, []string{"open", "b"}, func(t *testing.T, e *env) {
		e.presence("open", false)
		e.notify("agent-a", "r1")
		e.want("open")
		time.Sleep(5 * time.Second)
		e.al.done("r1")
		time.Sleep(time.Minute)
		e.want()
	})
}

func TestAllAtOnceWithoutOpenApp(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		e.notify("agent-a", "r1")
		e.want("a", "b")
	})
}

// An open app without a push subscription cannot wake anyone, so nobody waits for it.
func TestOpenAppWithoutSubscriptionDoesNotDelay(t *testing.T) {
	bubble(t, []string{"a"}, func(t *testing.T, e *env) {
		e.session("tab")
		e.presence("tab", false)
		e.notify("agent-a", "r1")
		e.want("a")
	})
}

func TestSecondStageAlsoAfterServerRestart(t *testing.T) {
	bubble(t, []string{"open", "b"}, func(t *testing.T, e *env) {
		e.presence("open", false)
		e.notify("agent-a", "r1")
		e.want("open")
		time.Sleep(3 * time.Second)
		e.stop()
		e.start()
		e.p.NotifyNew(t.Context(), []string{"r1"})
		time.Sleep(startHold)
		e.want()
		time.Sleep(time.Second)
		e.want("b")
		time.Sleep(time.Minute)
		e.want()
	})
}

func TestNoRepeatAfterRestart(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		e.notify("agent-a", "r1")
		e.want("a", "b")
		e.p.NotifyNew(t.Context(), []string{"r1", "r1"})
		e.want()
		e.stop()
		e.start()
		e.p.NotifyNew(t.Context(), []string{"r1"})
		time.Sleep(time.Minute)
		e.want()
	})
}

func TestStateIsCleanedUp(t *testing.T) {
	bubble(t, []string{"a"}, func(t *testing.T, e *env) {
		e.notify("agent-a", "r1")
		e.p.Seen("a", "r1")
		e.p.Seen("a", "never-reported")
		e.want("a")
		st, err := e.st.PushState(t.Context())
		if err != nil || len(st) == 0 {
			t.Fatalf("state missing: %v %v", st, err)
		}
		e.al.done("r1")
		time.Sleep(2 * cleanEvery)
		synctest.Wait()
		if st, err = e.st.PushState(t.Context()); err != nil || len(st) != 0 {
			t.Fatalf("not cleaned up: %v %v", st, err)
		}
		e.p.mu.Lock()
		defer e.p.mu.Unlock()
		if len(e.p.items) != 0 {
			t.Fatalf("memory not cleaned up: %d", len(e.p.items))
		}
	})
}

func TestExpiredSessionGetsNoPush(t *testing.T) {
	bubble(t, []string{"a"}, func(t *testing.T, e *env) {
		time.Sleep(25 * time.Hour)
		e.notify("agent-a", "r1")
		time.Sleep(time.Minute)
		e.want()
	})
}

func TestPushRateLimitPerAgent(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		e.notify("agent-a", "r1")
		e.want("a", "b")
		time.Sleep(5 * time.Second)
		e.notify("agent-a", "r2", "r3")
		e.want()
		e.notify("codex", "c1")
		e.want("a", "b")
		time.Sleep(25*time.Second - time.Millisecond)
		e.want()
		time.Sleep(time.Millisecond)
		// r2 and r3 together: one push per device.
		e.want("a", "b")
		time.Sleep(2 * time.Minute)
		e.want()
	})
}

func TestThrottledAndDecidedGetsNoPush(t *testing.T) {
	bubble(t, []string{"a"}, func(t *testing.T, e *env) {
		e.notify("agent-a", "r1")
		e.want("a")
		e.notify("agent-a", "r2")
		time.Sleep(10 * time.Second)
		e.al.done("r2")
		time.Sleep(time.Minute)
		e.want()
	})
}

func TestRateLimitSurvivesRestart(t *testing.T) {
	bubble(t, []string{"a"}, func(t *testing.T, e *env) {
		e.notify("agent-a", "r1")
		e.want("a")
		e.stop()
		e.start()
		e.notify("agent-a", "r2")
		time.Sleep(agentLimit - time.Second)
		e.want()
		time.Sleep(time.Second)
		e.want("a")
	})
}

func TestAirlockDownDelaysPush(t *testing.T) {
	bubble(t, []string{"a"}, func(t *testing.T, e *env) {
		e.al.fail(errors.New("gone"))
		e.notify("agent-a", "r1")
		time.Sleep(20 * time.Second)
		e.want()
		e.al.fail(nil)
		time.Sleep(retryPending)
		e.want("a")
	})
}

func TestVAPIDKeyIsStable(t *testing.T) {
	bubble(t, nil, func(t *testing.T, e *env) {
		k := e.p.PublicKey()
		raw, err := base64.RawURLEncoding.DecodeString(k)
		if err != nil || len(raw) != 65 {
			t.Fatal(k, err)
		}
		e.stop()
		e.start()
		if e.p.PublicKey() != k {
			t.Fatal("key changed after a restart")
		}
	})
}
