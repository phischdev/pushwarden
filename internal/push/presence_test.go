package push

import (
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// After a restart the server only knows the foreground state after the next heartbeat.
func TestRestartWhileForegroundStaysQuiet(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		e.presence("a", true)
		e.notify("agent-a", "r1")
		e.p.Seen("a", "r1")
		synctest.Wait()
		e.stop()
		e.start()
		e.p.NotifyNew(t.Context(), []string{"r1"})
		time.Sleep(4 * time.Second)
		e.beat(60, true, "a")
		e.want()
	})
}

func TestNoPushAnywhereWhileForeground(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		e.presence("a", true)
		e.notify("agent-a", "r1")
		time.Sleep(time.Second)
		e.p.Seen("a", "r1")
		e.beat(120, true, "a")
		e.want()
	})
}

// The page asks Airlock itself and can be faster than the poll.
func TestSeenBeforeNotify(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		e.presence("a", true)
		e.al.add("r1", "agent-a")
		e.p.Seen("a", "r1")
		time.Sleep(time.Second)
		e.p.NotifyNew(t.Context(), []string{"r1"})
		e.beat(60, true, "a")
		e.want()
	})
}

// A browser tab without a push subscription also shows the request.
func TestForegroundWithoutSubscriptionCounts(t *testing.T) {
	bubble(t, []string{"a"}, func(t *testing.T, e *env) {
		e.session("tab")
		e.presence("tab", true)
		e.notify("agent-a", "r1")
		e.p.Seen("tab", "r1")
		e.beat(30, true, "tab")
		e.want()
	})
}

func TestStagedPushWhenFocusLost(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		e.presence("a", true)
		e.notify("agent-a", "r1")
		e.p.Seen("a", "r1")
		e.beat(60, true, "a")
		e.want()
		e.presence("a", false)
		e.want("a")
		e.beat(9, false, "a")
		e.want()
		time.Sleep(time.Second)
		e.want("b")
	})
}

// Stage 1 went out, then the app was opened: stage 2 waits until the focus is gone again.
func TestFocusDuringStagingHoldsSecondStage(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		e.presence("a", false)
		e.notify("agent-a", "r1")
		e.want("a")
		time.Sleep(9 * time.Second)
		e.presence("a", true)
		time.Sleep(2 * time.Second)
		e.want()
		e.p.Seen("a", "r1")
		e.beat(30, true, "a")
		e.want()
		e.presence("a", false)
		e.beat(9, false, "a")
		e.want()
		time.Sleep(time.Second)
		e.want("b")
	})
}

func TestPushAfter3sIfForegroundDeviceDidNotSee(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		e.presence("a", true)
		e.notify("agent-a", "r1")
		time.Sleep(3*time.Second - time.Millisecond)
		e.want()
		time.Sleep(time.Millisecond)
		e.want("a")
		e.beat(10, true, "a")
		e.want("b")
	})
}

func TestPresenceExpiresAfter10s(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		e.presence("a", true)
		e.notify("agent-a", "r1")
		e.p.Seen("a", "r1")
		time.Sleep(10*time.Second - time.Millisecond)
		e.want()
		time.Sleep(time.Millisecond)
		e.want("a", "b")
	})
}

func TestRevokedSessionLosesPresenceAndPush(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		e.presence("a", true)
		e.notify("agent-a", "r1")
		e.p.Seen("a", "r1")
		e.want()
		if err := e.st.EndSession(t.Context(), "a"); err != nil {
			t.Fatal(err)
		}
		e.p.Forget("a")
		e.want("b")
		// A late heartbeat of the ended session no longer counts.
		e.presence("a", true)
		e.p.Seen("a", "r2")
		e.notify("codex", "r2")
		e.want("b")
	})
}

func TestForegroundIfAnyTabIs(t *testing.T) {
	bubble(t, []string{"a", "b"}, func(t *testing.T, e *env) {
		tabs := func(front, back bool) {
			e.p.Presence("a", "front", front, time.Now())
			e.p.Presence("a", "back", back, time.Now())
		}
		tabs(true, false)
		e.notify("agent-a", "r1")
		e.p.Seen("a", "r1")
		for range 30 {
			tabs(true, false)
			time.Sleep(time.Second)
		}
		e.want()
		tabs(false, false)
		e.want("a")
	})
}

func TestTabsPerSessionAreLimited(t *testing.T) {
	bubble(t, nil, func(t *testing.T, e *env) {
		for i := range 3 * maxTabs {
			e.p.Presence("a", fmt.Sprint(i), false, time.Now())
			time.Sleep(time.Millisecond)
		}
		e.p.Presence("a", strings.Repeat("x", maxTabID+1), true, time.Now())
		e.p.mu.Lock()
		defer e.p.mu.Unlock()
		tabs := e.p.presence["a"]
		if _, newest := tabs[fmt.Sprint(3*maxTabs-1)]; len(tabs) != maxTabs || !newest {
			t.Fatalf("%v", tabs)
		}
	})
}
