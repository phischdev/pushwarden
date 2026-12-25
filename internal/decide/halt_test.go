package decide

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/binding"
	"github.com/phischdev/pushwarden/internal/testpasskey"
)

func TestHaltDeniesPendingRevokesGrantsAndSurvivesRestart(t *testing.T) {
	e := newEnv(t, Config{})
	e.al.grants = []string{"g1", "g2"}
	ca := e.begin("s1", "r1", binding.Once)
	if err := e.d.Halt(ctx, "s9"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(e.al.denied, []string{"r1", "r2"}) || !slices.Equal(e.al.revoked, []string{"g1", "g2"}) {
		t.Errorf("%v %v", e.al.denied, e.al.revoked)
	}
	e.wantErr(e.finish("s1", "r1", ca, testpasskey.Opts{}), ErrHalted)
	e.restart()
	if h, err := e.d.Halted(ctx); !h || err != nil {
		t.Fatal(h, err)
	}
	_, err := e.tryBegin("s1", "r1", binding.Once)
	e.wantErr(err, ErrHalted)
	if err := e.d.Deny(ctx, "s1", "r1"); err != nil {
		t.Error("denying also works during an emergency stop:", err)
	}
	e.wantApproves(0)
}

func TestHaltStaysWhenAirlockFails(t *testing.T) {
	for name, c := range map[string]struct {
		set             func(*fakeAirlock)
		denied, revoked int
	}{
		"pending": {func(f *fakeAirlock) { f.pendingErr = airlock.ErrUnavailable }, 0, 1},
		"deny":    {func(f *fakeAirlock) { f.denyErr = airlock.ErrUnavailable }, 0, 1},
		"grants":  {func(f *fakeAirlock) { f.grantsErr = airlock.ErrUnavailable }, 2, 0},
		"revoke":  {func(f *fakeAirlock) { f.revokeErr = airlock.ErrUnavailable }, 2, 0},
	} {
		e := newEnv(t, Config{})
		e.al.grants = []string{"g1"}
		c.set(e.al)
		if err := e.d.Halt(ctx, "s9"); !errors.Is(err, airlock.ErrUnavailable) {
			t.Errorf("%s: error not reported: %v", name, err)
		}
		if len(e.al.denied) != c.denied || len(e.al.revoked) != c.revoked {
			t.Errorf("%s: denied %v, revoked %v", name, e.al.denied, e.al.revoked)
		}
		if h, _ := e.st.Halted(ctx); !h {
			t.Errorf("%s: the stop must stay", name)
		}
	}
	// Already done is not an error.
	e := newEnv(t, Config{})
	e.al.grants = []string{"g1"}
	e.al.denyErr, e.al.revokeErr = airlock.ErrGone, airlock.ErrGone
	if err := e.d.Halt(ctx, "s9"); err != nil {
		t.Error(err)
	}
}

func TestHaltGoesOnWhenStoreBreaksLater(t *testing.T) {
	e := newEnv(t, Config{})
	e.al.grants = []string{"g1", "g2"}
	var wg sync.WaitGroup // both sides have the list, then the database fails
	wg.Add(2)
	broken := func() { wg.Done(); wg.Wait(); e.st.Close() }
	e.al.onPending, e.al.onGrants = func(context.Context) { broken() }, broken
	if err := e.d.Halt(ctx, "s9"); err != nil {
		t.Error(err)
	}
	if len(e.al.denied) != 2 || len(e.al.revoked) != 2 {
		t.Errorf("denied %v, revoked %v", e.al.denied, e.al.revoked)
	}
	e.restart()
	if h, err := e.d.Halted(ctx); !h || err != nil {
		t.Error("after a restart the database counts", h, err)
	}
}

func TestHaltIgnoresCancelledBrowser(t *testing.T) {
	e := newEnv(t, Config{})
	c, cancel := context.WithCancel(ctx)
	cancel()
	if err := e.d.Halt(c, "s9"); err != nil {
		t.Fatal(err)
	}
	if h, _ := e.st.Halted(ctx); !h || len(e.al.denied) != 2 {
		t.Error("stop incomplete")
	}
}

func TestHaltWithBrokenStoreStillBlocks(t *testing.T) {
	e := newEnv(t, Config{})
	e.al.grants = []string{"g1"}
	e.st.Close()
	if err := e.d.Halt(ctx, "s9"); err == nil {
		t.Error("a stop that was not saved must be reported")
	}
	if h, _ := e.d.Halted(ctx); !h || len(e.al.denied) != 2 || len(e.al.revoked) != 1 {
		t.Error("the stop must work anyway")
	}
}

// A running Approve is answered before Halt reads the grants; none follows after that.
func TestHaltWaitsForRunningApprove(t *testing.T) {
	e := newEnv(t, all)
	inApprove, release := make(chan struct{}), make(chan struct{})
	e.al.onApprove = func(context.Context) {
		close(inApprove)
		<-release
		e.al.mu.Lock()
		e.al.grants = []string{"new"}
		e.al.mu.Unlock()
	}
	body1 := e.key.Assert(t, e.begin("s1", "r2", binding.Tool15m), testpasskey.Opts{})
	fin, halt := make(chan error, 1), make(chan error, 1)
	go func() { _, err := e.d.Finish(ctx, "s1", "r2", body1); fin <- err }()
	<-inApprove
	go func() { halt <- e.d.Halt(ctx, "s9") }()
	select {
	case <-halt:
		t.Error("Halt overtook the running Approve")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if err := <-fin; err != nil {
		t.Error(err)
	}
	if err := <-halt; err != nil {
		t.Error(err)
	}
	if !slices.Equal(e.al.revoked, []string{"new"}) {
		t.Error("new grant not revoked:", e.al.revoked)
	}
}

// Halt exactly between the passkey check and Approve.
func TestHaltDuringFinishStopsApprove(t *testing.T) {
	e := newEnv(t, Config{})
	body := e.key.Assert(t, e.begin("s1", "r1", binding.Once), testpasskey.Opts{})
	var done atomic.Bool // Halt polls again itself
	e.al.onPending = func(context.Context) {
		if done.CompareAndSwap(false, true) {
			if err := e.d.Halt(ctx, "s9"); err != nil {
				t.Error(err)
			}
		}
	}
	_, err := e.d.Finish(ctx, "s1", "r1", body)
	e.wantErr(err, ErrHalted)
	e.wantApproves(0)
}

func TestHaltRace(t *testing.T) {
	for range 20 {
		e := newEnv(t, Config{})
		e.al.result = &airlock.Approved{}
		body := e.key.Assert(t, e.begin("s1", "r1", binding.Once), testpasskey.Opts{})
		var halted atomic.Bool
		e.al.onApprove = func(context.Context) {
			if h, _ := e.st.Halted(ctx); h || halted.Load() {
				t.Error("Approve after an active stop")
			}
		}
		var wg sync.WaitGroup
		wg.Go(func() { e.d.Finish(ctx, "s1", "r1", body) })
		wg.Go(func() { e.d.Halt(ctx, "s9"); halted.Store(true) })
		wg.Wait()
	}
}

func TestHaltLogsSession(t *testing.T) {
	e := newEnv(t, Config{})
	if err := e.d.Halt(ctx, "s7"); err != nil {
		t.Fatal(err)
	}
	l := e.log()
	if len(l) != 3 {
		t.Fatalf("%+v", l)
	}
	for _, x := range l {
		if x.SessionID != "s7" {
			t.Errorf("%+v", x)
		}
	}
}

func TestSweepHalted(t *testing.T) {
	e := newEnv(t, Config{})
	e.al.grants = []string{"g1"}
	if err := e.d.SweepHalted(ctx); err != nil || len(e.al.revoked) != 0 || len(e.log()) != 0 {
		t.Fatal("nothing may happen without a stop", err, e.al.revoked)
	}
	e.al.grants = nil
	e.d.Halt(ctx, "s9")
	if err := e.d.SweepHalted(ctx); err != nil || e.lastResult() == ResultSwept {
		t.Error("nothing revoked, so no entry either", err)
	}
	e.al.grants = []string{"late"}
	if err := e.d.SweepHalted(ctx); err != nil || !slices.Equal(e.al.revoked, []string{"late"}) || e.lastResult() != ResultSwept {
		t.Error(err, e.al.revoked, e.lastResult())
	}
	e.al.revokeErr = airlock.ErrUnavailable
	e.wantErr(e.d.SweepHalted(ctx), airlock.ErrUnavailable)
}
