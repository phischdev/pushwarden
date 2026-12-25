package decide

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/phischdev/pushwarden/internal/binding"
	"github.com/phischdev/pushwarden/internal/store"
	"github.com/phischdev/pushwarden/internal/testpasskey"
)

// waitForWriter waits until someone asks for the write lock: from then on no reader gets through.
func (e *env) waitForWriter() {
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if !e.d.gate.TryRLock() {
			return
		}
		e.d.gate.RUnlock()
	}
	e.t.Error("nobody waits for the lock")
}

func TestResumeNeedsPasskey(t *testing.T) {
	e := newEnv(t, Config{})
	_, err := e.d.BeginResume(ctx, "s1")
	e.wantErr(err, ErrAlreadyDone)
	approve := e.begin("s1", "r1", binding.Once)
	e.d.Halt(ctx, "s9")
	resume := func() *protocol.CredentialAssertion {
		t.Helper()
		ca, err := e.d.BeginResume(ctx, "s1")
		if err != nil {
			t.Fatal(err)
		}
		return ca
	}
	fin := func(s string, ca *protocol.CredentialAssertion, o testpasskey.Opts) error {
		return e.d.FinishResume(ctx, s, e.key.Assert(t, ca, o))
	}
	e.wantErr(fin("s1", approve, testpasskey.Opts{}), ErrCeremony)
	resume()
	e.wantErr(fin("s1", approve, testpasskey.Opts{}), ErrCeremony)
	e.wantErr(fin("s1", resume(), testpasskey.Opts{NoUV: true}), ErrCeremony)
	e.wantErr(fin("s2", resume(), testpasskey.Opts{}), ErrCeremony)
	old := resume()
	e.d.Halt(ctx, "s9") // a new stop invalidates the old resume
	e.wantErr(fin("s1", old, testpasskey.Opts{}), ErrCeremony)
	if h, _ := e.d.Halted(ctx); !h {
		t.Fatal("lifted without a valid passkey")
	}
	ca := resume()
	if err := fin("s1", ca, testpasskey.Opts{}); err != nil {
		t.Fatal(err)
	}
	if h, _ := e.d.Halted(ctx); h {
		t.Fatal("not lifted")
	}
	if e.lastResult() != ResultResumed {
		t.Error(e.lastResult())
	}
	e.wantErr(fin("s1", ca, testpasskey.Opts{}), ErrCeremony)
	// Ceremonies from before the stop stay invalid.
	e.wantErr(e.finish("s1", "r1", approve, testpasskey.Opts{}), ErrCeremony)
	if err := e.finish("s1", "r1", e.begin("s1", "r1", binding.Once), testpasskey.Opts{}); err != nil {
		t.Fatal(err)
	}
}

// If the stop is lifted while Halt runs, something is left over; that must not look like a complete stop.
func TestLiftedHaltReportsIncomplete(t *testing.T) {
	for _, side := range []string{"deny", "revoke"} {
		e := newEnv(t, Config{})
		resumed := make(chan error, 1)
		other := make(chan struct{}) // the other side has finished reading
		hook := once(func() {
			<-other
			// Only now, because Halt drops older ceremonies.
			body := e.key.Assert(t, e.beginResume("s1"), testpasskey.Opts{})
			go func() { resumed <- e.d.FinishResume(ctx, "s1", body) }()
			e.waitForWriter()
		})
		ready := once(func() { close(other) })
		if side == "deny" {
			e.al.onPending, e.al.onGrants = func(context.Context) { hook() }, ready
		} else {
			e.al.reqs, e.al.grants = nil, []string{"a", "b"}
			e.al.onPending, e.al.onRevoke = func(context.Context) { ready() }, hook
		}
		err := e.d.Halt(ctx, "s9")
		if rerr := <-resumed; rerr != nil {
			t.Fatal(side, rerr)
		}
		if !errors.Is(err, ErrHaltLifted) {
			t.Errorf("%s: %v", side, err)
		}
		if !slices.ContainsFunc(e.log(), func(l store.LogEntry) bool { return l.Result == ResultHaltIncomplete }) {
			t.Errorf("%s: %+v", side, e.log())
		}
	}
}

// Halt while a resume is already being checked: the newer stop wins.
func TestHaltDuringResumeWins(t *testing.T) {
	e := newEnv(t, Config{})
	e.d.Halt(ctx, "s9")
	body := e.key.Assert(t, e.beginResume("s1"), testpasskey.Opts{})
	// The first look at the clock comes after the ceremony is used up.
	e.onNow = once(func() { e.d.Halt(ctx, "s9") })
	e.wantErr(e.d.FinishResume(ctx, "s1", body), ErrCeremony)
	if h, _ := e.d.Halted(ctx); !h {
		t.Error("the new stop was lifted")
	}
}

// Stop and resume, both during one Finish: the old check still no longer counts.
func TestLiftedHaltStillInvalidatesOldFinish(t *testing.T) {
	e := newEnv(t, Config{})
	body := e.key.Assert(t, e.begin("s1", "r1", binding.Once), testpasskey.Opts{})
	hook := once(func() { e.d.Halt(ctx, "s9"); e.resume() })
	e.al.onPending = func(context.Context) { hook() }
	_, err := e.d.Finish(ctx, "s1", "r1", body)
	e.wantErr(err, ErrCeremony)
	e.wantApproves(0)
}

func TestLiftedHaltStillInvalidatesOldBegin(t *testing.T) {
	e := newEnv(t, Config{})
	hook := once(func() { e.d.Halt(ctx, "s9"); e.resume() })
	e.al.onPending = func(context.Context) { hook() }
	_, err := e.tryBegin("s1", "r1", binding.Once)
	e.wantErr(err, ErrCeremony)
}

func TestDeadlineCheckedRightBeforeResume(t *testing.T) {
	e := newEnv(t, Config{})
	e.d.Halt(ctx, "s9")
	body := e.key.Assert(t, e.beginResume("s1"), testpasskey.Opts{})
	n := 0
	e.onNow = func() {
		if n++; n == 2 { // first look: after the ceremony is used up
			e.now.Store(int64(ceremonyTTL))
		}
	}
	e.wantErr(e.d.FinishResume(ctx, "s1", body), ErrCeremony)
	if h, _ := e.d.Halted(ctx); !h {
		t.Error("lifted after the deadline")
	}
}

// Resume waits for a running call; nothing is revoked after that.
func TestSweepNeverOutlivesResume(t *testing.T) {
	for _, at := range []string{"read", "revoke"} {
		e := newEnv(t, Config{})
		e.d.Halt(ctx, "s9")
		e.al.grants = []string{"a", "b"}
		body := e.key.Assert(t, e.beginResume("s1"), testpasskey.Opts{})
		resumed := make(chan error, 1)
		var isResumed atomic.Bool
		hook := once(func() {
			go func() { err := e.d.FinishResume(ctx, "s1", body); isResumed.Store(true); resumed <- err }()
			e.waitForWriter()
			if isResumed.Load() {
				t.Error(at, ": resume overtook a running call")
			}
		})
		if at == "read" {
			e.al.onGrants = hook
		}
		e.al.onRevoke = func() {
			if at == "revoke" {
				hook()
			}
			if h, _ := e.st.Halted(ctx); !h {
				t.Error(at, ": revoked after the stop was lifted")
			}
		}
		if err := e.d.SweepHalted(ctx); err != nil {
			t.Error(at, err)
		}
		if err := <-resumed; err != nil {
			t.Error(at, err)
		}
		if want := map[string]int{"read": 0, "revoke": 1}[at]; len(e.al.revoked) != want {
			t.Error(at, e.al.revoked)
		}
	}
}
