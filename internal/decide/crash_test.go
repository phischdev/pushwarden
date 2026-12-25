package decide

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/binding"
	"github.com/phischdev/pushwarden/internal/store"
	"github.com/phischdev/pushwarden/internal/testpasskey"
)

// crashCopy is the state on disk as if the process had died right now.
func (e *env) crashCopy() string {
	dst := filepath.Join(e.t.TempDir(), "w.db")
	for _, suffix := range []string{"", "-wal"} {
		b, err := os.ReadFile(e.path + suffix)
		if err != nil {
			e.t.Error(err)
		}
		if err := os.WriteFile(dst+suffix, b, 0o600); err != nil {
			e.t.Error(err)
		}
	}
	return dst
}

func TestCrashAfterSendIsUnclear(t *testing.T) {
	e := newEnv(t, all)
	var copied string
	e.al.onApprove = func(context.Context) { copied = e.crashCopy() }
	if err := e.finish("s1", "r2", e.begin("s1", "r2", binding.Tool15m), testpasskey.Opts{}); err != nil {
		t.Fatal(err)
	}
	e.wantCrashTrace(copied, "r2", "fire/key", "tool15m")
}

func TestCrashBeforeSendIsUnclear(t *testing.T) {
	e := newEnv(t, Config{})
	entry := store.LogEntry{At: start, RequestID: "r1", Agent: "agent-a", Tool: "mail/send", Level: "once", SessionID: "s1", Result: ResultSending}
	if ok, err := e.st.Claim(ctx, "r1", entry); !ok || err != nil {
		t.Fatal(ok, err)
	}
	e.wantCrashTrace(e.crashCopy(), "r1", "mail/send", "once")
}

func (e *env) wantCrashTrace(path, id, tool, level string) {
	e.t.Helper()
	e.al.reqs = []airlock.Request{request(id, tool, `{}`)} // Airlock still lists it
	e.al.onApprove = nil
	before := e.al.count()
	e.path = path
	e.restart()
	want := store.LogEntry{At: start, RequestID: id, Agent: "agent-a", Tool: tool, Level: level, SessionID: "s1", Result: ResultSending}
	if l := e.log(); len(l) != 1 || l[0] != want {
		e.t.Fatalf("no trace: %+v", l)
	}
	// Even without Recover it never looks done.
	_, err := e.tryBegin("s1", id, binding.Once)
	e.wantErr(err, ErrUnclear)
	if err := e.d.Recover(ctx); err != nil {
		e.t.Fatal(err)
	}
	if st, _ := e.st.ClaimState(ctx, id); st != store.ClaimUnclear {
		e.t.Error(st)
	}
	want.Result = ResultInterrupted
	if l := e.log(); len(l) != 1 || l[0] != want {
		e.t.Errorf("%+v", l)
	}
	_, err = e.tryBegin("s1", id, binding.Once)
	e.wantErr(err, ErrUnclear)
	e.wantApproves(before)
}

func TestRecoverLeavesFinishedClaimsAlone(t *testing.T) {
	e := newEnv(t, Config{})
	if err := e.finish("s1", "r1", e.begin("s1", "r1", binding.Once), testpasskey.Opts{}); err != nil {
		t.Fatal(err)
	}
	e.restart()
	if err := e.d.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.st.ClaimState(ctx, "r1"); st != store.ClaimDone || e.lastResult() != ResultApproved {
		t.Error(st, e.lastResult())
	}
}

// If the unclear outcome cannot be saved, the request must never look done.
func TestUnsavedUnclearNeverLooksDone(t *testing.T) {
	e := newEnv(t, Config{})
	second := e.key.Assert(t, e.begin("s2", "r1", binding.Once), testpasskey.Opts{})
	e.al.approveErr = airlock.ErrUnavailable
	e.al.onApprove = func(context.Context) { e.st.Close() }
	e.wantErr(e.finish("s1", "r1", e.begin("s1", "r1", binding.Once), testpasskey.Opts{}), ErrUnclear)
	e.restart()
	_, err := e.tryBegin("s1", "r1", binding.Once)
	e.wantErr(err, ErrUnclear)
	_, err = e.d.Finish(ctx, "s2", "r1", second)
	e.wantErr(err, ErrUnclear)
	e.wantApproves(1)
}

func TestUnclearApproveIsNeverRepeated(t *testing.T) {
	for _, aerr := range []error{airlock.ErrUnavailable, context.DeadlineExceeded, context.Canceled} {
		e := newEnv(t, Config{})
		second := e.key.Assert(t, e.begin("s2", "r1", binding.Once), testpasskey.Opts{})
		e.al.approveErr = aerr
		e.wantErr(e.finish("s1", "r1", e.begin("s1", "r1", binding.Once), testpasskey.Opts{}), ErrUnclear)
		if e.lastResult() != ResultUnclear {
			t.Error(e.lastResult())
		}
		e.al.approveErr = nil
		if _, err := e.d.Finish(ctx, "s2", "r1", second); !errors.Is(err, ErrUnclear) {
			t.Error(err)
		}
		e.restart()
		_, err := e.tryBegin("s1", "r1", binding.Once)
		e.wantErr(err, ErrUnclear)
		e.wantApproves(1)
		if err := e.d.Deny(ctx, "s1", "r1"); err != nil {
			t.Error("denying must stay possible:", err)
		}
	}
}
