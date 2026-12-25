package decide

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/binding"
	"github.com/phischdev/pushwarden/internal/store"
	"github.com/phischdev/pushwarden/internal/testpasskey"
)

func TestApproveOnce(t *testing.T) {
	e := newEnv(t, Config{})
	ca := e.begin("s1", "r1", binding.Once)
	if ca.Response.UserVerification != protocol.VerificationRequired || ca.Response.Timeout != 120000 ||
		len(ca.Response.AllowedCredentials) != 1 || len(ca.Response.Challenge) != 32 {
		t.Errorf("%+v", ca.Response)
	}
	res, err := e.d.Finish(ctx, "s1", "r1", e.key.Assert(t, ca, testpasskey.Opts{}))
	if err != nil || !slices.Equal(res.IDs, []string{"r1"}) {
		t.Fatal(res, err)
	}
	e.wantApproves(1)
	if c := e.al.approved[0]; c.id != "r1" || c.grant != nil {
		t.Errorf("%+v", c)
	}
	l := e.log()
	want := store.LogEntry{At: start, RequestID: "r1", Agent: "agent-a", Tool: "mail/send", Level: "once", SessionID: "s1", Result: ResultApproved}
	if len(l) != 1 || l[0] != want {
		t.Errorf("%+v", l)
	}
}

func TestArgsChangedIsErrChanged(t *testing.T) {
	for name, change := range map[string]func(*airlock.Request){
		"args":      func(r *airlock.Request) { r.Args = json.RawMessage(`{"to":"b"}`) },
		"duplicate": func(r *airlock.Request) { r.Args = json.RawMessage(`{"to":"a","to":"b"}`) },
		"agent":     func(r *airlock.Request) { r.AgentID = "x" },
		"tool":      func(r *airlock.Request) { r.Tool = "mail/delete" },
		"expiry":    func(r *airlock.Request) { r.ExpiresAt = r.ExpiresAt.Add(time.Second) },
	} {
		e := newEnv(t, Config{})
		ca := e.begin("s1", "r1", binding.Once)
		change(&e.al.reqs[0])
		if err := e.finish("s1", "r1", ca, testpasskey.Opts{}); !errors.Is(err, ErrChanged) {
			t.Errorf("%s: %v", name, err)
		}
		e.wantApproves(0)
	}
}

func TestGoneWhileFingerIsErrAlreadyDone(t *testing.T) {
	e := newEnv(t, Config{})
	ca := e.begin("s1", "r1", binding.Once)
	e.al.reqs = nil
	e.wantErr(e.finish("s1", "r1", ca, testpasskey.Opts{}), ErrAlreadyDone)
	e.wantApproves(0)

	// If it only disappears between the fetch and Approve, Airlock answers 404.
	e = newEnv(t, Config{})
	ca = e.begin("s1", "r1", binding.Once)
	e.al.approveErr = airlock.ErrGone
	e.wantErr(e.finish("s1", "r1", ca, testpasskey.Opts{}), ErrAlreadyDone)

	_, err := e.tryBegin("s1", "unknown", binding.Once)
	e.wantErr(err, ErrAlreadyDone)
}

func TestTwoDevicesOneApprove(t *testing.T) {
	e := newEnv(t, Config{})
	// Airlock keeps listing the request: Warden itself must make sure it is approved only once.
	e.al.result = &airlock.Approved{IDs: []string{"r1"}}
	const n = 8
	bodies := make([]*http.Request, n)
	for i := range n {
		s := fmt.Sprint("s", i)
		bodies[i] = e.key.Assert(t, e.begin(s, "r1", binding.Once), testpasskey.Opts{})
	}
	var ok, done atomic.Int32
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			_, err := e.d.Finish(ctx, fmt.Sprint("s", i), "r1", bodies[i])
			switch {
			case err == nil:
				ok.Add(1)
			case errors.Is(err, ErrAlreadyDone):
				done.Add(1)
			default:
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 1 || done.Load() != n-1 {
		t.Errorf("ok=%d already done=%d", ok.Load(), done.Load())
	}
	e.wantApproves(1)
}

func TestBeginNeedsShownState(t *testing.T) {
	for name, change := range map[string]func(*airlock.Request){
		"args":      func(r *airlock.Request) { r.Args = json.RawMessage(`{"to":"b"}`) },
		"reason":    func(r *airlock.Request) { r.Reason = "different" },
		"escalated": func(r *airlock.Request) { r.Escalated = true },
	} {
		e := newEnv(t, Config{})
		shown, err := binding.ShownDigest(e.al.reqs[0])
		if err != nil {
			t.Fatal(err)
		}
		change(&e.al.reqs[0])
		if _, err := e.d.Begin(ctx, "s1", "r1", binding.Once, shown); !errors.Is(err, ErrChanged) {
			t.Errorf("%s: %v", name, err)
		}
	}
	e := newEnv(t, Config{})
	_, err := e.d.Begin(ctx, "s1", "r1", binding.Once, [32]byte{})
	e.wantErr(err, ErrChanged)
}

func TestAirlockDownApprovesNothing(t *testing.T) {
	e := newEnv(t, Config{})
	ca := e.begin("s1", "r1", binding.Once)
	e.al.pendingErr = airlock.ErrUnavailable
	err := e.finish("s1", "r1", ca, testpasskey.Opts{})
	e.wantErr(err, airlock.ErrUnavailable)
	if errors.Is(err, ErrUnclear) {
		t.Error("before Approve nothing is unclear")
	}
	_, err = e.tryBegin("s1", "r1", binding.Once)
	e.wantErr(err, airlock.ErrUnavailable)
	e.wantApproves(0)
}

func TestBrowserDisconnectDoesNotCancelApprove(t *testing.T) {
	e := newEnv(t, Config{})
	body := e.key.Assert(t, e.begin("s1", "r1", binding.Once), testpasskey.Opts{})
	c, cancel := context.WithCancel(ctx)
	e.al.onPending = func(context.Context) { cancel() }
	e.al.onApprove = func(actx context.Context) {
		if actx.Err() != nil {
			t.Error("Approve with a cancelled context")
		}
		if dl, ok := actx.Deadline(); !ok || time.Until(dl) < 5*time.Second {
			t.Error("own deadline is missing or shorter than the client's")
		}
	}
	if _, err := e.d.Finish(c, "s1", "r1", body); err != nil {
		t.Fatal(err)
	}
	if e.lastResult() != ResultApproved {
		t.Error(e.lastResult())
	}
}

func TestDeny(t *testing.T) {
	e := newEnv(t, Config{})
	if err := e.d.Deny(ctx, "s1", "r1"); err != nil {
		t.Fatal(err)
	}
	want := store.LogEntry{At: start, RequestID: "r1", Agent: "agent-a", Tool: "mail/send", SessionID: "s1", Result: ResultDenied}
	if l := e.log(); l[0] != want {
		t.Errorf("%+v", l[0])
	}
	e.al.denyErr = airlock.ErrGone
	e.wantErr(e.d.Deny(ctx, "s1", "r1"), ErrAlreadyDone)
	e.al.denyErr = airlock.ErrUnavailable
	e.wantErr(e.d.Deny(ctx, "s1", "r1"), airlock.ErrUnavailable)
	if e.lastResult() != ResultDenyUnclear {
		t.Error(e.lastResult())
	}
	// Without a readable list the request is denied anyway.
	e.al.denyErr, e.al.pendingErr = nil, airlock.ErrUnavailable
	if err := e.d.Deny(ctx, "s1", "r2"); err != nil {
		t.Error(err)
	}
}

func TestExpiredRequestIsDone(t *testing.T) {
	e := newEnv(t, Config{})
	e.now.Store(int64(5*time.Minute - time.Second))
	ca := e.begin("s1", "r1", binding.Once)
	e.now.Add(int64(time.Second))
	e.wantErr(e.finish("s1", "r1", ca, testpasskey.Opts{}), ErrAlreadyDone)
	_, err := e.tryBegin("s1", "r1", binding.Once)
	e.wantErr(err, ErrAlreadyDone)
	e.wantApproves(0)
}
