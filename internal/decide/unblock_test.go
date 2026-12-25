package decide

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/binding"
	"github.com/phischdev/pushwarden/internal/store"
	"github.com/phischdev/pushwarden/internal/testpasskey"
)

// unblock runs FinishUnblock for rule "b1" in the background.
func (e *env) unblock(lift func(context.Context) error) chan error {
	e.t.Helper()
	ca, err := e.d.BeginUnblock(ctx, "s1", "b1")
	if err != nil {
		e.t.Fatal(err)
	}
	body, done := e.key.Assert(e.t, ca, testpasskey.Opts{}), make(chan error, 1)
	go func() { done <- e.d.FinishUnblock(ctx, "b1", body, &store.LogEntry{SessionID: "s1"}, lift) }()
	return done
}

func (e *env) wait(what string, c chan error) error {
	e.t.Helper()
	select {
	case err := <-c:
		return err
	case <-time.After(5 * time.Second):
		e.t.Fatal(what + " does not return")
		return nil
	}
}

func (e *env) logged(result string) bool {
	return slices.ContainsFunc(e.log(), func(l store.LogEntry) bool { return l.Result == result })
}

// The emergency stop must not wait while an unblock talks to a slow Airlock.
func TestHaltDoesNotWaitForUnblock(t *testing.T) {
	e := newEnv(t, all)
	lifting, release := make(chan context.Context, 1), make(chan struct{})
	done := e.unblock(func(ctx context.Context) error {
		lifting <- ctx
		<-release
		return ctx.Err()
	})
	lctx := <-lifting
	halt := make(chan error, 1)
	go func() { halt <- e.d.Halt(ctx, "s9") }()
	if err := e.wait("Halt", halt); err != nil {
		t.Fatal(err)
	}
	if lctx.Err() == nil {
		t.Error("the unblock was not cancelled")
	}
	// Lifting the stop must not bring the old unblock back to life.
	e.resume()
	close(release)
	e.wantErr(e.wait("FinishUnblock", done), ErrHalted)
	if !e.logged(ResultHalted) || e.logged(ResultUnblocked) {
		t.Errorf("%+v", e.log())
	}
}

// If the call was already on its way, nobody knows whether the block is gone.
func TestHaltDuringSentUnblockIsUnclear(t *testing.T) {
	e := newEnv(t, all)
	lifting := make(chan struct{})
	done := e.unblock(func(ctx context.Context) error {
		close(lifting)
		<-ctx.Done()
		return fmt.Errorf("%w: %w", airlock.ErrUnavailable, ctx.Err())
	})
	<-lifting
	halt := make(chan error, 1)
	go func() { halt <- e.d.Halt(ctx, "s9") }()
	if err := e.wait("Halt", halt); err != nil {
		t.Fatal(err)
	}
	e.wantErr(e.wait("FinishUnblock", done), ErrUnclear)
	if !e.logged(ResultUnclear) {
		t.Errorf("%+v", e.log())
	}
}

// Halt has to wait for a running Approve. It must stop an unblock before that, not after.
func TestHaltStopsUnblockWhileWaitingForApprove(t *testing.T) {
	e := newEnv(t, all)
	inApprove, release := make(chan struct{}), make(chan struct{})
	e.al.onApprove = func(context.Context) {
		close(inApprove)
		<-release
	}
	body, fin := e.key.Assert(t, e.begin("s1", "r2", binding.Once), testpasskey.Opts{}), make(chan error, 1)
	lifting := make(chan struct{})
	done := e.unblock(func(ctx context.Context) error {
		close(lifting)
		<-ctx.Done()
		return ctx.Err()
	})
	<-lifting
	go func() { _, err := e.d.Finish(ctx, "s1", "r2", body); fin <- err }()
	<-inApprove
	halt := make(chan error, 1)
	go func() { halt <- e.d.Halt(ctx, "s9") }()
	e.wantErr(e.wait("FinishUnblock", done), ErrHalted)
	close(release)
	if err := e.wait("Finish", fin); err != nil {
		t.Error(err)
	}
	if err := e.wait("Halt", halt); err != nil {
		t.Error(err)
	}
}

func TestUnblock(t *testing.T) {
	e := newEnv(t, all)
	if err := <-e.unblock(func(ctx context.Context) error { return ctx.Err() }); err != nil || e.lastResult() != ResultUnblocked {
		t.Fatal(err, e.lastResult())
	}
	e.wantErr(<-e.unblock(func(context.Context) error { return airlock.ErrGone }), airlock.ErrGone)
	if e.lastResult() != ResultFailed {
		t.Error(e.lastResult())
	}
	// A stop between the passkey prompt and the answer: nothing may be sent.
	ca, err := e.d.BeginUnblock(ctx, "s1", "b1")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.d.Halt(ctx, "s9"); err != nil {
		t.Fatal(err)
	}
	err = e.d.FinishUnblock(ctx, "b1", e.key.Assert(t, ca, testpasskey.Opts{}), &store.LogEntry{SessionID: "s1"}, func(context.Context) error {
		t.Error("lift ran during a stop")
		return nil
	})
	e.wantErr(err, ErrCeremony)
}

// The stop comes after the ceremony is used up, right before the block would be lifted.
func TestHaltDuringFinishUnblockStopsIt(t *testing.T) {
	e := newEnv(t, all)
	ca, err := e.d.BeginUnblock(ctx, "s1", "b1")
	if err != nil {
		t.Fatal(err)
	}
	body := e.key.Assert(t, ca, testpasskey.Opts{})
	e.onNow = once(func() {
		if err := e.d.Halt(ctx, "s9"); err != nil {
			t.Error(err)
		}
	})
	err = e.d.FinishUnblock(ctx, "b1", body, &store.LogEntry{SessionID: "s1"}, func(context.Context) error {
		t.Error("lift ran during a stop")
		return nil
	})
	e.wantErr(err, ErrCeremony)
}
