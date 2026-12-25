package decide

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/phischdev/pushwarden/internal/store"
	"github.com/phischdev/pushwarden/internal/testpasskey"
)

// blockHaltWrites makes only the write of the emergency stop fail, like a full disk at the wrong moment.
func (e *env) blockHaltWrites() (repair func()) {
	e.t.Helper()
	db, err := sql.Open("sqlite", e.path)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { db.Close() })
	run := func(q string) {
		e.t.Helper()
		if _, err := db.Exec(q); err != nil {
			e.t.Fatal(err)
		}
	}
	run(`CREATE TRIGGER no_halt BEFORE UPDATE ON meta WHEN NEW.key = 'halted' BEGIN SELECT RAISE(ABORT, 'disk full'); END`)
	return func() { e.t.Helper(); run(`DROP TRIGGER no_halt`) }
}

// An emergency stop that could not be saved holds in memory. Nothing that loosens protection may pass it.
func TestUnsavedHaltBlocksUnblockAndAddPasskey(t *testing.T) {
	e := newEnv(t, all)
	unblock, err := e.d.BeginUnblock(ctx, "s1", "rule-1")
	if err != nil {
		t.Fatal(err)
	}
	add, err := e.d.BeginAddPasskey(ctx, "s2")
	if err != nil {
		t.Fatal(err)
	}
	e.blockHaltWrites()
	if err := e.d.Halt(ctx, "s9"); err == nil {
		t.Fatal("a stop that was not saved must be reported")
	}

	never := func(context.Context) error { t.Error("ran during an emergency stop"); return nil }
	entry := store.LogEntry{SessionID: "s1"}
	e.wantErr(e.d.FinishUnblock(ctx, "rule-1", e.key.Assert(t, unblock, testpasskey.Opts{}), &entry, never), ErrHalted)
	e.wantErr(e.d.FinishAddPasskey(ctx, "s2", e.key.Assert(t, add, testpasskey.Opts{}), never), ErrHalted)

	_, err = e.d.BeginUnblock(ctx, "s1", "rule-1")
	e.wantErr(err, ErrHalted)
	_, err = e.d.BeginAddPasskey(ctx, "s2")
	e.wantErr(err, ErrHalted)
}

// Once the database works again, the stop is saved and can be lifted without a restart.
func TestUnsavedHaltCanBeLifted(t *testing.T) {
	e := newEnv(t, all)
	repair := e.blockHaltWrites()
	if err := e.d.Halt(ctx, "s9"); err == nil {
		t.Fatal("a stop that was not saved must be reported")
	}
	if _, err := e.d.BeginResume(ctx, "s1"); err == nil || errors.Is(err, ErrAlreadyDone) {
		t.Fatalf("got %v, want the database error, not \"already lifted\"", err)
	}
	repair()
	ca := e.beginResume("s1")
	if saved, err := e.st.Halted(ctx); err != nil || !saved {
		t.Fatal("the stop must be saved before it can be lifted:", saved, err)
	}
	if err := e.d.FinishResume(ctx, "s1", e.key.Assert(t, ca, testpasskey.Opts{})); err != nil {
		t.Fatal(err)
	}
	if h, err := e.d.Halted(ctx); err != nil || h {
		t.Fatal("still stopped:", h, err)
	}
}
