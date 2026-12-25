package decide

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/store"
)

// Halted returns true if in doubt.
func (d *Decider) Halted(ctx context.Context) (bool, error) {
	if d.halted.Load() {
		return true, nil
	}
	return d.st.Halted(ctx)
}

func (d *Decider) checkHalt(ctx context.Context) error {
	h, err := d.Halted(ctx)
	if err != nil {
		return err
	}
	if h {
		return ErrHalted
	}
	return nil
}

func (d *Decider) generation() int {
	d.gate.RLock()
	defer d.gate.RUnlock()
	return d.haltGen
}

// sameGeneration requires that the caller holds gate.
func (d *Decider) sameGeneration(gen int) error {
	if d.haltGen != gen {
		return fmt.Errorf("%w: emergency stop was triggered in between", ErrCeremony)
	}
	return nil
}

// Halt locks first, then it denies open requests and revokes grants. The stop stays on even after an error; another
// call catches up on what was missed.
func (d *Decider) Halt(ctx context.Context, sessionID string) error {
	ctx = context.WithoutCancel(ctx)
	// Getting the gate may take as long as a running Approve. Stop unblocks that are not sent yet right away.
	d.cancelUnblocks()
	d.gate.Lock()
	d.haltGen++
	d.halted.Store(true)
	// Once more for those that passed their checks since; from here on none can.
	d.cancelUnblocks()
	serr := d.st.SetHalted(ctx, true)
	d.gate.Unlock()
	if serr != nil {
		serr = fmt.Errorf("decide: emergency stop holds only until a restart: %w", serr)
	}

	var derr, gerr error
	var denied []store.LogEntry
	var wg sync.WaitGroup
	wg.Go(func() { denied, derr = d.denyAll(ctx, sessionID) })
	wg.Go(func() {
		var lifted bool
		if _, lifted, gerr = d.revokeAll(ctx); lifted {
			gerr = errors.Join(gerr, ErrHaltLifted)
		}
	})
	wg.Wait()
	err := errors.Join(serr, derr, gerr)
	entry := store.LogEntry{SessionID: sessionID, Result: ResultHalt}
	if err != nil {
		entry.Result = ResultHaltIncomplete
	}
	d.record(ctx, append([]store.LogEntry{entry}, denied...)...)
	return err
}

// saveHalt stores an emergency stop that so far only holds in memory because the database failed at the time.
// Without it, the stop could not be lifted: the store only accepts that ceremony while it knows of the stop.
func (d *Decider) saveHalt(ctx context.Context) error {
	unsaved := func() (bool, error) {
		if !d.halted.Load() {
			return false, nil
		}
		stored, err := d.st.Halted(ctx)
		return !stored, err
	}
	// Look without the gate first: taking it waits for calls to Airlock that are still running.
	if u, err := unsaved(); err != nil || !u {
		return err
	}
	d.gate.Lock()
	defer d.gate.Unlock()
	if u, err := unsaved(); err != nil || !u {
		return err
	}
	return d.st.SetHalted(ctx, true)
}

// whileHalted runs a single Airlock call only while the emergency stop is on. Lifting it waits that long, so no
// late call hits requests or grants from the time after. It covers one call, not the whole list, so another
// Halt does not wait for a long list.
func (d *Decider) whileHalted(ctx context.Context, fn func() error) (bool, error) {
	d.gate.RLock()
	defer d.gate.RUnlock()
	if h, err := d.Halted(ctx); err != nil || !h {
		return false, err
	}
	return true, fn()
}

func (d *Decider) denyAll(ctx context.Context, sessionID string) ([]store.LogEntry, error) {
	ctx, cancel := context.WithTimeout(ctx, haltTimeout)
	defer cancel()
	var reqs []airlock.Request
	active, err := d.whileHalted(ctx, func() (err error) { reqs, err = d.pending(ctx); return })
	if err != nil {
		return nil, err
	}
	if !active {
		return nil, ErrHaltLifted
	}
	var errs []error
	var log []store.LogEntry
	for _, r := range reqs {
		e := store.LogEntry{RequestID: r.ID, Agent: r.AgentID, Tool: r.Tool, AgentSession: r.Session, SessionID: sessionID, Result: ResultHaltDenied}
		active, err := d.whileHalted(ctx, func() error { return d.al.Deny(ctx, r.ID, "emergency stop") })
		switch {
		case errors.Is(err, airlock.ErrGone):
			continue
		case err != nil:
			errs = append(errs, fmt.Errorf("decide: deny: %w", err))
			e.Result = ResultDenyUnclear
		case !active:
			return log, errors.Join(append(errs, ErrHaltLifted)...)
		}
		log = append(log, e)
	}
	return log, errors.Join(errs...)
}

// revokeAll revokes all grants while the emergency stop is on. lifted means: it was lifted before everything
// was revoked.
func (d *Decider) revokeAll(ctx context.Context) (n int, lifted bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, haltTimeout)
	defer cancel()
	var ids []string
	active, err := d.whileHalted(ctx, func() (err error) { ids, err = d.al.Grants(ctx); return })
	if err != nil {
		return 0, false, fmt.Errorf("decide: read timed approvals: %w", err)
	}
	if !active {
		return 0, true, nil
	}
	var errs []error
	for _, id := range ids {
		active, err := d.whileHalted(ctx, func() error { return d.al.RevokeGrant(ctx, id) })
		switch {
		case errors.Is(err, airlock.ErrGone):
		case err != nil:
			errs = append(errs, fmt.Errorf("decide: revoke timed approval: %w", err))
		case !active:
			return n, true, errors.Join(errs...)
		default:
			n++
		}
	}
	return n, false, errors.Join(errs...)
}

// SweepHalted catches grants that Airlock created only after the stop (late Approve). Without an emergency stop
// it does nothing.
func (d *Decider) SweepHalted(ctx context.Context) error {
	n, _, err := d.revokeAll(ctx)
	if n > 0 {
		d.record(context.WithoutCancel(ctx), store.LogEntry{Result: ResultSwept})
	}
	return err
}
