package decide

import (
	"context"
	"errors"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/store"
)

// Deny needs no passkey and also works during an emergency stop.
func (d *Decider) Deny(ctx context.Context, sessionID, requestID string) error {
	if sessionID == "" || requestID == "" {
		return ErrCeremony
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), prepareTimeout)
	defer cancel()
	entry := store.LogEntry{RequestID: requestID, SessionID: sessionID}
	// Only for the log; without these details the request is denied anyway.
	if reqs, err := d.al.Pending(ctx); err == nil {
		if r, ok := find(reqs, requestID); ok {
			entry.Agent, entry.Tool, entry.AgentSession = r.AgentID, r.Tool, r.Session
		}
	}
	err := d.al.Deny(ctx, requestID, "denied")
	switch {
	case err == nil:
		entry.Result = ResultDenied
	case errors.Is(err, airlock.ErrGone):
		err, entry.Result = ErrAlreadyDone, ResultDone
	case errors.Is(err, airlock.ErrUnavailable):
		entry.Result = ResultDenyUnclear
	default:
		entry.Result = ResultFailed
	}
	d.record(context.WithoutCancel(ctx), entry)
	return err
}
