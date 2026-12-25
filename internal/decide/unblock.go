package decide

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/binding"
	"github.com/phischdev/pushwarden/internal/store"
)

// BeginUnblock and FinishUnblock lift a block. That loosens protection, so it needs a passkey. The check is
// tied to exactly this rule. It does not work during an emergency stop.
func (d *Decider) BeginUnblock(ctx context.Context, sessionID, ruleID string) (*protocol.CredentialAssertion, error) {
	if sessionID == "" || ruleID == "" {
		return nil, ErrCeremony
	}
	return d.beginCeremony(ctx, d.generation(), store.Ceremony{
		SessionID: sessionID, Kind: store.KindUnblock, RequestID: ruleID, Digest: binding.UnblockDigest(ruleID),
	})
}

// FinishUnblock calls lift only after a valid check. lift may add to entry. An emergency stop cancels lift's context;
// lift must not send anything after that.
func (d *Decider) FinishUnblock(ctx context.Context, ruleID string, body *http.Request, entry *store.LogEntry, lift func(context.Context) error) error {
	ctx = context.WithoutCancel(ctx)
	err := d.finishUnblock(ctx, entry.SessionID, ruleID, body, lift)
	d.recordOutcome(ctx, *entry, ResultUnblocked, err)
	return err
}

func (d *Decider) finishUnblock(ctx context.Context, sessionID, ruleID string, body *http.Request, lift func(context.Context) error) error {
	lctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer d.unblocks.Delete(lctx)
	// Only the registration happens under the gate: a stop either comes first and fails the checks, or finds the
	// entry and cancels it.
	err := d.confirm(ctx, sessionID, store.KindUnblock, ruleID, binding.UnblockDigest(ruleID), body, func() error {
		d.unblocks.Store(lctx, cancel)
		return nil
	})
	if err != nil {
		return err
	}
	err = lift(lctx)
	if err == nil || lctx.Err() == nil || !errors.Is(err, context.Canceled) {
		return err
	}
	// airlock.Client adds ErrUnavailable to a cancelled call only if it was already on its way.
	if errors.Is(err, airlock.ErrUnavailable) {
		return fmt.Errorf("%w: %w", ErrUnclear, err)
	}
	return ErrHalted
}

func (d *Decider) cancelUnblocks() {
	d.unblocks.Range(func(_, cancel any) bool {
		cancel.(context.CancelFunc)()
		return true
	})
}
