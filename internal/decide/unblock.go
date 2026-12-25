package decide

import (
	"context"
	"net/http"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/phischdev/pushwarden/internal/binding"
	"github.com/phischdev/pushwarden/internal/store"
)

// IsAlways erkennt die Laufzeit, die Warden einer Regel „always“ gibt. Airlock setzt Beginn und Ende einzeln,
// darum eine Minute Spielraum.
func IsAlways(d time.Duration) bool {
	return d >= time.Duration(durationAlways)*time.Millisecond-time.Minute
}

// Record schreibt ins Protokoll, was außerhalb einer Freigabe geschieht (etwa eine aufgehobene Regel).
func (d *Decider) Record(ctx context.Context, e store.LogEntry) {
	d.record(context.WithoutCancel(ctx), e)
}

// BeginUnblock und FinishUnblock: eine Sperre aufheben. Das lockert den Schutz und verlangt deshalb einen Passkey.
// Die Prüfung ist an genau diese Regel gebunden. Während eines Notfall-Aus geht es nicht.
func (d *Decider) BeginUnblock(ctx context.Context, sessionID, ruleID string) (*protocol.CredentialAssertion, error) {
	if sessionID == "" || ruleID == "" {
		return nil, ErrCeremony
	}
	return d.beginCeremony(ctx, d.generation(), store.Ceremony{
		SessionID: sessionID, Kind: store.KindUnblock, RequestID: ruleID, Digest: binding.UnblockDigest(ruleID),
	})
}

// FinishUnblock ruft lift nur nach gültiger Prüfung auf. lift darf entry ergänzen.
func (d *Decider) FinishUnblock(ctx context.Context, ruleID string, body *http.Request, entry *store.LogEntry, lift func(context.Context) error) error {
	ctx = context.WithoutCancel(ctx)
	err := d.finishUnblock(ctx, entry.SessionID, ruleID, body, lift)
	entry.Result = ResultUnblocked
	if err != nil {
		entry.Result = resultFor(err)
	}
	d.record(ctx, *entry)
	return err
}

func (d *Decider) finishUnblock(ctx context.Context, sessionID, ruleID string, body *http.Request, lift func(context.Context) error) error {
	c, gen, err := d.finishCeremony(ctx, sessionID, store.KindUnblock, ruleID, body)
	if err != nil {
		return err
	}
	if c.Digest != binding.UnblockDigest(ruleID) {
		return ErrCeremony
	}
	d.gate.RLock()
	defer d.gate.RUnlock()
	if err := d.sameGeneration(gen); err != nil {
		return err
	}
	if err := d.inTime(c); err != nil {
		return err
	}
	return lift(ctx)
}
