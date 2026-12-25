package decide

import (
	"context"
	"net/http"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/phischdev/pushwarden/internal/binding"
	"github.com/phischdev/pushwarden/internal/store"
)

// BeginRemovePasskey and FinishRemovePasskey require a passkey before one is removed. With a stolen open session alone,
// someone could otherwise lock the user out of all passkeys but one. It also works during an emergency stop.
func (d *Decider) BeginRemovePasskey(ctx context.Context, sessionID, passkeyID string) (*protocol.CredentialAssertion, error) {
	if sessionID == "" || passkeyID == "" {
		return nil, ErrCeremony
	}
	return d.beginCeremony(ctx, d.generation(), store.Ceremony{
		SessionID: sessionID, Kind: store.KindRemovePasskey, RequestID: passkeyID, Digest: binding.RemovePasskeyDigest(passkeyID),
	})
}

// FinishRemovePasskey calls remove only after a valid check. remove may add to entry.
func (d *Decider) FinishRemovePasskey(ctx context.Context, passkeyID string, body *http.Request, entry *store.LogEntry, remove func(context.Context) error) error {
	ctx = context.WithoutCancel(ctx)
	err := d.confirm(ctx, entry.SessionID, store.KindRemovePasskey, passkeyID, binding.RemovePasskeyDigest(passkeyID), body,
		func() error { return remove(ctx) })
	d.recordOutcome(ctx, *entry, ResultPasskeyRemoved, err)
	return err
}
