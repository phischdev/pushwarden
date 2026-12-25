package decide

import (
	"context"
	"net/http"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/phischdev/pushwarden/internal/binding"
	"github.com/phischdev/pushwarden/internal/store"
)

// BeginAddPasskey and FinishAddPasskey require an existing passkey before Warden issues a code for another one.
// A stolen open session alone is not enough.
func (d *Decider) BeginAddPasskey(ctx context.Context, sessionID string) (*protocol.CredentialAssertion, error) {
	if sessionID == "" {
		return nil, ErrCeremony
	}
	return d.beginCeremony(ctx, d.generation(), store.Ceremony{
		SessionID: sessionID, Kind: store.KindAddPasskey, Digest: binding.AddPasskeyDigest(),
	})
}

// FinishAddPasskey calls issue only after a valid check, and never during an emergency stop.
func (d *Decider) FinishAddPasskey(ctx context.Context, sessionID string, body *http.Request, issue func(context.Context) error) error {
	ctx = context.WithoutCancel(ctx)
	err := d.confirm(ctx, sessionID, store.KindAddPasskey, "", binding.AddPasskeyDigest(), body, func() error { return issue(ctx) })
	d.recordOutcome(ctx, store.LogEntry{SessionID: sessionID}, ResultPasskeyCode, err)
	return err
}
