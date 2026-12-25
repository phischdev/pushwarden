package decide

import (
	"context"
	"net/http"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/phischdev/pushwarden/internal/binding"
	"github.com/phischdev/pushwarden/internal/store"
)

// BeginResume returns ErrAlreadyDone if no emergency stop is on.
func (d *Decider) BeginResume(ctx context.Context, sessionID string) (*protocol.CredentialAssertion, error) {
	if sessionID == "" {
		return nil, ErrCeremony
	}
	return d.beginCeremony(ctx, d.generation(), store.Ceremony{
		SessionID: sessionID, Kind: store.KindResume, Digest: binding.ResumeDigest(),
	})
}

func (d *Decider) FinishResume(ctx context.Context, sessionID string, body *http.Request) error {
	ctx = context.WithoutCancel(ctx)
	err := d.confirm(ctx, sessionID, store.KindResume, "", binding.ResumeDigest(), body, func() error {
		if err := d.st.SetHalted(ctx, false); err != nil {
			return err
		}
		d.halted.Store(false)
		return nil
	})
	d.recordOutcome(ctx, store.LogEntry{SessionID: sessionID}, ResultResumed, err)
	return err
}
