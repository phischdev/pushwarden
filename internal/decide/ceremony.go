package decide

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/phischdev/pushwarden/internal/binding"
	"github.com/phischdev/pushwarden/internal/store"
)

func (d *Decider) beginCeremony(ctx context.Context, gen int, c store.Ceremony) (*protocol.CredentialAssertion, error) {
	var err error
	switch {
	case c.Kind == store.KindResume:
		err = d.saveHalt(ctx)
	case !c.Kind.DuringHalt():
		err = d.checkHalt(ctx)
	}
	if err != nil {
		return nil, err
	}
	rand.Read(c.Nonce[:])
	c.Challenge = binding.Challenge(c.Nonce, c.Digest)
	u, err := d.st.User(ctx)
	if err != nil {
		return nil, err
	}
	ca, _, err := d.wa.BeginLogin(u, webauthn.WithChallenge(c.Challenge),
		webauthn.WithUserVerification(protocol.VerificationRequired),
		func(o *protocol.PublicKeyCredentialRequestOptions) error {
			o.Timeout = int(ceremonyTTL.Milliseconds())
			return nil
		})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCeremony, err)
	}
	d.gate.RLock()
	defer d.gate.RUnlock()
	now := d.cfg.Now()
	c.ExpiresAt = now.Add(ceremonyTTL)
	if err := d.st.PutCeremony(ctx, c, now); err != nil {
		if !errors.Is(err, store.ErrHaltState) {
			return nil, err
		}
		if c.Kind == store.KindResume {
			return nil, ErrAlreadyDone
		}
		return nil, ErrHalted
	}
	// A stop that was lifted in the meantime also invalidates what began before it.
	if err := d.sameGeneration(gen); err != nil {
		return nil, err
	}
	return ca, nil
}

// finishCeremony checks the deadline, challenge, origin, RP ID, user verification and signature. The answer is
// read completely before the ceremony is used up, otherwise a slow browser could stretch the deadline without
// limit.
func (d *Decider) finishCeremony(ctx context.Context, sessionID string, k store.Kind, requestID string, body *http.Request) (store.Ceremony, int, error) {
	if body == nil || body.Body == nil {
		return store.Ceremony{}, 0, ErrCeremony
	}
	raw, err := io.ReadAll(io.LimitReader(body.Body, maxAssertion+1))
	if err != nil || len(raw) > maxAssertion {
		return store.Ceremony{}, 0, fmt.Errorf("%w: answer not readable", ErrCeremony)
	}
	// Remember this before using up the ceremony: an earlier stop has already deleted it, and a later one still
	// counts even if it is lifted again before this call ends.
	gen := d.generation()
	c, err := d.st.TakeCeremony(ctx, sessionID, k, requestID)
	if errors.Is(err, store.ErrNotFound) {
		return c, gen, ErrCeremony
	}
	if err != nil {
		return c, gen, err
	}
	if err := d.inTime(c); err != nil {
		return c, gen, err
	}
	if subtle.ConstantTimeCompare(binding.Challenge(c.Nonce, c.Digest), c.Challenge) != 1 {
		return c, gen, ErrCeremony
	}
	return c, gen, d.verifyPasskey(ctx, c.Challenge, raw)
}

func (d *Decider) inTime(c store.Ceremony) error {
	if !d.cfg.Now().Before(c.ExpiresAt) {
		return fmt.Errorf("%w: expired", ErrCeremony)
	}
	return nil
}

func (d *Decider) verifyPasskey(ctx context.Context, challenge, raw []byte) error {
	parsed, err := protocol.ParseCredentialRequestResponseBytes(raw)
	if err != nil {
		return fmt.Errorf("%w: answer not readable", ErrCeremony)
	}
	d.passkeys.Lock()
	defer d.passkeys.Unlock()
	u, err := d.st.User(ctx)
	if err != nil {
		return err
	}
	cred, err := d.wa.ValidateLogin(u, webauthn.SessionData{
		Challenge:        base64.RawURLEncoding.EncodeToString(challenge),
		RelyingPartyID:   d.wa.Config.RPID,
		UserID:           u.ID,
		UserVerification: protocol.VerificationRequired,
	}, parsed)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCeremony, err)
	}
	// A counter that stays at 0 (synced passkeys) does not set the warning. A counter that goes back means the
	// key may have been copied. The warning is not stored, otherwise the real key would be locked out for good.
	if cred.Authenticator.CloneWarning {
		return fmt.Errorf("%w: counter went back", ErrCeremony)
	}
	return d.st.UpdatePasskey(ctx, *cred, d.cfg.Now())
}

// confirm is the end of every ceremony except an approval: it checks the passkey, then the state of the emergency stop
// and the deadline, and runs act while it still holds gate. Resume takes the gate for writing, because it ends the
// stop; everything else shares it and fails during a stop, unless its
// kind is allowed then. act must be quick: a stop waits for it.
func (d *Decider) confirm(ctx context.Context, sessionID string, k store.Kind, requestID string, digest [32]byte, body *http.Request, act func() error) error {
	c, gen, err := d.finishCeremony(ctx, sessionID, k, requestID, body)
	if err != nil {
		return err
	}
	if c.Digest != digest {
		return ErrCeremony
	}
	resume := k == store.KindResume
	gate := d.gate.RLocker()
	if resume {
		gate = &d.gate
	}
	gate.Lock()
	defer gate.Unlock()
	if err := d.sameGeneration(gen); err != nil {
		return err
	}
	// The stop may hold only in memory; then the ceremony is still in the store.
	if !resume && !k.DuringHalt() {
		if err := d.checkHalt(ctx); err != nil {
			return err
		}
	}
	if err := d.inTime(c); err != nil {
		return err
	}
	return act()
}
