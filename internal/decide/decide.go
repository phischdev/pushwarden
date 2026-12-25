// Package decide makes the decisions about Airlock requests. Nothing is approved anywhere else.
package decide

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/binding"
	"github.com/phischdev/pushwarden/internal/store"
)

type Level = binding.Level

var (
	// ErrAlreadyDone: expired, decided elsewhere, or being decided right now.
	ErrAlreadyDone = errors.New("decide: already done")
	// ErrChanged: the request is no longer the one the passkey was used for.
	ErrChanged = errors.New("decide: request changed")
	ErrHalted  = errors.New("decide: emergency stop is on")
	ErrLevel   = errors.New("decide: level not allowed")
	// ErrCeremony: the passkey check is missing, used up, expired or invalid.
	ErrCeremony = errors.New("decide: passkey check invalid")
	// ErrUnclear: an approval or unblock was sent, but its outcome is unknown. Never send it again.
	ErrUnclear = errors.New("decide: outcome unclear")
	// ErrHaltLifted: the emergency stop was lifted while Halt was still denying or revoking.
	ErrHaltLifted = errors.New("decide: emergency stop lifted before everything was denied or revoked")
)

// Results in the log.
const (
	ResultApproved       = "approved"
	ResultIncomplete     = "approved, answer incomplete"
	ResultAlsoApproved   = "approved along"
	ResultSending        = "approving"
	ResultUnclear        = "unclear"
	ResultInterrupted    = "unclear, Warden was interrupted while approving"
	ResultDenied         = "denied"
	ResultBlocked        = "denied and blocked"
	ResultAlsoBlocked    = "blocked along"
	ResultDenyUnclear    = "denial unclear"
	ResultHaltDenied     = "denied by emergency stop"
	ResultHalt           = "emergency stop"
	ResultHaltIncomplete = "emergency stop, not everything denied or revoked"
	ResultSwept          = "late timed approval revoked during emergency stop"
	ResultResumed        = "emergency stop lifted"
	ResultDone           = "already done"
	ResultChanged        = "request changed"
	ResultHalted         = "blocked by emergency stop"
	ResultLevel          = "level not allowed"
	ResultCeremony       = "passkey check invalid"
	ResultFailed         = "failed"
	ResultPasskeyCode    = "code for a new passkey issued"
	ResultPasskeyRemoved = "passkey removed"
	ResultRevoked        = "rule revoked"
	ResultUnblocked      = "block lifted"
	ResultPaused         = "client paused"
)

const (
	ceremonyTTL  = 2 * time.Minute
	maxAssertion = 64 << 10
	// Longer than the 5 s per call in the Airlock client, so the client's limit always hits first.
	approveTimeout = 10 * time.Second
	prepareTimeout = 20 * time.Second
	haltTimeout    = 30 * time.Second
)

// Airlock is the part of airlock.Client that decisions need.
type Airlock interface {
	Pending(ctx context.Context) ([]airlock.Request, error)
	Approve(ctx context.Context, id string, g *airlock.Grant) (airlock.Approved, error)
	Deny(ctx context.Context, id, reason string) error
	Grants(ctx context.Context) ([]string, error)
	RevokeGrant(ctx context.Context, id string) error
}

type Decider struct {
	st  *store.Store
	al  Airlock
	wa  *webauthn.WebAuthn
	cfg Config

	// gate: Approve holds it for reading, Halt for writing. So once the stop is set no Approve goes out, and
	// every earlier one is answered before the grants are revoked.
	gate sync.RWMutex
	// haltGen counts stops, so an old resume cannot lift a newer stop.
	haltGen int
	// halted holds from Halt until the stop is lifted, in addition to the database, so a database error cannot
	// delay denying and revoking. After a restart the database counts.
	halted atomic.Bool
	// unblocks: context -> cancel function of every unblock that has passed its checks and is still talking to
	// Airlock. An unblock does not hold gate during that time, so a slow Airlock cannot delay the stop. Halt cancels
	// it instead.
	unblocks sync.Map
	// inflight: requests whose Approve this process is sending right now.
	inflight sync.Map
	// passkeys protects reading, checking and writing back the counter.
	passkeys sync.Mutex
}

func New(st *store.Store, al Airlock, wa *webauthn.WebAuthn, cfg Config) (*Decider, error) {
	if wa.Config.RPID == "" || wa.Config.RPAllowCrossOrigin {
		return nil, errors.New("decide: RP ID is missing or foreign origins are allowed")
	}
	cfg.Harmless = maps.Clone(cfg.Harmless)
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Decider{st: st, al: al, wa: wa, cfg: cfg}, nil
}

func (d *Decider) pending(ctx context.Context) ([]airlock.Request, error) {
	reqs, err := d.al.Pending(ctx)
	if err != nil {
		return nil, fmt.Errorf("decide: open requests: %w", err)
	}
	return reqs, nil
}

func find(reqs []airlock.Request, id string) (airlock.Request, bool) {
	i := slices.IndexFunc(reqs, func(r airlock.Request) bool { return r.ID == id })
	if i < 0 {
		return airlock.Request{}, false
	}
	return reqs[i], true
}
