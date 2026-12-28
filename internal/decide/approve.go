package decide

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/binding"
	"github.com/phischdev/pushwarden/internal/store"
)

// Begin ties the check to the request. shown is the binding.ShownDigest of the state the page displayed: only
// what the user saw can be approved.
func (d *Decider) Begin(ctx context.Context, sessionID, requestID string, l Level, shown [32]byte) (*protocol.CredentialAssertion, error) {
	if sessionID == "" || requestID == "" {
		return nil, ErrCeremony
	}
	gen := d.generation()
	if err := d.checkHalt(ctx); err != nil {
		return nil, err
	}
	reqs, err := d.pending(ctx)
	if err != nil {
		return nil, err
	}
	r, ok := find(reqs, requestID)
	if !ok || d.expired(r) {
		return nil, ErrAlreadyDone
	}
	// Ambiguous requests have no shown digest and fail at the level right after this.
	if now, err := binding.ShownDigest(r); err == nil && now != shown {
		return nil, ErrChanged
	}
	if err := d.checkLevel(r, l); err != nil {
		return nil, err
	}
	if err := d.checkClaim(ctx, requestID); err != nil {
		return nil, err
	}
	digest, err := binding.Digest(r, l)
	if err != nil {
		return nil, err
	}
	return d.beginCeremony(ctx, gen, store.Ceremony{
		SessionID: sessionID, Kind: store.KindApprove, RequestID: requestID, Digest: digest, Level: string(l),
	})
}

// checkClaim reports whether an Approve was already sent for this request. ClaimSent without a running call
// means unclear (a crash, or never completed), never done.
func (d *Decider) checkClaim(ctx context.Context, requestID string) error {
	st, err := d.st.ClaimState(ctx, requestID)
	if err == nil && st == store.ClaimSent {
		if _, busy := d.inflight.Load(requestID); busy {
			return ErrAlreadyDone
		}
		// The call may have finished since the first read.
		st, err = d.st.ClaimState(ctx, requestID)
	}
	if err != nil || st == store.ClaimNone {
		return err
	}
	return claimError(st)
}

func claimError(st store.ClaimStatus) error {
	if st == store.ClaimDone {
		return ErrAlreadyDone
	}
	return ErrUnclear
}

// expired only catches requests that Airlock still lists although their time is up.
func (d *Decider) expired(r airlock.Request) bool {
	return !r.ExpiresAt.IsZero() && !d.cfg.Now().Before(r.ExpiresAt)
}

func (d *Decider) Finish(ctx context.Context, sessionID, requestID string, body *http.Request) (airlock.Approved, error) {
	// From here on a disconnected phone must not cancel anything, or the outcome would be unclear.
	ctx = context.WithoutCancel(ctx)
	entry := store.LogEntry{RequestID: requestID, SessionID: sessionID}
	res, logged, err := d.finish(ctx, sessionID, requestID, body, &entry)
	if !logged {
		entry.Result = resultFor(err)
		d.record(ctx, entry)
	}
	return res, err
}

// finish fills entry as soon as checked details are available. logged means: the claim owns the log entry.
func (d *Decider) finish(ctx context.Context, sessionID, requestID string, body *http.Request, entry *store.LogEntry) (res airlock.Approved, logged bool, err error) {
	none := airlock.Approved{}
	c, gen, err := d.finishCeremony(ctx, sessionID, store.KindApprove, requestID, body)
	entry.Level = c.Level
	if err != nil {
		// Halt drops ceremonies; then the emergency stop is the real reason.
		if herr := d.checkHalt(ctx); errors.Is(herr, ErrHalted) {
			err = herr
		}
		return none, false, err
	}
	if err := d.checkHalt(ctx); err != nil {
		return none, false, err
	}
	pctx, cancel := context.WithTimeout(ctx, prepareTimeout)
	defer cancel()
	reqs, err := d.pending(pctx)
	if err != nil {
		return none, false, err
	}
	r, ok := find(reqs, requestID)
	if !ok {
		return none, false, ErrAlreadyDone
	}
	entry.Agent, entry.Tool, entry.AgentSession = r.AgentID, r.Tool, r.Session
	level := Level(c.Level)
	digest, err := binding.Digest(r, level)
	if err != nil || subtle.ConstantTimeCompare(digest[:], c.Digest[:]) != 1 {
		return none, false, ErrChanged
	}
	if d.expired(r) {
		return none, false, ErrAlreadyDone
	}
	if err := d.checkLevel(r, level); err != nil {
		return none, false, err
	}
	grant, err := grantFor(level)
	if err != nil {
		return none, false, err
	}
	if err := nameTarget(grant, r); err != nil {
		return none, false, err
	}
	return d.approveOnce(ctx, c, gen, reqs, r, grant, *entry)
}

func (d *Decider) approveOnce(ctx context.Context, c store.Ceremony, gen int, reqs []airlock.Request, r airlock.Request, g *airlock.Grant, entry store.LogEntry) (airlock.Approved, bool, error) {
	none := airlock.Approved{}
	d.gate.RLock()
	defer d.gate.RUnlock()
	if err := d.checkHalt(ctx); err != nil {
		return none, false, err
	}
	if err := d.sameGeneration(gen); err != nil {
		return none, false, err
	}
	// Add this before the claim and remove it only after completion, see checkClaim.
	if _, busy := d.inflight.LoadOrStore(r.ID, struct{}{}); busy {
		return none, false, ErrAlreadyDone
	}
	defer d.inflight.Delete(r.ID)
	entry.Result = ResultSending
	ok, err := d.st.Claim(ctx, r.ID, d.clean(entry))
	if err != nil {
		return none, false, err
	}
	if !ok {
		// If no other call is running, ClaimSent is a leftover and therefore unclear.
		st, err := d.st.ClaimState(ctx, r.ID)
		if err == nil {
			err = claimError(st)
		}
		return none, false, err
	}
	var res airlock.Approved
	status, also := store.ClaimNone, []store.LogEntry(nil)
	// Only after the claim, because writing it may have to wait too.
	if err = d.inTime(c); err == nil {
		res, status, err = d.send(ctx, r.ID, g)
	}
	entry.Result = resultFor(err)
	if err == nil {
		also = d.alsoApproved(reqs, r, g, res, entry)
		switch {
		case g != nil && g.Deny:
			entry.Result = ResultBlocked
			for i := range also {
				also[i].Result = ResultAlsoBlocked
			}
		case res.Incomplete:
			entry.Result = ResultIncomplete
		}
	}
	// If this fails, the claim stays ClaimSent and later counts as unclear. It does not change the result for
	// the user.
	if ferr := d.st.FinishClaim(ctx, r.ID, status, entry.Result, also...); ferr != nil {
		slog.Error("Approval not recorded as finished", "result", entry.Result, "err", ferr)
	}
	return res, true, err
}

// send calls Airlock exactly once and classifies the outcome.
func (d *Decider) send(ctx context.Context, requestID string, g *airlock.Grant) (airlock.Approved, store.ClaimStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, approveTimeout)
	defer cancel()
	res, err := d.al.Approve(ctx, requestID, g)
	switch {
	case err == nil:
		return res, store.ClaimDone, nil
	case errors.Is(err, airlock.ErrUnavailable) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		return airlock.Approved{}, store.ClaimUnclear, fmt.Errorf("%w: %w", ErrUnclear, err)
	case errors.Is(err, airlock.ErrGone):
		return airlock.Approved{}, store.ClaimDone, ErrAlreadyDone
	}
	// Airlock refused (for example no session): another level is still possible.
	return airlock.Approved{}, store.ClaimNone, fmt.Errorf("decide: not approved: %w", err)
}

// Recover belongs at the start of the service: whatever was still on its way at the last exit counts as
// unclear.
func (d *Decider) Recover(ctx context.Context) error {
	// The lock waits for running Approves, so a late call distorts nothing.
	d.gate.Lock()
	defer d.gate.Unlock()
	n, err := d.st.RecoverClaims(ctx, ResultInterrupted)
	if n > 0 {
		slog.Warn("Approvals with unclear outcome after an interruption", "count", n)
	}
	return err
}

// alsoApproved builds the log entries for the other requests that Airlock decided along with r.
func (d *Decider) alsoApproved(reqs []airlock.Request, r airlock.Request, g *airlock.Grant, res airlock.Approved, main store.LogEntry) []store.LogEntry {
	var out []store.LogEntry
	for _, id := range res.IDs {
		if id == r.ID {
			continue
		}
		o, ok := find(reqs, id)
		if !ok {
			o = impliedBy(g, r)
		}
		e := main
		e.RequestID, e.Result = id, ResultAlsoApproved
		e.Agent, e.Tool, e.AgentSession = o.AgentID, o.Tool, o.Session
		out = append(out, d.clean(e))
	}
	return out
}

// impliedBy describes a request that arrived after the fetch and was decided along with r. Only what g fixes is
// certain: a rule for a group can hit another agent, one for a node another tool. The rest stays empty.
func impliedBy(g *airlock.Grant, r airlock.Request) airlock.Request {
	var o airlock.Request
	if g == nil {
		return o
	}
	if k := g.Who.Kind; k == "" || k == "agent" || k == "session" {
		o.AgentID = r.AgentID
	}
	if g.SessionOnly || g.Who.Kind == "session" {
		o.Session = r.Session
	}
	if g.Scope != "node" {
		o.Tool = r.Tool
	}
	return o
}
