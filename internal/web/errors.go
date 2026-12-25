package web

import (
	"errors"

	"github.com/phischdev/pushwarden/internal/airlock"
	"github.com/phischdev/pushwarden/internal/decide"
)

type apiError struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

// answer is the reply to a successful decision.
type answer struct {
	Message string `json:"message"`
}

var errClosing = errors.New("web: service is shutting down")

// failure turns errors into sentences for the page. The error text itself never leaves Warden.
func failure(err error) (status int, code, msg string) {
	switch {
	// Before ErrUnavailable: an unclear outcome also contains that error.
	case errors.Is(err, decide.ErrUnclear):
		return 409, "unclear", "Outcome unclear: Airlock did not confirm the approval. Warden won't send it again; you can only deny."
	case errors.Is(err, decide.ErrAlreadyDone), errors.Is(err, airlock.ErrGone):
		return 409, "done", "Already done. The request expired or was decided on another device."
	case errors.Is(err, decide.ErrChanged):
		return 409, "changed", "The request has changed. Nothing was approved. Take another look."
	case errors.Is(err, decide.ErrHalted):
		return 423, "halted", "Emergency stop is on. Nothing was approved."
	case errors.Is(err, decide.ErrLevel):
		return 403, "level", "This approval is not allowed for this request."
	case errors.Is(err, decide.ErrCeremony):
		return 403, "ceremony", "The passkey check was invalid or expired. Try again."
	case errors.Is(err, airlock.ErrNoSession):
		return 409, "no_session", "The request belongs to no session, so “This session” doesn't work here. Use “Once”."
	case errors.Is(err, airlock.ErrScopeUnsupported):
		return 409, "scope", "Airlock doesn't support this scope yet. Nothing was approved. Use “Once”."
	case errors.Is(err, airlock.ErrUnavailable):
		return 503, "airlock_down", "Airlock is unreachable. Nothing was approved."
	case errors.Is(err, errClosing):
		return 503, "closing", "Warden is restarting."
	}
	return 500, "internal", "Something went wrong in Warden. Try again."
}

// haltFailure: the stop may be on despite the error, and the message has to tell these cases apart.
func haltFailure(err error) (status int, code, msg string) {
	if errors.Is(err, decide.ErrHaltLifted) {
		return 409, "halt_lifted", "The emergency stop was lifted before it finished. Not everything was denied or revoked. Trigger it again if needed."
	}
	return 502, "halt_incomplete", "Emergency stop is on, but Airlock didn't confirm everything. Open requests or timed approvals may remain. Trigger it again."
}
