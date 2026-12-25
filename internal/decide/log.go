package decide

import (
	"context"
	"errors"
	"log/slog"
	"unicode/utf8"

	"github.com/phischdev/pushwarden/internal/store"
)

func resultFor(err error) string {
	switch {
	case err == nil:
		return ResultApproved
	case errors.Is(err, ErrUnclear):
		return ResultUnclear
	case errors.Is(err, ErrAlreadyDone):
		return ResultDone
	case errors.Is(err, ErrChanged):
		return ResultChanged
	case errors.Is(err, ErrHalted):
		return ResultHalted
	case errors.Is(err, ErrLevel):
		return ResultLevel
	case errors.Is(err, ErrCeremony):
		return ResultCeremony
	}
	return ResultFailed
}

// recordOutcome logs success if err is nil, otherwise what went wrong.
func (d *Decider) recordOutcome(ctx context.Context, e store.LogEntry, success string, err error) {
	e.Result = success
	if err != nil {
		e.Result = resultFor(err)
	}
	d.record(ctx, e)
}

// Record logs what happens outside an approval, for example a revoked rule.
func (d *Decider) Record(ctx context.Context, e store.LogEntry) {
	d.record(context.WithoutCancel(ctx), e)
}

func (d *Decider) record(ctx context.Context, es ...store.LogEntry) {
	for i := range es {
		es[i] = d.clean(es[i])
	}
	if err := d.st.AppendLog(ctx, es...); err != nil {
		slog.Error("Log not written", "result", es[0].Result, "err", err)
	}
}

func (d *Decider) clean(e store.LogEntry) store.LogEntry {
	e.At = d.cfg.Now()
	e.RequestID, e.Agent, e.Tool = short(e.RequestID), short(e.Agent), short(e.Tool)
	return e
}

// short: with open rules, tool names come raw from the agent and can have any length.
func short(s string) string {
	if utf8.RuneCountInString(s) <= 200 {
		return s
	}
	return string([]rune(s)[:200]) + "…"
}
